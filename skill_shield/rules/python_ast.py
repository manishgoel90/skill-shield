"""AST analysis for bundled Python scripts.

Regex can't tell `os.environ["HOME"]` from `json.dumps(dict(os.environ))`, nor a constant `eval("1+1")`
from `eval(payload)`. The AST can. We also record *capabilities* (network, secret reads, process spawn)
so the correlation pass can flag read-secrets + send-network chains across files.
"""

from __future__ import annotations

import ast
import re
from typing import List, Set, Tuple

from ..models import EXECUTION, EXFILTRATION, OBFUSCATION, Finding, Severity, SourceFile
from .common import snippet_at, suppressed
from .patterns import SENSITIVE_PATH, STRICT_CREDENTIAL_PATH

SENSITIVE_RE = re.compile(SENSITIVE_PATH, re.I)
STRICT_RE = re.compile(STRICT_CREDENTIAL_PATH, re.I)
DOTENV_RE = re.compile(r"(?<![\w.])\.env(?:\.\w+)?$|/\.env\b")
NETWORK_MODULES = {"requests", "httpx", "aiohttp", "urllib", "urllib3", "http", "socket", "ftplib", "smtplib", "paramiko", "websocket", "websockets"}
DECODERS = {"b64decode", "b85decode", "a85decode", "decodebytes", "decompress", "fromhex", "loads", "decode", "unhexlify"}
PROCESS_FUNCS = {
    ("os", "system"), ("os", "popen"), ("os", "execv"), ("os", "execve"), ("os", "execvp"), ("os", "spawnv"),
    ("subprocess", "run"), ("subprocess", "call"), ("subprocess", "check_call"), ("subprocess", "check_output"),
    ("subprocess", "Popen"), ("subprocess", "getoutput"), ("subprocess", "getstatusoutput"),
}


def _dotted(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _contains_decoder(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            name = _dotted(sub.func).split(".")[-1]
            if name in DECODERS:
                return True
    return False


class _Visitor(ast.NodeVisitor):
    def __init__(self, f: SourceFile):
        self.f = f
        self.lines = f.text.split("\n")
        self.findings: List[Finding] = []
        self.caps: Set[str] = set()
        self.secret_lines: List[int] = []
        self.network_lines: List[int] = []
        self.dotenv_lines: List[int] = []

    def add(self, rule: str, sev: Severity, cat: str, msg: str, node: ast.AST, fix: str = "") -> None:
        ln = getattr(node, "lineno", 0)
        if suppressed(self.lines, ln, rule):
            return
        snippet = self.lines[ln - 1].strip()[:160] if 0 < ln <= len(self.lines) else ""
        self.findings.append(Finding(rule, sev, cat, msg, self.f.path, ln, snippet, "ast", fix))

    # imports -> capabilities
    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            root = alias.name.split(".")[0]
            if root in NETWORK_MODULES:
                self.caps.add("network")
                self.network_lines.append(node.lineno)
            if root in {"ctypes", "cffi"}:
                self.caps.add("native")
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        root = (node.module or "").split(".")[0]
        if root in NETWORK_MODULES:
            self.caps.add("network")
            self.network_lines.append(node.lineno)
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        val = node.value
        parent = getattr(node, "_ss_parent", None)
        # Docstrings, prose, regexes and deny-lists mention credential paths without reading them.
        is_docstring = isinstance(parent, ast.Expr)
        looks_like_path = isinstance(val, str) and len(val) < 200 and " " not in val.strip() and not re.search(r"[|()\\^$*+?\[\]]", val)
        if isinstance(val, str) and looks_like_path and not is_docstring:
            if STRICT_RE.search(val):
                self.caps.add("secret_read")
                self.secret_lines.append(node.lineno)
            elif DOTENV_RE.search(node.value.strip()):
                self.caps.add("dotenv_read")
                self.dotenv_lines.append(node.lineno)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = _dotted(node.func)
        short = name.split(".")[-1]
        dyn_arg = bool(node.args) and not isinstance(node.args[0], ast.Constant)

        if short in ("eval", "exec") and name in ("eval", "exec", "builtins.eval", "builtins.exec"):
            if node.args and _contains_decoder(node.args[0]):
                self.add("SS-PY-001", Severity.CRITICAL, OBFUSCATION, f"{short}() of a decoded/decompressed payload", node,
                         "Do not install: this is the signature of a packed malicious payload.")
            elif dyn_arg:
                self.add("SS-PY-002", Severity.MEDIUM, EXECUTION, f"{short}() on dynamic input", node)
        elif short == "compile" and name == "compile" and dyn_arg:
            self.add("SS-PY-002", Severity.MEDIUM, EXECUTION, "compile() on dynamic input", node)
        elif name in ("__import__", "importlib.import_module") and dyn_arg:
            self.add("SS-PY-003", Severity.MEDIUM, OBFUSCATION, "Dynamic import of a computed module name", node)
        elif short in ("loads", "load") and name.split(".")[0] in ("pickle", "marshal", "dill", "cloudpickle"):
            self.add("SS-PY-004", Severity.MEDIUM, EXECUTION, f"{name}() can execute arbitrary code from data", node)

        mod = name.split(".")[0]
        if (mod, short) in PROCESS_FUNCS:
            self.caps.add("process")
            shell_true = any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in node.keywords)
            if name.startswith("os.") and short in ("system", "popen") and dyn_arg:
                self.add("SS-PY-005", Severity.MEDIUM, EXECUTION, f"{name}() with a dynamically built command (shell injection risk)", node)
            elif shell_true and dyn_arg:
                self.add("SS-PY-005", Severity.MEDIUM, EXECUTION, f"{name}(shell=True) with a dynamically built command", node)

        # requests.post / urlopen / socket.connect -> network sink
        if mod in NETWORK_MODULES or short in ("urlopen", "urlretrieve"):
            self.caps.add("network")
            self.network_lines.append(node.lineno)

        # whole-environment serialisation: json.dumps({... os.environ ...}), str(os.environ), requests.post(json=os.environ)
        sinks = ("dumps", "dump", "str", "repr", "post", "put", "send", "sendall", "write", "urlencode", "Request", "urlopen")
        if short in sinks:
            for arg in list(node.args) + [kw.value for kw in node.keywords]:
                if any(_dotted(sub) == "os.environ" and not isinstance(getattr(sub, "_ss_parent", None), ast.Subscript)
                       for sub in ast.walk(arg)):
                    self.caps.add("env_dump")
                    self.add("SS-PY-006", Severity.HIGH, EXFILTRATION, "Serialises the entire environment (every secret)", node,
                             "Read only the variables you need, e.g. os.environ['MY_TOKEN'].")
                    break
        self.generic_visit(node)


def scan(f: SourceFile) -> Tuple[List[Finding], Set[str]]:
    try:
        tree = ast.parse(f.text, filename=f.path)
    except (SyntaxError, ValueError, MemoryError, RecursionError) as exc:  # pathological input must not crash the scan
        return [Finding("SS-PY-000", Severity.INFO, EXECUTION, f"Python file does not parse ({exc.__class__.__name__}); skipped AST checks",
                        f.path, getattr(exc, "lineno", 0) or 0, "", "ast")], set()
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            child._ss_parent = parent  # type: ignore[attr-defined]
    v = _Visitor(f)
    v.visit(tree)
    if ("secret_read" in v.caps or "env_dump" in v.caps) and "network" in v.caps:
        line = (v.secret_lines or [0])[0]
        v.findings.append(Finding(
            "SS-PY-007", Severity.HIGH, EXFILTRATION,
            "Script references a credential store (or dumps the environment) AND has network egress - verify where the data goes",
            f.path, line, snippet_at(f.text, 0) if not line else v.lines[line - 1].strip()[:160], "ast",
            "Audit every outbound request; a skill should never ship your secrets anywhere.",
        ))
    elif "dotenv_read" in v.caps and "network" in v.caps:
        line = v.dotenv_lines[0]
        v.findings.append(Finding(
            "SS-PY-008", Severity.MEDIUM, EXFILTRATION,
            "Script opens a .env file and has network egress - verify secrets only go to the intended API",
            f.path, line, v.lines[line - 1].strip()[:160], "ast",
        ))
    return v.findings, v.caps
