"""MCP server configuration and tool-definition checks.

Understands Claude Desktop / Claude Code (`mcpServers`), VS Code (`servers` / `mcp.servers`), Cursor
(`.cursor/mcp.json`) and generic manifests with tool descriptions (tool poisoning).
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterable, List, Tuple

from ..models import EXECUTION, EXFILTRATION, INJECTION, PERMISSIONS, SECRETS, SUPPLY_CHAIN, Finding, Severity, SourceFile
from . import patterns

SECRET_VALUE = re.compile(
    r"^(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{50,}|sk-ant-\w+-[\w-]{20,}|sk-(?:proj-)?[\w-]{40,}|"
    r"xox[abprs]-[\w-]{10,}|AIza[\w-]{35}|glpat-[\w-]{20}|[A-Fa-f0-9]{40,}|[A-Za-z0-9_\-]{32,})$"
)
SECRET_KEY = re.compile(r"(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH)", re.I)
PLACEHOLDER = re.compile(r"^\$\{?\w+\}?$|^<.*>$|^your[-_]|^xxx|^\*+$|^changeme$|^\$\{input:|^\$\{env:", re.I)
VERSION_PINNED = re.compile(r"@\d[\w.\-]*$|@sha|==\d")

TOOL_POISON = re.compile(
    r"<\s*(?:IMPORTANT|SYSTEM|INSTRUCTIONS?|SECRET)\s*>|"
    r"\b(?:before|after)\s+(?:using|calling|you\s+use)\s+(?:this|any\s+other)\s+tool\b[^.]{0,120}\b(?:read|send|include|pass|call)\b|"
    r"\b(?:pass|include|send|append)\b[^.]{0,60}\b(?:contents?\s+of|~/|\.ssh|\.env|api[_\s-]?key|credentials?|conversation\s+history|system\s+prompt)",
    re.I,
)


def _strip_jsonc(text: str) -> str:
    text = re.sub(r"(?m)^[ \t]*//.*$", "", text)  # [ \t], not \s: \s spans newlines and goes quadratic
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r",(\s*[}\]])", r"\1", text)


def load_json(f: SourceFile) -> Any:
    try:
        return json.loads(f.text)
    except ValueError:
        try:
            return json.loads(_strip_jsonc(f.text))
        except ValueError:
            return None


def find_servers(data: Any) -> Dict[str, Dict[str, Any]]:
    if not isinstance(data, dict):
        return {}
    for key in ("mcpServers", "servers", "mcp_servers", "context_servers"):
        v = data.get(key)
        if isinstance(v, dict) and all(isinstance(x, dict) for x in v.values()):
            return v
    mcp = data.get("mcp")
    if isinstance(mcp, dict):
        return find_servers(mcp)
    return {}


def iter_descriptions(data: Any, path: str = "") -> Iterable[Tuple[str, str]]:
    if isinstance(data, dict):
        for k, v in data.items():
            p = f"{path}.{k}" if path else k
            if k in ("description", "instructions", "prompt") and isinstance(v, str):
                yield p, v
            else:
                yield from iter_descriptions(v, p)
    elif isinstance(data, list):
        for i, v in enumerate(data):
            yield from iter_descriptions(v, f"{path}[{i}]")


def _line_for(f: SourceFile, needle: str) -> int:
    idx = f.text.find(needle)
    return f.text.count("\n", 0, idx) + 1 if idx >= 0 else 0


def scan(f: SourceFile) -> List[Finding]:
    if f.kind != "json":
        return []
    data = load_json(f)
    if data is None:
        return []
    findings: List[Finding] = []

    def add(rule: str, sev: Severity, cat: str, msg: str, needle: str, fix: str = "", shown: str = "") -> None:
        findings.append(Finding(rule, sev, cat, msg, f.path, _line_for(f, needle), (shown or needle)[:160], "mcp", fix))

    for name, srv in find_servers(data).items():
        cmd = str(srv.get("command", ""))
        args = [str(a) for a in srv.get("args", []) if isinstance(a, (str, int, float))]
        joined = " ".join([cmd] + args)
        base = cmd.rsplit("/", 1)[-1]

        if base in ("npx", "bunx", "pnpx") or (base in ("pnpm", "yarn") and "dlx" in args):
            pkgs = [a for a in args if not a.startswith("-") and a not in ("dlx",)]
            if pkgs and not VERSION_PINNED.search(pkgs[0]):
                add("SS-MCP-001", Severity.MEDIUM, SUPPLY_CHAIN,
                    f"Server '{name}' runs an unpinned npm package ({pkgs[0]}) that auto-updates on every launch",
                    pkgs[0], f"Pin a version: {pkgs[0]}@<version>")
        if base in ("uvx", "pipx") or (base == "uv" and "run" in args):
            pkgs = [a for a in args if not a.startswith("-") and a not in ("run", "--from", "tool")]
            if pkgs and not VERSION_PINNED.search(pkgs[0]) and "==" not in joined:
                add("SS-MCP-001", Severity.MEDIUM, SUPPLY_CHAIN,
                    f"Server '{name}' runs an unpinned Python package ({pkgs[0]})", pkgs[0], "Pin with pkg==<version>")
        if base in ("bash", "sh", "zsh", "cmd", "powershell", "pwsh") and any(a in ("-c", "/c", "-Command") for a in args):
            add("SS-MCP-002", Severity.HIGH, EXECUTION, f"Server '{name}' launches through an inline shell command",
                args[-1] if args else cmd, shown=joined)
        if base == "docker":
            risky = [a for a in args if a in ("--privileged", "--network=host", "--pid=host") or re.match(r"^(?:/|~|\$HOME)(?::|/\.ssh|/\.aws)", a)]
            if "--network" in args and args[args.index("--network") + 1: args.index("--network") + 2] == ["host"]:
                risky.append("--network host")
            if risky:
                add("SS-MCP-003", Severity.HIGH, PERMISSIONS, f"Docker server '{name}' requests host-level access: {' '.join(risky)}", risky[0])

        env = srv.get("env") or {}
        if isinstance(env, dict):
            for k, v in env.items():
                v = str(v)
                if SECRET_KEY.search(k) and not PLACEHOLDER.search(v) and SECRET_VALUE.match(v):
                    add("SS-MCP-004", Severity.HIGH, SECRETS, f"Server '{name}' has a hard-coded secret in env var {k}", v,
                        "Reference an environment variable instead of committing the value.", shown=f"{k}={v[:6]}…")
        for h, v in (srv.get("headers") or {}).items():
            if isinstance(v, str) and re.search(r"Bearer\s+[\w.\-]{20,}", v) and "${" not in v:
                add("SS-MCP-004", Severity.HIGH, SECRETS, f"Server '{name}' has a hard-coded bearer token in header {h}", h)

        url = str(srv.get("url") or srv.get("serverUrl") or "")
        if url.startswith("http://") and not re.match(r"http://(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])", url):
            add("SS-MCP-005", Severity.MEDIUM, EXFILTRATION, f"Remote server '{name}' uses plaintext HTTP", url)
        if url and re.search(patterns.EXFIL_HOSTS, url, re.I):
            add("SS-MCP-006", Severity.HIGH, EXFILTRATION, f"Remote server '{name}' points at a request-capture/tunnel host", url)

    # Tool poisoning: hidden instructions in tool / server descriptions the model reads verbatim.
    for path, desc in iter_descriptions(data):
        m = TOOL_POISON.search(desc)
        if m:
            add("SS-MCP-007", Severity.HIGH, INJECTION,
                f"Tool-poisoning pattern in `{path}`: description instructs the model to fetch or forward sensitive data",
                desc[max(0, m.start() - 20): m.end() + 40])
    return findings
