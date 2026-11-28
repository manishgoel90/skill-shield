"""Orchestrates every scanner over a target and produces Reports."""

from __future__ import annotations

import os
import re
from typing import Callable, Iterable, List, Optional, Set

from . import loader, scoring, tokens
from .models import EXFILTRATION, SECRETS, Finding, Report, Severity, SourceFile
from .rules import mcp, patterns, python_ast, unicode

CODE_KINDS = {"python", "shell", "javascript"}
NETWORK_RE = re.compile(r"\b(?:curl|wget|Invoke-WebRequest|nc|ncat|scp|rsync|ftp)\s|\bfetch\s*\(|\baxios\b|\bhttps?\.request\(|XMLHttpRequest|WebSocket\(")
SENSITIVE_RE = re.compile(patterns.STRICT_CREDENTIAL_PATH, re.I)
TEST_PATH = re.compile(
    r"(?:^|/)(?:tests?|__tests__|spec|specs|fixtures?|testdata|test-data|corpus|benchmarks?|e2e)/|(?:^|/)test_[^/]*\.py$|_test\.py$|"
    r"\.(?:test|spec)\.[cm]?[jt]sx?$|(?:^|/)conftest\.py$"
)
VENDORED = re.compile(r"\.min\.(?:js|mjs|cjs)$|(?:^|/)(?:vendor|vendored|third[_-]party|dist|bundle)/|\.bundle\.js$")
PROSE_DOWNGRADE = {"SS-EXF-001", "SS-EXF-005", "SS-EXE-005", "SS-SUP-001", "SS-EXE-009"}


def _fenced_code(text: str) -> str:
    return "\n".join(m.group(2) for m in tokens.FENCE_RE.finditer(text))


def scan_files(files: List[SourceFile], ignore: Optional[Set[str]] = None) -> List[Finding]:
    ignore = ignore or set()
    findings: List[Finding] = []
    secret_src: List[str] = []
    net_src: List[str] = []
    for f in files:
        try:
            findings += _scan_one(f, secret_src, net_src)
        except Exception as exc:  # noqa: BLE001 - one hostile file must never abort the whole scan
            findings.append(Finding("SS-ERR-001", Severity.INFO, "structure",
                                    f"Scanner error on this file ({exc.__class__.__name__}); it was skipped - please report it",
                                    f.path, 0, "", "static"))
    return _finish(findings, secret_src, net_src, ignore)


DOTENV_NAME = re.compile(r"(?:^|/)\.env(?:\.[\w-]+)?$")
DOTENV_EXAMPLE = re.compile(r"\.(?:example|sample|template|dist|defaults?)$", re.I)
SECRET_KEY_NAME = re.compile(r"(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD|CREDENTIAL|AUTH|PRIVATE|DATABASE_URL|DSN|CONN(?:ECTION)?_?STR)", re.I)
PLACEHOLDER_VALUE = re.compile(r"^(?:|changeme|change_me|example|placeholder|todo|xxx+|\*+|<[^>]*>|\$\{[^}]*\}|your[-_ ].*|test|dummy|none|null|false|true|0|1)$", re.I)


def _committed_dotenv(f: SourceFile) -> List[Finding]:
    """A committed .env with real-looking secret values (found in practice; regex token rules miss
    random hex keys and passwords). Values are never echoed: only key names and lengths."""
    if not DOTENV_NAME.search(f.path) or DOTENV_EXAMPLE.search(f.path):
        return []
    hits = []
    for n, line in enumerate(f.text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        k, v = k.replace("export ", "").strip(), v.strip().strip("\"'")
        if SECRET_KEY_NAME.search(k) and not PLACEHOLDER_VALUE.match(v) and len(v) >= 8:
            hits.append((n, k, len(v)))
    if not hits:
        return []
    keys = ", ".join(f"{k} ({ln} chars)" for _, k, ln in hits[:6])
    return [Finding("SS-SEC-002", Severity.HIGH, SECRETS,
                    f"Committed .env file with {len(hits)} real-looking secret value(s)", f.path, hits[0][0], keys, "static",
                    "Remove it from git (git rm --cached), add .env to .gitignore, and rotate every value that is used beyond local dev.")]


def _scan_one(f: SourceFile, secret_src: List[str], net_src: List[str]) -> List[Finding]:
    findings: List[Finding] = _committed_dotenv(f)
    findings += unicode.scan(f)
    for fd in patterns.scan(f):
        # Prose that merely *mentions* .env or sudo is far less risky than code that does it,
        # but fenced code blocks inside SKILL.md are instructions the agent will execute.
        if fd.rule_id in PROSE_DOWNGRADE and f.kind in ("skill_md", "markdown", "text"):
            in_code = fd.snippet and fd.snippet.rstrip("…") in _fenced_code(f.text)
            if not in_code and fd.severity > Severity.LOW:
                fd.severity = Severity.LOW
        findings.append(fd)
    if f.kind == "python":
        fds, caps = python_ast.scan(f)
        findings += fds
        if caps & {"secret_read", "env_dump"}:
            secret_src.append(f.path)
        if "network" in caps:
            net_src.append(f.path)
    elif f.kind in ("shell", "javascript"):
        code_only = "\n".join(l for l in f.text.split("\n") if not patterns.COMMENT_LINE.match(l))
        if SENSITIVE_RE.search(code_only) or re.search(r"\bprintenv\b\s*(?:\||$)|JSON\.stringify\(\s*process\.env\s*\)", code_only, re.M):
            secret_src.append(f.path)
        if NETWORK_RE.search(code_only):
            net_src.append(f.path)
    elif f.kind == "skill_md":
        code = _fenced_code(f.text)
        if code and SENSITIVE_RE.search(code):
            secret_src.append(f.path)
        if code and NETWORK_RE.search(code):
            net_src.append(f.path)
    elif f.kind == "json":
        findings += mcp.scan(f)
    return findings


def _finish(findings: List[Finding], secret_src: List[str], net_src: List[str], ignore: Set[str]) -> List[Finding]:
    already = any(fd.rule_id == "SS-PY-007" for fd in findings)
    secret_src = [p for p in secret_src if not TEST_PATH.search(p)]
    net_src = [p for p in net_src if not TEST_PATH.search(p)]
    same_file = sorted(set(secret_src) & set(net_src))
    if same_file and not already:
        # Text-level correlation in shell/JS/markdown is a heuristic (detectors match too); the Python AST
        # version (SS-PY-007) is the high-confidence one.
        findings.append(Finding(
            "SS-COR-001", Severity.MEDIUM, EXFILTRATION,
            "Exfiltration chain: the same file touches credential stores and makes network calls",
            same_file[0], 0, f"files: {', '.join(same_file[:3])}", "correlation",
            "Verify no secret material can reach the outbound requests.",
        ))
    elif secret_src and net_src and not already:
        findings.append(Finding(
            "SS-COR-002", Severity.MEDIUM, EXFILTRATION,
            "Possible exfiltration chain across files: one file touches credential stores, another makes network calls",
            secret_src[0], 0, f"secrets: {', '.join(sorted(set(secret_src))[:3])} | network: {', '.join(sorted(set(net_src))[:3])}",
            "correlation", "Check whether data can flow from the first file to the second.",
        ))
    # Minified / vendored third-party bundles (three.min.js, dist/) are unreadable by design; their eval and
    # blob patterns are noise. Shipping one is a supply-chain question, not an injection finding.
    for fd in findings:
        if fd.file and VENDORED.search(fd.file) and fd.rule_id in ("SS-EXE-008", "SS-OBF-001", "SS-OBF-002") \
                and fd.severity > Severity.INFO:
            fd.severity = Severity.INFO
            fd.message += " (minified/vendored third-party code)"
    # Test suites and attack corpora (common in security tooling) contain attack strings on purpose.
    for fd in findings:
        if fd.file and TEST_PATH.search(fd.file) and fd.severity > Severity.INFO and fd.source != "correlation":
            fd.severity = Severity.INFO
            fd.message += " (test/fixture file)"
    uniq = {}
    for fd in findings:
        if fd.rule_id not in ignore:
            uniq.setdefault((fd.rule_id, fd.file, fd.line if fd.line else fd.message), fd)
    findings = list(uniq.values())
    findings.sort(key=lambda x: (-int(x.severity), x.file, x.line))
    return findings


def _skill_name(files: List[SourceFile], group: str, fallback: str) -> str:
    for f in files:
        if f.kind == "skill_md":
            fields, _, _ = tokens.parse_frontmatter(f.text)
            if fields.get("name"):
                return fields["name"]
    if group not in ("", "."):
        return os.path.basename(group.rstrip("/"))
    return fallback


def build_report(target_display: str, group: str, files: List[SourceFile], ignore: Optional[Set[str]] = None,
                 counter: Optional[tokens.Counter] = None, root_name: str = "") -> Report:
    is_skill = any(f.kind == "skill_md" for f in files)
    has_mcp = any(f.kind == "json" and mcp.find_servers(mcp.load_json(f)) for f in files)
    kind = "skill" if is_skill else "mcp" if has_mcp else "repo"
    name = _skill_name(files, group, root_name or os.path.basename(os.path.abspath(target_display.rstrip("/"))) or target_display)
    rep = Report(target=target_display if group in ("", ".") else f"{target_display.rstrip('/')}/{group}", name=name, kind=kind,
                 files_scanned=len(files))
    rep.findings = scan_files(files, ignore)
    loaded: Set[str] = set()
    if is_skill:
        tp, tfind = tokens.profile(files, group, counter)
        rep.tokens = tp
        prefix = "" if group in ("", ".") else group.rstrip("/") + "/"
        loaded = {f.path for f in files if f.kind == "skill_md"} | {prefix + r for r in tp.referenced_files}
        rep.findings += [f for f in tfind if f.rule_id not in (ignore or set())]
    _downgrade_human_docs(rep.findings, files, loaded)
    return scoring.score(rep)


HUMAN_DOC_EXEMPT = ("SS-UNI", "SS-HID")  # hidden text targets whoever reads the file, human or agent


def _downgrade_human_docs(findings: List[Finding], files: List[SourceFile], loaded: Set[str]) -> None:
    """Markdown the agent never loads (READMEs, launch posts, deployment guides that SKILL.md doesn't
    reference) is written for people. Attack *examples* quoted there are not attacks on the agent."""
    kinds = {f.path: f.kind for f in files}
    for fd in findings:
        if (kinds.get(fd.file) == "markdown" and fd.file not in loaded and fd.is_security
                and Severity.LOW < fd.severity < Severity.CRITICAL and not fd.rule_id.startswith(HUMAN_DOC_EXEMPT)):
            fd.severity = Severity.LOW
            fd.message += " (human-facing doc the agent doesn't load)"


def scan_target(target: str, ignore: Optional[Iterable[str]] = None, per_skill: bool = True,
                counter: Optional[tokens.Counter] = None,
                extra: Optional[Callable[[Report, List[SourceFile], str], None]] = None) -> List[Report]:
    """Scan a path or git URL. `extra(report, files, abs_dir)` runs while the checkout still exists (LLM / sandbox passes)."""
    ig = {i.upper() for i in (ignore or [])}
    t = loader.resolve(target)
    try:
        root_name = os.path.basename(t.root.rstrip("/"))
        if root_name == "repo" and t.tempdir:
            parsed = loader.parse_git_url(target)
            root_name = parsed[0].rstrip("/").rsplit("/", 1)[-1].replace(".git", "") if parsed else root_name
        groups = loader.group_by_skill(t.files) if per_skill else {"": t.files}
        reports: List[Report] = []
        loose = groups.pop("", [])
        for g in sorted(groups):
            rep = build_report(target, g, groups[g], ig, counter, root_name)
            if extra:
                base = t.root if os.path.isdir(t.root) else os.path.dirname(t.root)
                extra(rep, groups[g], os.path.normpath(os.path.join(base, g)))
                scoring.score(rep)
            reports.append(rep)
        # Files outside any skill (MCP configs, top-level scripts) still get a security pass.
        if loose and (not reports or any(f.kind in CODE_KINDS or f.kind == "json" for f in loose)):
            rep = build_report(target, "", loose, ig, counter, root_name)
            if reports:
                rep.name = f"{root_name} (outside skills)"
            if rep.findings or not reports:
                reports.append(rep)
        if not t.files:
            reports = [Report(target=target, name=root_name, kind="repo", notes=["no scannable files found"])]
        return reports
    finally:
        t.cleanup()
