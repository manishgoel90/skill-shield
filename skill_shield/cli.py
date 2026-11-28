"""Command-line interface.

    skill-shield scan <path|github-url>...      scorecard for each skill / MCP config
    skill-shield audit --list targets.txt        batch-audit many repos into one Markdown table
    skill-shield compress <skill-dir> --out DIR  write a token-optimised copy of a skill
    skill-shield rules                           list every detection rule
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import Dict, List, Optional

from . import __version__, report, scanner
from .models import Report, Severity, SourceFile

FORMATS = ("text", "json", "markdown", "sarif")


def _write(text: str, path: Optional[str]) -> None:
    if path:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text if text.endswith("\n") else text + "\n")
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")


def _extra_passes(args: argparse.Namespace):
    if not (args.llm or args.sandbox):
        return None

    def run(rep: Report, files: List[SourceFile], abs_dir: str) -> None:
        if args.llm:
            from . import llm

            try:
                rep.findings += llm.review(files, args.llm_model)
            except Exception as exc:  # noqa: BLE001 - report, don't crash the scan
                rep.notes.append(f"llm pass failed: {exc}")
        if args.sandbox and os.path.isdir(abs_dir):
            from . import sandbox

            try:
                events, fnds, notes = sandbox.run(abs_dir, allow_local=args.allow_local, timeout=args.sandbox_timeout)
                rep.trace, rep.notes = events, rep.notes + notes
                rep.findings += fnds
            except sandbox.SandboxUnavailable as exc:
                rep.notes.append(f"sandbox skipped: {exc}")
        rep.findings.sort(key=lambda x: (-int(x.severity), x.file, x.line))

    return run


def _counter(args: argparse.Namespace):
    if not getattr(args, "exact_tokens", False):
        return None
    from .tokens import anthropic_counter

    try:
        return anthropic_counter()
    except Exception as exc:  # noqa: BLE001
        print(f"skill-shield: --exact-tokens unavailable ({exc}); using local estimate", file=sys.stderr)
        return None


def render(reports: List[Report], fmt: str, verbose: bool = False) -> str:
    if fmt == "json":
        return report.render_json(reports)
    if fmt == "markdown":
        return report.render_markdown(reports)
    if fmt == "sarif":
        return report.render_sarif(reports)
    return report.render_text(reports, color=report.use_color() and not os.environ.get("SKILL_SHIELD_NO_COLOR"), verbose=verbose)


def cmd_scan(args: argparse.Namespace) -> int:
    reports: List[Report] = []
    counter = _counter(args)
    for t in args.targets:
        try:
            reports += scanner.scan_target(t, ignore=args.ignore, per_skill=not args.whole, counter=counter, extra=_extra_passes(args))
        except (FileNotFoundError, RuntimeError) as exc:
            print(f"skill-shield: {exc}", file=sys.stderr)
            return 2
    _write(render(reports, args.format, args.verbose), args.output)
    if args.badge and reports:
        worst = min(reports, key=lambda r: (r.security_score, r.token_score))
        _write(report.render_badge(worst), args.badge)
    threshold = Severity.parse(args.fail_on) if args.fail_on != "none" else None
    if threshold is not None and any(f.severity >= threshold and f.is_security for r in reports for f in r.findings):
        return 1
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    targets: List[str] = list(args.targets)
    if args.list:
        with open(args.list, encoding="utf-8") as fh:
            targets += [l.strip() for l in fh if l.strip() and not l.lstrip().startswith("#")]
    rows: List[Report] = []
    by_target: Dict[str, List[Report]] = {}
    errors: Dict[str, str] = {}
    for i, line in enumerate(targets, 1):
        # "URL /local/checkout" scans the checkout but reports it under the URL (lets you cache clones).
        parts = line.split()
        t, local = (parts[0], parts[1]) if len(parts) == 2 else (line, None)
        print(f"[{i}/{len(targets)}] {t}", file=sys.stderr)
        try:
            found = scanner.scan_target(local or t, ignore=args.ignore)
            if local:
                for r in found:
                    r.target = r.target.replace(local.rstrip("/"), t.rstrip("/"), 1)
            reps = [r for r in found if r.kind == "skill" or not args.skills_only]
            by_target[t] = reps
            rows += reps
        except Exception as exc:  # noqa: BLE001 - keep going through the list
            errors[t] = str(exc).splitlines()[0] if str(exc) else exc.__class__.__name__
    if args.format == "json":
        _write(report.render_json(rows), args.output)
    elif args.by_repo:
        _write(report.render_repo_table(by_target, errors), args.output)
    else:
        _write(report.render_audit_table(rows, errors), args.output)
    if args.details:
        _write(report.render_markdown(rows), args.details)
    if args.json_out:
        _write(report.render_json(rows), args.json_out)
    return 0


def cmd_compress(args: argparse.Namespace) -> int:
    from .compress import compress_skill

    if not os.path.exists(os.path.join(args.skill, "SKILL.md")):
        print("skill-shield: no SKILL.md in that directory", file=sys.stderr)
        return 2
    try:
        stats = compress_skill(args.skill, args.out, args.extract_over)
    except ValueError as exc:
        print(f"skill-shield: {exc}", file=sys.stderr)
        return 2
    pct = (100 * stats["saved"] / stats["before"]) if stats["before"] else 0
    print(f"SKILL.md body: {stats['before']:,} -> {stats['after']:,} tokens (-{stats['saved']:,}, {pct:.0f}%); "
          f"{stats['extracted_files']} code block(s) moved to references/. Output: {args.out}")
    return 0


def cmd_rules(args: argparse.Namespace) -> int:
    from .rules.patterns import RULES

    extra = [
        ("SS-UNI-001", "critical", "hidden-text", "Unicode tag characters (ASCII smuggling)"),
        ("SS-UNI-002", "high", "hidden-text", "Variation-selector smuggling"),
        ("SS-UNI-003", "high", "hidden-text", "Bidirectional override (Trojan Source)"),
        ("SS-UNI-004", "medium", "hidden-text", "Zero-width characters"),
        ("SS-UNI-005", "medium", "hidden-text", "Latin/Cyrillic homoglyphs"),
        ("SS-HID-001", "high", "injection", "Instructions hidden in HTML comments"),
        ("SS-HID-002", "high", "injection", "Text hidden with CSS / hidden attribute"),
        ("SS-PY-001", "critical", "obfuscation", "exec/eval of a decoded payload (AST)"),
        ("SS-PY-002", "high", "execution", "exec/eval on dynamic input (AST)"),
        ("SS-PY-003", "medium", "obfuscation", "Dynamic import (AST)"),
        ("SS-PY-004", "medium", "execution", "pickle/marshal deserialisation (AST)"),
        ("SS-PY-005", "medium", "execution", "Shell command built from variables (AST)"),
        ("SS-PY-006", "high", "exfiltration", "Serialises entire os.environ (AST)"),
        ("SS-PY-007", "critical", "exfiltration", "Reads secrets + network egress in one script (AST)"),
        ("SS-COR-001", "high", "exfiltration", "Secret access + network calls across the skill"),
        ("SS-MCP-001", "medium", "supply-chain", "Unpinned npx/uvx MCP server package"),
        ("SS-MCP-002", "high", "execution", "MCP server launched via inline shell"),
        ("SS-MCP-003", "high", "permissions", "Docker MCP server with host access"),
        ("SS-MCP-004", "high", "secrets", "Hard-coded secret in MCP env/headers"),
        ("SS-MCP-005", "medium", "exfiltration", "Remote MCP server over plaintext HTTP"),
        ("SS-MCP-006", "high", "exfiltration", "Remote MCP server on a capture/tunnel host"),
        ("SS-MCP-007", "high", "injection", "Tool poisoning in tool descriptions"),
        ("SS-TOK-001..011", "info-medium", "bloat/structure", "Frontmatter, size, progressive disclosure, filler, duplication"),
        ("SS-BOX-001..005", "medium-critical", "sandbox", "Runtime behaviour observed in the sandbox dry-run"),
        ("SS-LLM-001", "varies", "injection", "Semantic prompt-injection review (optional, --llm)"),
    ]
    rows = [(r.id, r.severity.label, r.category, r.title) for r in RULES] + extra
    for rid, sev, cat, title in sorted(rows):
        print(f"{rid:16} {sev:15} {cat:14} {title}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="skill-shield", description="Security scanner & token-bloat auditor for Agent Skills and MCP servers.")
    p.add_argument("--version", action="version", version=f"skill-shield {__version__}")
    sub = p.add_subparsers(dest="cmd")

    s = sub.add_parser("scan", help="scan skills / MCP configs (local path or GitHub URL)")
    s.add_argument("targets", nargs="+")
    s.add_argument("-f", "--format", choices=FORMATS, default="text")
    s.add_argument("-o", "--output")
    s.add_argument("--fail-on", default="high", choices=["none", "low", "medium", "high", "critical"],
                   help="exit 1 if any security finding is at or above this severity (default: high)")
    s.add_argument("--ignore", action="append", default=[], metavar="RULE", help="suppress a rule id (repeatable)")
    s.add_argument("--whole", action="store_true", help="treat the target as one unit instead of one report per SKILL.md")
    s.add_argument("--verbose", "-v", action="store_true")
    s.add_argument("--badge", metavar="FILE.svg", help="also write an SVG grade badge")
    s.add_argument("--exact-tokens", action="store_true", help="exact counts via Anthropic count_tokens (needs anthropic SDK + key)")
    s.add_argument("--llm", action="store_true", help="add a semantic prompt-injection review with Claude (needs anthropic SDK + key)")
    s.add_argument("--llm-model", default="claude-opus-5-5")
    s.add_argument("--sandbox", action="store_true", help="dry-run scripts in a network-isolated Docker sandbox with honeytokens")
    s.add_argument("--allow-local", action="store_true", help="without Docker, trace Python scripts locally with audit hooks (not a security boundary)")
    s.add_argument("--sandbox-timeout", type=int, default=20)
    s.set_defaults(func=cmd_scan)

    a = sub.add_parser("audit", help="batch-audit many targets into one Markdown table")
    a.add_argument("targets", nargs="*")
    a.add_argument("--list", help="file with one path/URL per line")
    a.add_argument("-f", "--format", choices=["markdown", "json"], default="markdown")
    a.add_argument("-o", "--output")
    a.add_argument("--details", metavar="FILE.md", help="also write per-skill finding details")
    a.add_argument("--ignore", action="append", default=[])
    a.add_argument("--json-out", metavar="FILE.json", help="also write full JSON results")
    a.add_argument("--by-repo", action="store_true", help="one summary row per repository instead of one per skill")
    a.add_argument("--skills-only", action="store_true", help="omit non-skill rows (loose scripts, MCP configs)")
    a.set_defaults(func=cmd_audit)

    c = sub.add_parser("compress", help="write a token-optimised copy of a skill")
    c.add_argument("skill")
    c.add_argument("--out", required=True)
    c.add_argument("--extract-over", type=int, default=40, help="move fenced code blocks longer than N lines into references/")
    c.set_defaults(func=cmd_compress)

    r = sub.add_parser("rules", help="list detection rules")
    r.set_defaults(func=cmd_rules)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
