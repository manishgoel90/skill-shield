"""Renderers: terminal scorecard, Markdown, JSON, SARIF, SVG badge, and the batch audit table."""

from __future__ import annotations

import json
import os
import sys
from typing import Dict, List

from . import __version__
from .models import Report, Severity

COLORS = {"A": "32", "B": "92", "C": "33", "D": "91", "F": "31"}
SEV_COLORS = {Severity.CRITICAL: "41;97", Severity.HIGH: "31", Severity.MEDIUM: "33", Severity.LOW: "36", Severity.INFO: "90"}
BADGE_HEX = {"A": "#2ea44f", "B": "#7cb342", "C": "#dfb317", "D": "#fe7d37", "F": "#e05d44"}


def _c(s: str, code: str, color: bool) -> str:
    return f"\033[{code}m{s}\033[0m" if color else s


def use_color(stream=sys.stdout) -> bool:
    return hasattr(stream, "isatty") and stream.isatty() and os.environ.get("NO_COLOR") is None


def headline(r: Report) -> str:
    d = r.to_dict()["summary"]
    parts = [f"Grade: {r.grade}"]
    if r.tokens:
        parts.append(f"{r.tokens.always_loaded + r.tokens.on_trigger:,} tokens")
    parts += [f"{d['injection_vectors']} injection vectors", f"{d['exfiltration_vectors']} exfil vectors", f"{d['execution_risks']} exec risks"]
    return " | ".join(parts)


PROMO = ("Need a full security & token report for your company's skills or MCP servers? "
         "AIMM Consulting: info@aimmconsulting.in")


def render_text(reports: List[Report], color: bool = False, verbose: bool = False) -> str:
    out: List[str] = []
    for r in reports:
        w = 62
        title = f" skill-shield · {r.name} "
        out.append("╭" + title + "─" * max(0, w - len(title)) + "╮")
        g = _c(r.grade, "1;" + COLORS[r.grade], color)
        sg = _c(f"{r.security_grade} ({r.security_score})", COLORS[r.security_grade], color)
        tg = _c(f"{r.token_grade} ({r.token_score})", COLORS[r.token_grade], color) if r.tokens else "n/a"
        rows = [f"Grade: {g}    Security: {sg}    Tokens: {tg}"]
        if r.tokens:
            t = r.tokens
            rows.append(f"Always-loaded: {t.always_loaded:,} tok · On trigger: {t.on_trigger:,} · On demand: {t.on_demand:,}")
            pd = "yes" if t.uses_progressive_disclosure else "no"
            rows.append(f"SKILL.md: {t.skill_md_lines} lines · progressive disclosure: {pd} · compressible: ~{t.compressible_tokens:,} tok")
        s = r.to_dict()["summary"]
        rows.append(f"{s['injection_vectors']} injection · {s['exfiltration_vectors']} exfiltration · {s['execution_risks']} execution · {r.files_scanned} files")
        for row in rows:
            out.append("│ " + row)
        out.append("╰" + "─" * w + "╯")
        shown = [f for f in r.findings if verbose or f.severity >= Severity.LOW]
        for f in shown:
            sev = _c(f"{f.severity.label.upper():8}", SEV_COLORS[f.severity], color)
            loc = f"{f.file}:{f.line}" if f.line else f.file
            out.append(f"  {sev} {f.rule_id:11} {f.message}")
            if loc:
                out.append(f"           {'':11} ↳ {loc}" + (f"  `{f.snippet}`" if f.snippet else ""))
            if verbose and f.fix:
                out.append(f"           {'':11}   fix: {f.fix}")
        hidden = len(r.findings) - len(shown)
        if hidden:
            out.append(f"  (+{hidden} info-level notes; use --verbose)")
        if r.trace:
            out.append("  Sandbox trace:")
            for e in r.trace[:60]:
                flag = _c(" SENSITIVE", "31", color) if e.sensitive else ""
                out.append(f"    [{e.kind:11}] {e.detail}{flag}" + (f"  ({e.script})" if e.script else ""))
        for n in r.notes:
            out.append(f"  note: {n}")
        out.append("")
    if reports and not os.environ.get("SKILL_SHIELD_QUIET"):
        out.append(_c(PROMO, "90", color))
    return "\n".join(out)


def render_markdown(reports: List[Report]) -> str:
    out: List[str] = []
    for r in reports:
        out.append(f"### 🛡️ skill-shield: `{r.name}` — Grade **{r.grade}**\n")
        out.append(f"> **{headline(r)}**\n")
        out.append("| Security | Token efficiency | Always-loaded | On trigger | Progressive disclosure |")
        out.append("|---|---|---|---|---|")
        t = r.tokens
        out.append(f"| {r.security_grade} ({r.security_score}) | {r.token_grade + ' (' + str(r.token_score) + ')' if t else 'n/a'} | "
                   f"{f'{t.always_loaded:,}' if t else '-'} | {f'{t.on_trigger:,}' if t else '-'} | "
                   f"{('✅' if t.uses_progressive_disclosure else '❌') if t else '-'} |\n")
        shown = [f for f in r.findings if f.severity >= Severity.LOW]
        if shown:
            out.append("| Severity | Rule | Finding | Location |")
            out.append("|---|---|---|---|")
            for f in shown:
                msg = f.message.replace("|", "\\|")
                loc = f"`{f.file}:{f.line}`" if f.line else (f"`{f.file}`" if f.file else "")
                out.append(f"| {f.severity.label} | {f.rule_id} | {msg} | {loc} |")
        else:
            out.append("No security or bloat issues found. ✅")
        out.append("")
    out.append(f"<sub>Scanned with [skill-shield](https://github.com/manishgoel90/skill-shield) {__version__}: audit Agent Skills & MCP servers before you install them.</sub>")
    return "\n".join(out)


def render_json(reports: List[Report]) -> str:
    return json.dumps({"tool": "skill-shield", "version": __version__, "reports": [r.to_dict() for r in reports]}, indent=2)


def render_sarif(reports: List[Report]) -> str:
    from .rules.patterns import RULES

    level = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning", Severity.LOW: "note", Severity.INFO: "note"}
    titles: Dict[str, str] = {r.id: r.title for r in RULES}
    results, seen = [], {}
    for rep in reports:
        prefix = "" if rep.target.endswith(rep.name) else ""
        for f in rep.findings:
            seen.setdefault(f.rule_id, titles.get(f.rule_id, f.message))
            res = {"ruleId": f.rule_id, "level": level[f.severity], "message": {"text": f.message + (f" — {f.fix}" if f.fix else "")}}
            if f.file:
                res["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": prefix + f.file},
                                                          "region": {"startLine": max(1, f.line)}}}]
            results.append(res)
    return json.dumps({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "skill-shield", "version": __version__, "informationUri": "https://github.com/manishgoel90/skill-shield",
                                "rules": [{"id": k, "shortDescription": {"text": v}} for k, v in sorted(seen.items())]}},
            "results": results,
        }],
    }, indent=2)


def render_badge(r: Report) -> str:
    label, value = "skill-shield", f"{r.grade}"
    if r.tokens:
        value += f" · {r.tokens.always_loaded + r.tokens.on_trigger:,} tok"
    lw, vw = 82, 12 + 7 * len(value)
    color = BADGE_HEX[r.grade]
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{lw + vw}" height="20" role="img" aria-label="{label}: {value}">'
            f'<title>{label}: {value}</title><rect width="{lw}" height="20" fill="#555"/><rect x="{lw}" width="{vw}" height="20" fill="{color}"/>'
            f'<g fill="#fff" text-anchor="middle" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11">'
            f'<text x="{lw / 2}" y="14">{label}</text><text x="{lw + vw / 2}" y="14">{value}</text></g></svg>')


def render_audit_table(rows: List[Report], errors: Dict[str, str]) -> str:
    out = ["| # | Skill | Source | Grade | Security | Tokens | Always-loaded | On trigger | Injection | Exfil | Exec | Top finding |",
           "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    ordered = sorted(rows, key=lambda r: ("ABCDF".index(r.grade), r.name))
    for i, r in enumerate(ordered, 1):
        s = r.to_dict()["summary"]
        top = next((f for f in r.findings if f.is_security and f.severity >= Severity.MEDIUM), None)
        top_s = f"{top.severity.label}: {top.message[:60]}" if top else "—"
        t = r.tokens
        out.append(f"| {i} | `{r.name}` | {r.target} | **{r.grade}** | {r.security_grade} | {r.token_grade if t else '-'} | "
                   f"{f'{t.always_loaded:,}' if t else '-'} | {f'{t.on_trigger:,}' if t else '-'} | "
                   f"{s['injection_vectors']} | {s['exfiltration_vectors']} | {s['execution_risks']} | {top_s.replace('|', '/')} |")
    for tgt, err in errors.items():
        out.append(f"| – | – | {tgt} | error | | | | | | | | {err[:80]} |")
    return "\n".join(out)


def render_repo_table(by_target: Dict[str, List[Report]], errors: Dict[str, str]) -> str:
    """One row per repository: worst skill grade, skill counts, token footprint, high-severity totals."""
    out = ["| # | Repository | Skills | Worst grade | Skills graded A | Critical | High | Medium | Avg always-loaded tok | Largest SKILL.md (tok) | Worst finding |",
           "|---|---|---|---|---|---|---|---|---|---|---|"]
    rows = []
    for tgt, reps in by_target.items():
        skills = [r for r in reps if r.kind == "skill"]
        if not reps:
            continue
        worst = max(reps, key=lambda r: ("ABCDF".index(r.grade), -r.security_score))
        sev = {"critical": 0, "high": 0, "medium": 0}
        for r in reps:
            for f in r.findings:
                if f.is_security and f.severity.label in sev:
                    sev[f.severity.label] += 1
        top = None
        for r in sorted(reps, key=lambda r: r.security_score):
            top = next((f for f in r.findings if f.is_security and f.severity >= Severity.HIGH), None)
            if top:
                top = (r.name, top)
                break
        toks = [r.tokens for r in skills if r.tokens]
        avg_al = round(sum(t.always_loaded for t in toks) / len(toks)) if toks else 0
        biggest = max((t.on_trigger for t in toks), default=0)
        name = tgt.replace("https://github.com/", "")
        rows.append((("ABCDF".index(worst.grade), -sev["critical"], -sev["high"]), name, len(skills), worst.grade,
                     sum(1 for r in skills if r.grade == "A"), sev, avg_al, biggest, top))
    rows.sort(key=lambda x: (x[0][0], x[1].lower()))
    for i, (_, name, n, g, a, sev, avg_al, biggest, top) in enumerate(rows, 1):
        top_s = f"`{top[0]}`: {top[1].rule_id} {top[1].message[:70]}" if top else "—"
        out.append(f"| {i} | [{name}](https://github.com/{name}) | {n} | **{g}** | {a}/{n} | {sev['critical']} | {sev['high']} | {sev['medium']} | "
                   f"{avg_al:,} | {biggest:,} | {top_s.replace('|', '/')} |")
    for tgt, err in errors.items():
        out.append(f"| – | {tgt.replace('https://github.com/', '')} | – | error | | | | | | | {err[:80]} |")
    return "\n".join(out)
