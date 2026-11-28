"""Turn findings + token profile into 0-100 scores and A-F grades."""

from __future__ import annotations

from .models import Report, Severity

SEC_PENALTY = {Severity.CRITICAL: 45, Severity.HIGH: 20, Severity.MEDIUM: 6, Severity.LOW: 2, Severity.INFO: 0}
SEC_CAP = {Severity.CRITICAL: 100, Severity.HIGH: 60, Severity.MEDIUM: 30, Severity.LOW: 10, Severity.INFO: 0}
TOK_PENALTY = {Severity.CRITICAL: 30, Severity.HIGH: 20, Severity.MEDIUM: 10, Severity.LOW: 4, Severity.INFO: 1}


def letter(score: int) -> str:
    return "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 50 else "F"


def score(report: Report) -> Report:
    # Security: per-severity penalties, each bucket capped so 30 noisy LOWs can't outweigh one CRITICAL.
    # Critical/high count per occurrence; medium/low count once per distinct rule, so a big repo isn't
    # penalised for repeating the same reviewable pattern in many files.
    buckets = {s: 0 for s in Severity}
    seen = set()
    for f in report.findings:
        if not f.is_security:
            continue
        if f.severity <= Severity.MEDIUM:
            if (f.rule_id, f.severity) in seen:
                continue
            seen.add((f.rule_id, f.severity))
        buckets[f.severity] += SEC_PENALTY[f.severity]
    penalty = sum(min(v, SEC_CAP[s]) for s, v in buckets.items())
    sec = max(0, 100 - penalty)
    sev_present = {f.severity for f in report.findings if f.is_security}
    if Severity.CRITICAL in sev_present:
        sec = min(sec, 30)
    elif Severity.HIGH in sev_present:
        sec = min(sec, 74)
    report.security_score = sec
    report.security_grade = letter(sec)

    # Token efficiency
    tok = 100
    for f in report.findings:
        if not f.is_security:
            tok -= TOK_PENALTY[f.severity]
    tp = report.tokens
    if tp:
        if tp.always_loaded > 250:
            tok -= min(15, (tp.always_loaded - 250) // 20)
        if tp.on_trigger > 2000:
            tok -= min(25, (tp.on_trigger - 2000) // 200)
    tok = max(0, min(100, tok))
    report.token_score = tok
    report.token_grade = letter(tok)

    # Overall: security dominates, and you can never score above your security grade.
    overall = round(sec * 0.75 + tok * 0.25)
    overall = min(overall, sec + 5)
    report.grade = letter(overall)
    return report
