"""Summarise `skill-shield scan -f json` output (stdin) in a few lines for the session context."""
import json
import sys

try:
    reports = json.load(sys.stdin)["reports"]
except Exception:
    print("- skill-shield: scan failed.")
    sys.exit(0)

always = sum(r["tokens"]["always_loaded"] for r in reports)
print(f"- skill-shield: {len(reports)} skills scanned, {always} always-loaded tokens per session.")
for r in reports:
    t, sev = r["tokens"], r["summary"]["severity_counts"]
    notes = []
    bad = sev.get("critical", 0) + sev.get("high", 0)
    if bad:
        notes.append(f"{bad} critical/high findings")
    if t["on_trigger"] > 2000:
        notes.append(f"{t['on_trigger']} tok on trigger")
    if t["compressible_tokens"] > 200:
        notes.append(f"~{t['compressible_tokens']} tok compressible")
    if notes:
        print(f"  - {r['name']} (grade {r['grade']}): " + ", ".join(notes))
