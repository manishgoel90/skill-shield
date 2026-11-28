"""Helpers shared by rule modules."""

from __future__ import annotations

import re
from typing import List

SUPPRESS_RE = re.compile(r"skill-shield:\s*ignore(?:\s+([A-Z0-9,\s-]+))?", re.I)


def line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def snippet_at(text: str, pos: int, width: int = 160) -> str:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    if end == -1:
        end = len(text)
    line = text[start:end].strip()
    return line if len(line) <= width else line[: width - 1] + "…"


def suppressed(lines: List[str], line_no: int, rule_id: str) -> bool:
    """`# skill-shield: ignore [RULE,...]` on the same line or the line above silences a finding."""
    for idx in (line_no - 1, line_no - 2):
        if 0 <= idx < len(lines):
            m = SUPPRESS_RE.search(lines[idx])
            if m:
                rules = m.group(1)
                if not rules or rule_id.upper() in {r.strip().upper() for r in re.split(r"[,\s]+", rules) if r.strip()}:
                    return True
    return False
