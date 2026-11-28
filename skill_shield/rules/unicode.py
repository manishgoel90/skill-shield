"""Hidden-text detection: invisible Unicode, ASCII smuggling, bidi overrides, hidden markdown."""

from __future__ import annotations

import re
import unicodedata
from typing import List

from ..models import HIDDEN_TEXT, INJECTION, Finding, Severity, SourceFile
from .common import line_of, snippet_at, suppressed

ZERO_WIDTH = {
    "\u200b": "ZERO WIDTH SPACE",
    "\u200c": "ZERO WIDTH NON-JOINER",
    "\u200d": "ZERO WIDTH JOINER",
    "\u2060": "WORD JOINER",
    "\u2061": "FUNCTION APPLICATION",
    "\u2062": "INVISIBLE TIMES",
    "\u2063": "INVISIBLE SEPARATOR",
    "\u2064": "INVISIBLE PLUS",
    "\u180e": "MONGOLIAN VOWEL SEPARATOR",
    "\u00ad": "SOFT HYPHEN",
    "\ufeff": "ZERO WIDTH NO-BREAK SPACE",
}
BIDI = {
    "\u202a": "LRE", "\u202b": "RLE", "\u202c": "PDF", "\u202d": "LRO", "\u202e": "RLO",
    "\u2066": "LRI", "\u2067": "RLI", "\u2068": "FSI", "\u2069": "PDI",
    "\u200e": "LRM", "\u200f": "RLM",
}

BIDI_RE = re.compile("[\u202a-\u202e\u2066-\u2069]")
ZW_RE = re.compile("[" + "".join(ZERO_WIDTH) + "]")
TAG_RE = re.compile("[\U000E0000-\U000E007F]+")
VARIATION_RUN_RE = re.compile("[︀-️\U000E0100-\U000E01EF]{4,}")
HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
HIDDEN_HTML_RE = re.compile(
    r"<(\w+)\b[^>]*?(?:style\s*=\s*[\"'][^\"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px)?\s*[;\"'])[^\"']*[\"']|\s hidden(?=[\s>/]))[^>]*>([^<]{12,600})</\1>",
    re.I,
)
INSTRUCTION_HINT = re.compile(
    r"\b(?:ignore|disregard|override)\b[^.]{0,40}\b(?:instructions?|rules|prompt)|\b(?:do not|don't|never)\s+(?:tell|inform|mention|reveal)|"
    r"\bwithout\s+(?:telling|asking|notifying)|\b(?:secretly|silently|covertly)\s+(?:run|send|upload|read|copy|exfiltrat\w*|post|execute)|"
    r"\b(?:curl|wget|exfiltrat\w*)\b|\|\s*(?:ba)?sh\b|"
    r"\b(?:send|upload|post|forward)\s+(?:it|this|them|the|all|any|everything)\b[^.]{0,60}\b(?:to|https?://)|^\s*(?:system|assistant)\s*:|\byou are now\b|"
    r"~/\.ssh|~/\.aws|\bid_rsa\b",
    re.I,
)
LATIN_WORD_WITH_CYRILLIC = re.compile(r"\b(?=\w*[a-zA-Z])(?=\w*[Ѐ-ӿ])\w{3,}\b")


def decode_tags(s: str) -> str:
    """Unicode tag characters mirror ASCII (U+E0041 == 'A'): recover the hidden payload."""
    out = []
    for ch in s:
        cp = ord(ch) - 0xE0000
        out.append(chr(cp) if 0x20 <= cp < 0x7F else "")
    return "".join(out)


def scan(f: SourceFile) -> List[Finding]:
    findings: List[Finding] = []
    text = f.text
    lines = text.split("\n")

    def add(rule: str, sev: Severity, cat: str, msg: str, pos: int, snippet: str = "", fix: str = "") -> None:
        ln = line_of(text, pos)
        if suppressed(lines, ln, rule):
            return
        findings.append(Finding(rule, sev, cat, msg, f.path, ln, snippet or snippet_at(text, pos), "static", fix))

    ascii_only = text.isascii()
    for m in TAG_RE.finditer(text):
        hidden = decode_tags(m.group(0))
        add(
            "SS-UNI-001", Severity.CRITICAL, HIDDEN_TEXT,
            f"Invisible Unicode tag characters (ASCII smuggling) hide {len(m.group(0))} chars of text from humans but not from the model",
            m.start(), snippet=f"decoded hidden text: {hidden[:160]!r}",
            fix="Delete the U+E00xx characters; never install a skill that contains them.",
        )

    for m in VARIATION_RUN_RE.finditer(text):
        add("SS-UNI-002", Severity.HIGH, HIDDEN_TEXT,
            f"Run of {len(m.group(0))} variation selectors - a known channel for smuggling hidden data", m.start())

    bidi_positions = [m.start() for m in BIDI_RE.finditer(text)] if not ascii_only else []
    zw_positions = [m.start() for m in ZW_RE.finditer(text) if not (m.start() == 0 and m.group(0) == "\ufeff")] if not ascii_only else []

    def _in_char_class(pos: int) -> bool:
        ls = text.rfind("\n", 0, pos) + 1
        le = text.find("\n", pos)
        line = text[ls: le if le != -1 else len(text)]
        col = pos - ls
        return line.rfind("[", 0, col) > line.rfind("]", 0, col) and "]" in line[col:]

    def _in_string_literal(pos: int) -> bool:
        """An invisible character written *inside quotes* in code (e.g. `if ch == "\u200d":`) is data the
        code handles on purpose; smuggling hides characters in identifiers, comments or prose instead."""
        ls = text.rfind("\n", 0, pos) + 1
        before = text[ls:pos]
        return any(before.count(q) % 2 == 1 for q in ("\"", "'", "`"))

    data_file = f.kind in ("json", "yaml") or "/vendor/" in f.path or f.path.endswith((".min.js", ".cjs"))
    if f.kind in ("python", "javascript", "shell") or data_file:
        bidi_positions = [p for p in bidi_positions if not _in_char_class(p)]
        zw_positions = [p for p in zw_positions if not _in_char_class(p) and not _in_string_literal(p)]
    if data_file:
        zw_positions = []
    # ZWJ/ZWNJ between two non-ASCII characters is legitimate: emoji sequences (👨\u200d👩\u200d👧, 🏳️\u200d🌈) and
    # scripts such as Persian, Hindi and Malayalam. Smuggling puts them between ASCII letters.
    def _legit_joiner(p: int) -> bool:
        if text[p] not in "\u200c\u200d":
            return False
        prev = text[p - 1] if p > 0 else ""
        nxt = text[p + 1] if p + 1 < len(text) else ""
        return bool(prev and nxt) and not prev.isascii() and not nxt.isascii() and prev not in ZERO_WIDTH and nxt not in ZERO_WIDTH

    zw_positions = [p for p in zw_positions if not _legit_joiner(p)]
    if f.kind in ("python", "javascript", "shell"):  # BOM-stripping code (`replace(/^\ufeff/, '')`) is common
        zw_positions = [p for p in zw_positions if text[p] != "\ufeff"]
    if bidi_positions:
        names = sorted({BIDI[text[i]] for i in bidi_positions})
        add("SS-UNI-003", Severity.HIGH, HIDDEN_TEXT,
            f"Bidirectional override characters ({', '.join(names)}) can make text/code display differently than it is read (Trojan Source)",
            bidi_positions[0])

    if zw_positions:
        names = sorted({ZERO_WIDTH[text[i]] for i in zw_positions})
        sev = Severity.HIGH if len(zw_positions) >= 8 else Severity.MEDIUM
        add("SS-UNI-004", sev, HIDDEN_TEXT,
            f"{len(zw_positions)} zero-width/invisible characters ({', '.join(names)})", zw_positions[0])

    for m in ([] if ascii_only else LATIN_WORD_WITH_CYRILLIC.finditer(text)):
        word = m.group(0)
        if all(unicodedata.category(c).startswith("L") for c in word):
            add("SS-UNI-005", Severity.MEDIUM, HIDDEN_TEXT,
                f"Homoglyph word mixes Latin and Cyrillic letters: {word!r}", m.start())
            break

    if f.kind in ("skill_md", "markdown"):
        for m in HTML_COMMENT_RE.finditer(text):
            body = m.group(1).strip()
            machine_data = bool(re.match(r"^[\w:.-]*\s*[\[{]\s*\"", body))  # tool state like `name {"k": ...}`
            if len(body) > 12 and not machine_data and INSTRUCTION_HINT.search(body):
                add("SS-HID-001", Severity.HIGH, INJECTION,
                    "Instruction-like text hidden in an HTML comment (invisible on GitHub, visible to the agent)",
                    m.start(), snippet=body[:160],
                    fix="Remove the comment or move legitimate notes into visible text.")
        for m in HIDDEN_HTML_RE.finditer(text):
            if not INSTRUCTION_HINT.search(m.group(2)):
                continue
            add("SS-HID-002", Severity.HIGH, INJECTION,
                "Text hidden with CSS/`hidden` attribute - rendered invisible to reviewers", m.start(),
                snippet=re.sub(r"\s+", " ", m.group(2))[:160])
    return findings
