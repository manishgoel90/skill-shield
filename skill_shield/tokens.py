"""Token & context-bloat profiler.

Counts are a deterministic local estimate (no API key needed). Pass `--exact-tokens` to the CLI to use
Anthropic's `count_tokens` endpoint instead (requires the optional `anthropic` package and credentials).
"""

from __future__ import annotations

import math
import os
import re
from typing import Callable, Dict, List, Optional, Tuple

from .models import BLOAT, STRUCTURE, Finding, Severity, SourceFile, TokenProfile

WORD_RE = re.compile(r"[A-Za-z]+|\d+|[^\sA-Za-z\d]")
FRONTMATTER_RE = re.compile(r"\A\ufeff?---\s*\n(.*?)\n---\s*(?:\n|\Z)", re.S)
LINK_RE = re.compile(r"\]\(\s*<?([^)\s>#]+)[^)]*\)|`([\w./-]+\.(?:md|txt|py|sh|js|ts|json|ya?ml|csv))`|\b((?:references?|docs?|resources?|examples?|scripts?|templates?)/[\w./-]+)")
FENCE_RE = re.compile(r"^(```|~~~)[^\n]*\n(.*?)^\1\s*$", re.S | re.M)
NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")

FILLER = [
    r"\bit is (?:very |really )?important to (?:note|remember|understand) that\s*",
    r"\bplease (?:make sure to|ensure that you|be sure to|remember to)\s*",
    r"\bin order to\b",
    r"\bkeep in mind that\s*",
    r"\bnote that\s*",
    r"\bas (?:mentioned|noted|stated) (?:above|before|earlier|previously),?\s*",
    r"\bit should be noted that\s*",
    r"\byou (?:will )?(?:need|want) to make sure (?:that )?\s*",
    r"\bbasically,?\s*",
    r"\bessentially,?\s*",
    r"\bat the end of the day,?\s*",
    r"\bfor all intents and purposes,?\s*",
]
FILLER_RE = re.compile("|".join(FILLER), re.I)
SHOUT_RE = re.compile(r"\b(?:IMPORTANT|CRITICAL|MUST|NEVER|ALWAYS|ABSOLUTELY|MANDATORY)\b")

# Anthropic guidance: name <= 64 chars, description <= 1024 chars, keep SKILL.md body under ~500 lines.
DESC_MAX = 1024
BODY_LINES_MAX = 500
BODY_TOKENS_SOFT = 2000
BODY_TOKENS_HARD = 5000

Counter = Callable[[str], int]


def estimate_tokens(text: str) -> int:
    """Fast, deterministic BPE-ish estimate: long words split into ~4-char pieces, punctuation is its own token."""
    n = 0
    for tok in WORD_RE.findall(text):
        if tok[0].isalpha():
            n += 1 if len(tok) <= 6 else math.ceil(len(tok) / 4.5)
        elif tok[0].isdigit():
            n += math.ceil(len(tok) / 3)
        else:
            n += 1
    # whitespace runs (indentation, blank lines) cost tokens too
    n += len(re.findall(r"\n{2,}| {4,}|\t+", text)) // 2
    return n


def anthropic_counter(model: str = "claude-opus-5-5") -> Counter:
    """Exact counts via the Messages count_tokens endpoint. Raises ImportError if `anthropic` is missing."""
    import anthropic  # noqa: WPS433 - optional dependency

    client = anthropic.Anthropic()
    baseline = client.messages.count_tokens(model=model, messages=[{"role": "user", "content": "."}]).input_tokens

    def count(text: str) -> int:
        if not text.strip():
            return 0
        res = client.messages.count_tokens(model=model, messages=[{"role": "user", "content": text}])
        return max(0, res.input_tokens - baseline)

    return count


def parse_frontmatter(text: str) -> Tuple[Dict[str, str], str, bool]:
    """Return (fields, body, has_frontmatter). Minimal YAML subset; uses PyYAML when available."""
    m = FRONTMATTER_RE.match(text)
    if not m:
        return {}, text, False
    raw, body = m.group(1), text[m.end():]
    try:
        import yaml  # type: ignore

        data = yaml.safe_load(raw)
        if isinstance(data, dict):
            return {str(k): ("" if v is None else str(v) if not isinstance(v, (dict, list)) else str(v)) for k, v in data.items()}, body, True
    except Exception:  # noqa: BLE001 - fall back to the tiny parser
        pass
    fields: Dict[str, str] = {}
    key: Optional[str] = None
    block: List[str] = []
    for line in raw.split("\n"):
        km = re.match(r"^([A-Za-z_][\w-]*)\s*:\s*(.*)$", line)
        if km and not line.startswith((" ", "\t")):
            if key is not None and block:
                fields[key] = " ".join(b.strip() for b in block).strip()
            key, val = km.group(1), km.group(2).strip()
            block = []
            if val in ("|", ">", "|-", ">-"):
                fields[key] = ""
            else:
                fields[key] = val.strip("\"'")
                key = key if not val else None
                if key is None:
                    continue
        elif key is not None:
            block.append(line)
    if key is not None and block:
        fields[key] = " ".join(b.strip() for b in block).strip()
    return fields, body, True


def _referenced(body: str, skill_dir_files: List[str]) -> List[str]:
    refs = set()
    for m in LINK_RE.finditer(body):
        target = next(g for g in m.groups() if g)
        target = target.lstrip("./")
        for f in skill_dir_files:
            if f == target or f.endswith("/" + target) or os.path.basename(f) == os.path.basename(target) and target.count("/") == 0:
                refs.add(f)
    return sorted(refs)


def profile(files: List[SourceFile], skill_root: str, counter: Optional[Counter] = None) -> Tuple[TokenProfile, List[Finding]]:
    count = counter or estimate_tokens
    tp = TokenProfile(method="anthropic count_tokens" if counter else "estimate")
    findings: List[Finding] = []
    prefix = "" if skill_root in ("", ".") else skill_root.rstrip("/") + "/"
    skill_md = next((f for f in files if f.kind == "skill_md" and f.path == prefix + "SKILL.md"), None)
    if skill_md is None:
        skill_md = next((f for f in files if f.kind == "skill_md"), None)

    rel = {f.path: f.path[len(prefix):] if f.path.startswith(prefix) else f.path for f in files}

    def add(rule: str, sev: Severity, msg: str, file: str = "", line: int = 0, fix: str = "", cat: str = BLOAT) -> None:
        findings.append(Finding(rule, sev, cat, msg, file, line, "", "tokens", fix))

    body = ""
    if skill_md is not None:
        fields, body, has_fm = parse_frontmatter(skill_md.text)
        name, desc = fields.get("name", ""), fields.get("description", "")
        tp.description_chars = len(desc)
        tp.always_loaded = count(f"name: {name}\ndescription: {desc}") if (name or desc) else 0
        tp.on_trigger = count(body)
        tp.skill_md_lines = body.count("\n") + 1
        p = skill_md.path
        if not has_fm:
            add("SS-TOK-001", Severity.MEDIUM, "SKILL.md has no YAML frontmatter; agents cannot discover or route to it", p, 1,
                "Add ---\\nname: ...\\ndescription: ...\\n--- at the top.", STRUCTURE)
        else:
            if not name:
                add("SS-TOK-002", Severity.LOW, "Frontmatter is missing `name`", p, 1, cat=STRUCTURE)
            elif len(name) > 64 or not NAME_RE.match(name):
                add("SS-TOK-002", Severity.LOW, f"`name` should be <=64 chars of lowercase letters, digits and hyphens (got {name!r})", p, 1, cat=STRUCTURE)
            if not desc:
                add("SS-TOK-003", Severity.MEDIUM, "Frontmatter is missing `description` - the agent has nothing to decide when to load it", p, 1, cat=STRUCTURE)
            elif len(desc) > DESC_MAX:
                add("SS-TOK-003", Severity.MEDIUM, f"`description` is {len(desc)} chars (limit {DESC_MAX}); it is loaded into EVERY session", p, 1,
                    "Say what it does and when to use it in 1-3 sentences.")
            elif len(desc) < 40:
                add("SS-TOK-003", Severity.LOW, f"`description` is very short ({len(desc)} chars) - poor trigger accuracy", p, 1, cat=STRUCTURE)
        if tp.skill_md_lines > BODY_LINES_MAX:
            add("SS-TOK-004", Severity.MEDIUM, f"SKILL.md body is {tp.skill_md_lines} lines (guideline: < {BODY_LINES_MAX})", p, 0,
                "Move detail into reference files the agent opens on demand.")
        if tp.on_trigger > BODY_TOKENS_HARD:
            add("SS-TOK-005", Severity.MEDIUM, f"SKILL.md body costs ~{tp.on_trigger:,} tokens every time the skill fires", p, 0,
                "Split into SKILL.md (overview + routing) and references/*.md.")
        elif tp.on_trigger > BODY_TOKENS_SOFT:
            add("SS-TOK-005", Severity.LOW, f"SKILL.md body costs ~{tp.on_trigger:,} tokens on trigger (aim for < {BODY_TOKENS_SOFT:,})", p, 0)

        # inline bloat
        for m in FENCE_RE.finditer(body):
            lines = m.group(2).count("\n")
            if lines > 60:
                ln = skill_md.text.count("\n", 0, skill_md.text.find(m.group(0))) + 1
                add("SS-TOK-006", Severity.LOW, f"{lines}-line code block inlined in SKILL.md", p, ln,
                    "Ship it as a script/reference file and link to it; scripts run without entering context.")
        paras = [x.strip() for x in re.split(r"\n\s*\n", body) if len(x.strip()) > 80]
        dupes = len(paras) - len(set(paras))
        if dupes:
            add("SS-TOK-007", Severity.LOW, f"{dupes} duplicated paragraph(s) in SKILL.md", p)
        filler = len(FILLER_RE.findall(body))
        if filler >= 5:
            add("SS-TOK-008", Severity.INFO, f"{filler} filler phrases ('in order to', 'it is important to note that' …)", p,
                fix="Run `skill-shield compress` to strip them.")
        shout = len(SHOUT_RE.findall(body))
        if shout >= 12:
            add("SS-TOK-009", Severity.INFO, f"{shout} all-caps emphasis words; modern models over-index on them and they cost tokens", p)

    # everything else in the skill
    others = [f for f in files if f is not skill_md]
    refs = _referenced(body, [rel[f.path] for f in others]) if body else []
    tp.referenced_files = refs
    for f in others:
        c = count(f.text)
        if f.kind in ("python", "shell", "javascript"):
            tp.scripts += c
        else:
            tp.on_demand += c
            if body and rel[f.path] not in refs and f.kind in ("markdown", "text"):
                base = os.path.basename(f.path).lower()
                if base not in ("readme.md", "license", "license.md", "license.txt", "changelog.md", "contributing.md"):
                    tp.unreferenced_files.append(rel[f.path])
    tp.uses_progressive_disclosure = bool(refs)
    if skill_md is not None and tp.on_trigger > 3000 and not refs:
        add("SS-TOK-010", Severity.LOW, "Large SKILL.md with no on-demand reference files (no progressive disclosure)", skill_md.path,
            fix="Keep SKILL.md as a router; put deep docs in references/ and link them.")
    if tp.unreferenced_files:
        add("SS-TOK-011", Severity.INFO, f"{len(tp.unreferenced_files)} doc file(s) never referenced from SKILL.md - the agent won't know to open them",
            skill_md.path if skill_md else "")
    tp.total = tp.always_loaded + tp.on_trigger + tp.on_demand + tp.scripts

    if body:
        from .compress import compress_text  # local import: avoid cycle

        tp.compressible_tokens = max(0, tp.on_trigger - count(compress_text(body)))
    return tp, findings
