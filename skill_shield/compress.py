"""Deterministic SKILL.md compressor.

Never touches the original: writes a rewritten copy into an output directory. It
  * strips HTML comments (also a common hiding place for injected instructions),
  * removes filler phrases and collapses whitespace,
  * de-duplicates repeated paragraphs,
  * extracts large fenced code blocks into references/ files and links to them (progressive disclosure).
"""

from __future__ import annotations

import os
import re
import shutil
from typing import Dict, List, Tuple

from .tokens import FENCE_RE, FILLER_RE, FRONTMATTER_RE, estimate_tokens

EXT = {"python": "py", "py": "py", "bash": "sh", "sh": "sh", "shell": "sh", "zsh": "sh", "javascript": "js", "js": "js",
       "typescript": "ts", "ts": "ts", "json": "json", "yaml": "yaml", "yml": "yaml", "sql": "sql", "html": "html"}


def _compress_prose(out: str) -> str:
    out = re.sub(r"<!--.*?-->", "", out, flags=re.S)
    out = re.sub(r"\bin order to\b", "to", out, flags=re.I)
    out = FILLER_RE.sub("\x00", out)
    # capitalise only where a removed filler phrase started a sentence/line
    if "\x00" in out:  # bounded, anchored on the marker: no quadratic scan over long whitespace runs
        out = re.sub(r"(?<=[.!?:] )\x00([a-z])|(?<=^)\x00([a-z])|(?<=\n)([ \t]{0,8}(?:[-*][ \t]+)?)\x00([a-z])",
                     lambda m: (m.group(3) or "") + (m.group(1) or m.group(2) or m.group(4)).upper(), out)
    out = out.replace("\x00", "")
    out = "\n".join(line.rstrip(" \t") for line in out.split("\n"))  # linear; a regex here is quadratic on long space runs
    return re.sub(r"\n{3,}", "\n\n", out)


def compress_text(body: str) -> str:
    """Compress prose; fenced code blocks are left byte-for-byte intact."""
    parts, last = [], 0
    for m in FENCE_RE.finditer(body):
        parts.append(_compress_prose(body[last:m.start()]))
        parts.append(m.group(0))
        last = m.end()
    parts.append(_compress_prose(body[last:]))
    out = "".join(parts)
    seen = set()
    paras: List[str] = []
    for p in re.split(r"(\n\s*\n)", out):
        key = p.strip()
        if len(key) > 80 and not key.startswith(("```", "~~~")) and key in seen:
            continue
        seen.add(key)
        paras.append(p)
    return "".join(paras).strip() + "\n"


def compress_skill(skill_dir: str, out_dir: str, extract_over: int = 40) -> Dict[str, int]:
    src = os.path.join(skill_dir, "SKILL.md")
    with open(src, encoding="utf-8") as fh:
        text = fh.read()
    m = FRONTMATTER_RE.match(text)
    front, body = (text[: m.end()], text[m.end():]) if m else ("", text)

    if os.path.abspath(out_dir) == os.path.abspath(skill_dir):
        raise ValueError("refusing to overwrite the source skill; choose a different --out directory")
    if os.path.exists(out_dir):
        shutil.rmtree(out_dir)
    shutil.copytree(skill_dir, out_dir, ignore=shutil.ignore_patterns(".git"))

    extracted: List[Tuple[str, str]] = []

    def extract(mm: re.Match) -> str:
        fence_line = mm.group(0).split("\n", 1)[0]
        lang = fence_line.strip("`~ ").split()[0].lower() if fence_line.strip("`~ ") else ""
        code = mm.group(2)
        if code.count("\n") <= extract_over:
            return mm.group(0)
        idx = len(extracted) + 1
        name = f"references/snippet-{idx}.{EXT.get(lang, 'txt')}"
        extracted.append((name, code))
        return f"See [`{name}`]({name}) ({code.count(chr(10))} lines; open only when needed).\n"

    new_body = FENCE_RE.sub(extract, body)
    new_body = compress_text(new_body)
    for name, code in extracted:
        path = os.path.join(out_dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(code)
    with open(os.path.join(out_dir, "SKILL.md"), "w", encoding="utf-8") as fh:
        fh.write(front + ("\n" if front and not new_body.startswith("\n") else "") + new_body)

    before, after = estimate_tokens(body), estimate_tokens(new_body)
    return {"before": before, "after": after, "saved": before - after, "extracted_files": len(extracted)}
