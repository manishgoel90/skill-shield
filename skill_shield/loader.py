"""Resolve scan targets (local paths or git URLs) into in-memory source files."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .models import SourceFile

MAX_FILE_BYTES = 2 * 1024 * 1024  # skip anything bigger: almost certainly data, not a skill
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", "dist", "build", ".mypy_cache", ".pytest_cache"}

EXT_KIND = {
    ".md": "markdown", ".mdx": "markdown", ".markdown": "markdown",
    ".py": "python",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".fish": "shell", ".ps1": "shell", ".bat": "shell", ".cmd": "shell",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".ts": "javascript", ".tsx": "javascript", ".jsx": "javascript",
    ".json": "json", ".jsonc": "json",
    ".yaml": "yaml", ".yml": "yaml",
    ".toml": "toml",
    ".txt": "text", ".cfg": "text", ".ini": "text", ".env": "text", ".rb": "text", ".go": "text", ".rs": "text",
}

GIT_URL_RE = re.compile(
    r"^(?:https?://)?(?:www\.)?github\.com/(?P<owner>[\w.-]+)/(?P<repo>[\w.-]+?)(?:\.git)?"
    r"(?:/(?:tree|blob)/(?P<ref>[^/]+)(?:/(?P<sub>.*))?)?/?$"
)


@dataclass
class Target:
    """A resolved scan target."""

    display: str
    root: str
    files: List[SourceFile] = field(default_factory=list)
    tempdir: Optional[str] = None

    def cleanup(self) -> None:
        if self.tempdir and os.path.isdir(self.tempdir):
            shutil.rmtree(self.tempdir, ignore_errors=True)


def classify(path: str) -> Optional[str]:
    base = os.path.basename(path)
    if base == "SKILL.md":
        return "skill_md"
    if base.startswith(".env"):
        return "text"
    if base in {"Dockerfile", "Makefile"}:
        return "shell"
    ext = os.path.splitext(base)[1].lower()
    if ext in EXT_KIND:
        return EXT_KIND[ext]
    if not ext:
        return "shebang"  # decided after reading the first line
    return None


def _read_text(path: str) -> Optional[str]:
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_FILE_BYTES + 1)
    except OSError:
        return None
    if len(raw) > MAX_FILE_BYTES or b"\x00" in raw[:8192]:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def load_files(root: str) -> List[SourceFile]:
    root = os.path.abspath(root)
    files: List[SourceFile] = []
    if os.path.isfile(root):
        entries = [(os.path.dirname(root), os.path.basename(root))]
        base_dir = os.path.dirname(root)
    else:
        entries = []
        base_dir = root
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for name in sorted(filenames):
                entries.append((dirpath, name))
    for dirpath, name in entries:
        abspath = os.path.join(dirpath, name)
        if os.path.islink(abspath):
            continue
        kind = classify(abspath)
        if kind is None:
            continue
        text = _read_text(abspath)
        if text is None:
            continue
        if kind == "shebang":
            first = text.split("\n", 1)[0]
            if not first.startswith("#!"):
                continue
            kind = "python" if "python" in first else "javascript" if "node" in first else "shell"
        rel = os.path.relpath(abspath, base_dir)
        files.append(SourceFile(path=rel, abspath=abspath, kind=kind, text=text, size=len(text.encode("utf-8"))))
    return files


def parse_git_url(target: str) -> Optional[Tuple[str, Optional[str], Optional[str]]]:
    """Return (clone_url, ref, subpath) for GitHub URLs, else None."""
    m = GIT_URL_RE.match(target.strip())
    if m:
        url = f"https://github.com/{m.group('owner')}/{m.group('repo')}.git"
        return url, m.group("ref"), m.group("sub")
    if target.endswith(".git") and (target.startswith("https://") or target.startswith("git@")):
        return target, None, None
    return None


def resolve(target: str) -> Target:
    """Turn a CLI argument into a Target with loaded files. Git URLs are shallow-cloned to a temp dir."""
    if os.path.exists(target):
        root = os.path.abspath(target)
        return Target(display=target, root=root, files=load_files(root))

    parsed = parse_git_url(target)
    if not parsed:
        raise FileNotFoundError(f"target not found and not a recognised git URL: {target}")
    url, ref, sub = parsed
    tmp = tempfile.mkdtemp(prefix="skill-shield-")
    dest = os.path.join(tmp, "repo")
    cmd = ["git", "clone", "--depth", "1", "--quiet"]
    if ref:
        cmd += ["--branch", ref]
    cmd += [url, dest]
    # Never run hooks or smudge filters from an untrusted repository.
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_LFS_SKIP_SMUDGE="1")
    try:
        subprocess.run(cmd, check=True, env=env, capture_output=True, text=True, timeout=180)
    except subprocess.CalledProcessError as exc:
        shutil.rmtree(tmp, ignore_errors=True)
        raise RuntimeError(f"git clone failed for {url}: {exc.stderr.strip()}") from exc
    root = os.path.join(dest, sub) if sub else dest
    if not os.path.exists(root):
        shutil.rmtree(tmp, ignore_errors=True)
        raise FileNotFoundError(f"path '{sub}' not found in {url}")
    return Target(display=target, root=root, files=load_files(root), tempdir=tmp)


def group_by_skill(files: List[SourceFile]) -> Dict[str, List[SourceFile]]:
    """Group files by the nearest ancestor directory that contains a SKILL.md.

    Files not under any skill go into the "" group (scanned as a plain repo / MCP bundle).
    """
    skill_dirs = sorted(
        {os.path.dirname(f.path) for f in files if f.kind == "skill_md"},
        key=len,
        reverse=True,
    )
    groups: Dict[str, List[SourceFile]] = {}
    for f in files:
        owner = ""
        for d in skill_dirs:
            if d == "" or f.path == d or f.path.startswith(d + os.sep):
                owner = d if d else "."
                break
        groups.setdefault(owner, []).append(f)
    return groups
