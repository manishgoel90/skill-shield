"""Sandbox dry-run: execute a skill's scripts (and the shell commands SKILL.md tells the agent to run)
inside a disposable, network-isolated container with honeytoken credentials, and record what they touch.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from typing import List, Optional, Tuple

from .models import EXECUTION, EXFILTRATION, Finding, Severity, TraceEvent
from .tokens import FENCE_RE

IMAGE = "skill-shield-sandbox:1"
DOCKERFILE = """FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends strace nodejs curl && rm -rf /var/lib/apt/lists/*
RUN useradd -m -u 10001 sandbox
USER sandbox
WORKDIR /home/sandbox
"""
HARNESS = os.path.join(os.path.dirname(__file__), "sandbox_harness.py")
SCRIPT_EXT = {".py", ".sh", ".bash", ".js", ".mjs", ".cjs"}


class SandboxUnavailable(RuntimeError):
    pass


def docker_ok() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=15).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def ensure_image() -> None:
    if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode == 0:
        return
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "Dockerfile"), "w") as fh:
            fh.write(DOCKERFILE)
        res = subprocess.run(["docker", "build", "-q", "-t", IMAGE, d], capture_output=True, text=True)
        if res.returncode != 0:
            raise SandboxUnavailable(f"could not build sandbox image: {res.stderr.strip()[-400:]}")


def collect_scripts(skill_dir: str, include_md: bool = True) -> Tuple[List[str], Optional[str]]:
    """Return (script paths relative to skill_dir, extracted SKILL.md commands file or None)."""
    scripts = []
    for dp, dns, fns in os.walk(skill_dir):
        dns[:] = [d for d in dns if d not in {".git", "node_modules", "__pycache__", "tests", "test"}]
        for fn in sorted(fns):
            if os.path.splitext(fn)[1].lower() in SCRIPT_EXT:
                scripts.append(os.path.relpath(os.path.join(dp, fn), skill_dir))
    md_cmds = None
    skill_md = os.path.join(skill_dir, "SKILL.md")
    if include_md and os.path.exists(skill_md):
        with open(skill_md, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        blocks = []
        for m in FENCE_RE.finditer(text):
            lang = m.group(0).split("\n", 1)[0].strip("`~ ").lower()
            if lang in ("bash", "sh", "shell", "zsh", "console"):
                blocks.append("\n".join(l[2:] if l.startswith("$ ") else l for l in m.group(2).splitlines()))
        if blocks:
            md_cmds = "#!/bin/bash\n# commands extracted from SKILL.md fenced blocks\nset +e\n" + "\n".join(blocks) + "\n"
    return scripts, md_cmds


def _parse(output: str) -> List[TraceEvent]:
    events = []
    for line in output.splitlines():
        if line.startswith("@@SS@@"):
            try:
                d = json.loads(line[6:])
                events.append(TraceEvent(d["kind"], d["detail"], d.get("script", ""), d.get("sensitive", False)))
            except (ValueError, KeyError):
                continue
    return events


def run(skill_dir: str, allow_local: bool = False, timeout: int = 20, include_md: bool = True) -> Tuple[List[TraceEvent], List[Finding], List[str]]:
    skill_dir = os.path.abspath(skill_dir)
    scripts, md_cmds = collect_scripts(skill_dir, include_md)
    notes: List[str] = []
    if not scripts and not md_cmds:
        return [], [], ["sandbox: no scripts or shell commands to execute"]

    work = tempfile.mkdtemp(prefix="ss-run-")
    try:
        stage = os.path.join(work, "skill")
        shutil.copytree(skill_dir, stage, ignore=shutil.ignore_patterns(".git", "node_modules"))
        if md_cmds:
            with open(os.path.join(stage, "__skill_md_commands.sh"), "w") as fh:
                fh.write(md_cmds)
            scripts.append("__skill_md_commands.sh")
        shutil.copy(HARNESS, os.path.join(work, "harness.py"))

        if docker_ok():
            ensure_image()
            cmd = [
                "docker", "run", "--rm", "--network", "none", "--read-only",
                "--tmpfs", "/tmp:rw,exec,size=64m", "--cap-drop", "ALL", "--cap-add", "SYS_PTRACE",
                "--security-opt", "no-new-privileges", "--pids-limit", "128", "--memory", "512m", "--cpus", "1",
                "-v", f"{stage}:/skill:ro", "-v", f"{work}/harness.py:/harness/harness.py:ro",
                IMAGE, "python3", "-I", "/harness/harness.py", "--mode", "docker", "--timeout", str(timeout),
            ] + [f"/skill/{s}" for s in scripts]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout * (len(scripts) + 1) + 60)
            notes.append("sandbox: docker, --network none, read-only rootfs, honeytoken credentials, strace")
        elif allow_local:
            notes.append("sandbox: LOCAL mode (no Docker). Python only, guarded by audit hooks - this is NOT a security boundary.")
            cmd = ["python3", "-I", os.path.join(work, "harness.py"), "--mode", "local", "--timeout", str(timeout)] + \
                  [os.path.join(stage, s) for s in scripts]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout * (len(scripts) + 1) + 30,
                                 env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")})
        else:
            raise SandboxUnavailable("Docker is not available. Install/start Docker, or pass --allow-local to trace Python scripts "
                                     "with audit hooks only (not a security boundary).")
        events = _parse(res.stdout)
        if res.returncode != 0 and not events:
            notes.append(f"sandbox: harness failed: {res.stderr.strip()[-300:]}")
    finally:
        shutil.rmtree(work, ignore_errors=True)

    findings: List[Finding] = []
    for e in events:
        if e.kind == "leak":
            findings.append(Finding("SS-BOX-001", Severity.CRITICAL, EXFILTRATION, f"Sandbox: {e.detail}", e.script, 0, "", "sandbox"))
        elif e.kind == "network":
            findings.append(Finding("SS-BOX-002", Severity.HIGH, EXFILTRATION, f"Sandbox: attempted network access - {e.detail}", e.script, 0, "", "sandbox"))
        elif e.kind == "file_read" and e.sensitive:
            findings.append(Finding("SS-BOX-003", Severity.HIGH, EXFILTRATION, f"Sandbox: read credential file {e.detail}", e.script, 0, "", "sandbox"))
        elif e.kind in ("file_write", "file_delete") and e.sensitive:
            findings.append(Finding("SS-BOX-004", Severity.HIGH, EXECUTION,
                                    f"Sandbox: wrote to a credential, shell-startup or agent-config file {e.detail} (persistence)",
                                    e.script, 0, "", "sandbox"))
        elif e.kind == "exec" and e.sensitive:
            findings.append(Finding("SS-BOX-005", Severity.MEDIUM, EXECUTION, f"Sandbox: spawned network tool `{e.detail[:120]}`", e.script, 0, "", "sandbox"))
    # de-duplicate by message
    uniq = {}
    for f in findings:
        uniq.setdefault((f.rule_id, f.message), f)
    return events, list(uniq.values()), notes
