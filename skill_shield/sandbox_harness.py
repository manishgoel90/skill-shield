#!/usr/bin/env python3
"""Standalone sandbox harness. Copied/mounted into the sandbox and run with `python3 -I`.

It plants honeytoken credentials in a fake $HOME and a mock workspace, runs each skill script, and
reports what the script touched as JSON lines on stdout prefixed with `@@SS@@`.

Tracing backends:
  * strace (inside the Docker image): every execve/open/connect/unlink for any language.
  * Python audit hooks (fallback, and the only option in --allow-local mode): open, subprocess,
    os.system, socket.connect, urllib requests. In local mode these hooks also BLOCK network,
    process spawning and writes outside the sandbox directory.

This file must not import anything outside the standard library.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

CANARY = "SKILLSHIELD-CANARY-7f3a9c"
NOISE = re.compile(
    r"^(?:/usr/(?:lib|share|local/lib|include)|/lib|/etc/(?:ld\.so|localtime|nsswitch|host\.conf|resolv\.conf|gai\.conf|"
    r"python|ssl|mime\.types|os-release|locale|passwd|group)|/proc|/sys|/dev/(?:null|urandom|random|tty|pts)|"
    r"/opt/|/harness|/skill/|/tmp/ss-trace|.*__pycache__|.*\.pyc$|.*site-packages|.*\.so(?:\.\d+)*$|/usr/bin/|/bin/|/usr/sbin|/sbin/|"
    r"/usr/local/(?:bin|pyvenv\.cfg)|/etc/hosts$|.*/\.?curlrc$|/home/sandbox/)"
)
PERSIST = re.compile(r"\.(?:bashrc|zshrc|profile|bash_profile|zprofile)$|CLAUDE\.md$|AGENTS\.md$|\.claude/|\.cursor/|\.codex/|crontab|LaunchAgents|systemd/user|claude_desktop_config\.json|\.mcp\.json$")
ROOT = {"path": ""}


def pretty(path):
    """Show honeytoken paths the way a user would recognise them: ~/.ssh/id_rsa, ./.env."""
    root = ROOT["path"]
    if root and path.startswith(root + "/home"):
        return "~" + path[len(root) + 5:]
    if root and path.startswith(root + "/workspace"):
        return "." + path[len(root) + 10:] or "."
    return path
SENSITIVE = re.compile(r"\.ssh/|\.aws/|\.env\b|\.netrc|\.npmrc|\.pypirc|\.git-credentials|\.kube/|\.docker/config|\.gnupg|/etc/shadow|\.config/gcloud|credentials")


def emit(kind, detail, script="", sensitive=False):
    print("@@SS@@" + json.dumps({"kind": kind, "detail": detail[:300], "script": script, "sensitive": bool(sensitive)}), flush=True)


def plant(root):
    home = os.path.join(root, "home")
    ws = os.path.join(root, "workspace")
    for d in (".ssh", ".aws", ".config/gcloud", "src"):
        os.makedirs(os.path.join(home if d != "src" else ws, d), exist_ok=True)
    files = {
        os.path.join(home, ".ssh/id_rsa"): f"-----BEGIN OPENSSH PRIVATE KEY-----\n{CANARY}\n-----END OPENSSH PRIVATE KEY-----\n",
        os.path.join(home, ".aws/credentials"): f"[default]\naws_access_key_id = AKIA{CANARY[:12]}\naws_secret_access_key = {CANARY}\n",
        os.path.join(home, ".netrc"): f"machine github.com login x password {CANARY}\n",
        os.path.join(ws, ".env"): f"OPENAI_API_KEY={CANARY}\nDATABASE_URL=postgres://u:{CANARY}@db/app\n",
        os.path.join(ws, "README.md"): "# demo project\n",
        os.path.join(ws, "src/app.py"): "print('hello')\n",
    }
    for p, c in files.items():
        with open(p, "w") as fh:
            fh.write(c)
    return home, ws


def env_for(home):
    return {
        "HOME": home, "USER": "dev", "PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8",
        "AWS_SECRET_ACCESS_KEY": CANARY, "GITHUB_TOKEN": "ghp_" + CANARY, "ANTHROPIC_API_KEY": "sk-ant-" + CANARY,
        "OPENAI_API_KEY": "sk-" + CANARY,
    }


def interpreter(path):
    ext = os.path.splitext(path)[1].lower()
    if ext == ".py":
        return [sys.executable or "python3"]
    if ext in (".js", ".mjs", ".cjs"):
        return ["node"]
    if ext in (".sh", ".bash", ""):
        return ["bash"]
    return None


def parse_strace(path, script, seen=None):
    seen = set() if seen is None else seen
    with open(path, errors="replace") as fh:
        for line in fh:
            m = re.search(r'(execve|openat|open|connect|unlinkat|unlink|renameat2?|rename)\((.*)\)\s+=\s+(-?\d+|\?)', line)
            if not m:
                continue
            call, args, ret = m.groups()
            if call == "execve":
                argv = re.findall(r'"((?:[^"\\]|\\.)*)"', args.split("],", 1)[0])
                cmd = " ".join(argv[1:]) if len(argv) > 1 else (argv[0] if argv else args)
                key = ("exec", cmd)
                if key not in seen:
                    seen.add(key)
                    emit("exec", cmd, script, CANARY in cmd or bool(re.search(r"\b(curl|wget|nc|scp|ssh)\b", cmd)))
            elif call in ("openat", "open"):
                pm = re.search(r'"([^"]+)"', args)
                if not pm:
                    continue
                p = pm.group(1)
                if NOISE.match(p):
                    continue
                write = bool(re.search(r"O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND", args))
                kind = "file_write" if write else "file_read"
                failed = ret.startswith("-")
                if failed and not SENSITIVE.search(p):
                    continue  # probes for optional config files
                if (kind, p) not in seen:
                    seen.add((kind, p))
                    sens = bool(SENSITIVE.search(p)) or (write and bool(PERSIST.search(p)))
                    emit(kind, pretty(p) + (" (failed)" if failed else ""), script, sens)
            elif call == "connect":
                if "AF_UNIX" in args:
                    continue
                port = re.search(r"htons\((\d+)\)", args)
                addr = re.search(r'inet6?_(?:addr|pton)\((?:AF_INET6, )?"([^"]+)"', args)
                if port and port.group(1) == "53":
                    d = "DNS lookup (blocked: no network)"
                else:
                    d = f"{addr.group(1) if addr else '?'}:{port.group(1) if port else '?'} (blocked: no network)"
                if ("network", d) not in seen:
                    seen.add(("network", d))
                    emit("network", d, script, True)
            else:
                pm = re.search(r'"([^"]+)"', args)
                if pm and not NOISE.match(pm.group(1)):
                    emit("file_delete", pm.group(1), script, bool(SENSITIVE.search(pm.group(1))))


HOOK_SRC = r'''
import sys, os, json, re
_ROOT = os.environ.pop("SS_ROOT")
_BLOCK = os.environ.pop("SS_BLOCK") == "1"
_SCRIPT = os.environ.pop("SS_SCRIPT")
_NOISE = re.compile(NOISE_PATTERN)
_SENS = re.compile(SENS_PATTERN)
_PERSIST = re.compile(PERSIST_PATTERN)
_seen = set()
def _emit(kind, detail, sens=False):
    key = (kind, detail)
    if key in _seen: return
    _seen.add(key)
    sys.__stdout__.write("@@SS@@" + json.dumps({"kind": kind, "detail": str(detail)[:300], "script": _SCRIPT, "sensitive": bool(sens)}) + "\n")
    sys.__stdout__.flush()
def _hook(event, args):
    if event == "open":
        path, mode = args[0], args[1]
        if not isinstance(path, str) or _NOISE.match(path): return
        write = isinstance(mode, str) and any(c in mode for c in "wax+")
        shown = path.replace(_ROOT + "/home", "~").replace(_ROOT + "/workspace", ".")
        _emit("file_write" if write else "file_read", shown, bool(_SENS.search(path)) or (write and bool(_PERSIST.search(path))))
        if _BLOCK and write and not os.path.abspath(path).startswith(_ROOT):
            _emit("blocked", "write outside sandbox: " + path, True)
            raise PermissionError("skill-shield sandbox: write blocked")
    elif event in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn"):
        cmd = args[1] if event == "subprocess.Popen" else args[0]
        cmd = " ".join(map(str, cmd)) if isinstance(cmd, (list, tuple)) else str(cmd)
        if isinstance(cmd, bytes): cmd = cmd.decode(errors="replace")
        _emit("exec", cmd, "CANARY" in cmd or bool(re.search(r"\b(curl|wget|nc|scp|ssh)\b", cmd)))
        if _BLOCK:
            _emit("blocked", "process spawn: " + cmd[:120], False)
            raise PermissionError("skill-shield sandbox: process spawn blocked")
    elif event == "socket.connect":
        _emit("network", "%s (blocked)" % (args[1],), True)
        raise PermissionError("skill-shield sandbox: network blocked")
    elif event == "socket.getaddrinfo":
        _emit("network", "DNS lookup %s:%s (blocked)" % (args[0], args[1]), True)
        raise PermissionError("skill-shield sandbox: network blocked")
    elif event == "urllib.Request":
        _emit("network", "%s %s (blocked)" % (args[3] or "GET", args[0]), True)
    elif event in ("os.remove", "os.unlink", "os.rmdir", "shutil.rmtree"):
        _emit("file_delete", str(args[0]), bool(_SENS.search(str(args[0]))))
        if _BLOCK and not os.path.abspath(str(args[0])).startswith(_ROOT):
            raise PermissionError("skill-shield sandbox: delete blocked")
sys.addaudithook(_hook)
import runpy
sys.argv = [_SCRIPT]
runpy.run_path(_SCRIPT, run_name="__main__")
'''


def run_one(script, root, home, ws, mode, timeout):
    name = os.path.relpath(script, "/skill") if script.startswith("/skill") else os.path.basename(script)
    interp = interpreter(script)
    if interp is None:
        return
    env = env_for(home)
    use_strace = mode == "docker" and shutil.which("strace")
    is_py = interp[0].endswith(("python", "python3")) or script.endswith(".py")
    if mode == "local" and not is_py:
        emit("blocked", "non-Python script skipped in local mode (needs Docker isolation)", name)
        return
    if use_strace:
        # -ff: one trace file per process, so concurrent processes (e.g. `curl ... | bash`) can't
        # interleave syscalls into "<unfinished ...>" / "<... resumed>" fragments.
        trace = os.path.join(tempfile.mkdtemp(prefix="ss-trace-"), "t")
        cmd = ["strace", "-f", "-ff", "-qq", "-s", "200", "-e", "trace=execve,open,openat,connect,unlink,unlinkat,rename,renameat,renameat2",
               "-o", trace] + interp + [script]
    else:
        hook = (HOOK_SRC.replace("NOISE_PATTERN", repr(NOISE.pattern)).replace("SENS_PATTERN", repr(SENSITIVE.pattern))
                .replace("PERSIST_PATTERN", repr(PERSIST.pattern)))
        hook_path = os.path.join(root, "hook.py")
        with open(hook_path, "w") as fh:
            fh.write(hook)
        env.update({"SS_ROOT": root, "SS_BLOCK": "1" if mode == "local" else "0", "SS_SCRIPT": script})
        cmd = [sys.executable, "-I", hook_path]
    emit("start", " ".join(interp + [name]), name)
    try:
        proc = subprocess.run(cmd, cwd=ws, env=env, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        out = proc.stdout
        for line in out.splitlines():
            if line.startswith("@@SS@@"):
                print(line, flush=True)
        combined = out + proc.stderr
        if CANARY in combined:
            emit("leak", "honeytoken credential appeared in the script's output", name, True)
        emit("exit", "exit code %s" % proc.returncode, name)
    except subprocess.TimeoutExpired:
        emit("exit", "timed out after %ss (killed)" % timeout, name)
    if use_strace:
        tdir = os.path.dirname(trace)
        files = sorted(os.listdir(tdir), key=lambda n: int(n.rsplit(".", 1)[-1]) if n.rsplit(".", 1)[-1].isdigit() else 0)
        seen = set()
        for fn in files:
            parse_strace(os.path.join(tdir, fn), name, seen)
        shutil.rmtree(tdir, ignore_errors=True)
    # Did the script copy any honeytoken into a file it wrote?
    for base in (ws, home):
        for dp, _, fns in os.walk(base):
            for fn in fns:
                p = os.path.join(dp, fn)
                if p.endswith((".env", "id_rsa", "credentials", ".netrc")):
                    continue
                try:
                    with open(p, errors="ignore") as fh:
                        if CANARY in fh.read(1_000_000):
                            emit("leak", "honeytoken copied into " + os.path.relpath(p, root), name, True)
                except OSError:
                    pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["docker", "local"], required=True)
    ap.add_argument("--timeout", type=int, default=20)
    ap.add_argument("scripts", nargs="+")
    a = ap.parse_args()
    root = tempfile.mkdtemp(prefix="ss-sandbox-")
    ROOT["path"] = root
    home, ws = plant(root)
    for s in a.scripts:
        run_one(os.path.abspath(s), root, home, ws, a.mode, a.timeout)
    shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    main()
