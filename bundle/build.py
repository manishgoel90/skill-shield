#!/usr/bin/env python3
"""Build a self-contained skill zip (SKILL.md at the root, scanner vendored under scripts/) for
skill marketplaces such as Agensi. Usage: python3 bundle/build.py [--out dist/skill-shield-skill.zip]"""

import argparse
import os
import shutil
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def build(out: str) -> str:
    stage = tempfile.mkdtemp(prefix="ss-bundle-")
    try:
        os.makedirs(os.path.join(stage, "scripts"))
        shutil.copy(os.path.join(HERE, "SKILL.md"), os.path.join(stage, "SKILL.md"))
        shutil.copy(os.path.join(ROOT, "LICENSE"), os.path.join(stage, "LICENSE"))
        shutil.copy(os.path.join(HERE, "run.py"), os.path.join(stage, "scripts", "run.py"))
        shutil.copytree(os.path.join(ROOT, "skill_shield"), os.path.join(stage, "scripts", "skill_shield"),
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
            for dp, _, fns in os.walk(stage):
                for fn in sorted(fns):
                    full = os.path.join(dp, fn)
                    zf.write(full, os.path.relpath(full, stage))
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(ROOT, "dist", "skill-shield-skill.zip"))
    print(build(ap.parse_args().out))
