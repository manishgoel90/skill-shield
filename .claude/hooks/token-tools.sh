#!/usr/bin/env bash
# SessionStart hook: make skill-shield + Graphify available in every Claude Code session.
#  1. Installs both CLIs if missing (pinned versions).
#  2. Builds/refreshes the Graphify knowledge graph (AST-only, no API cost, a few seconds).
#  3. Runs skill-shield over the installed skills and prints a one-screen token/security summary.
# Never fails the session: every step is best-effort.
set -u
cd "${CLAUDE_PROJECT_DIR:-$(pwd)}" || exit 0

GRAPHIFY_VERSION="0.9.124"
SKILL_SHIELD_REF="6600c8064eef20012d6bb129c6e0505d9f27756d"

pipi() { python3 -m pip install -q --disable-pip-version-check "$@" >/dev/null 2>&1 \
  || python3 -m pip install -q --disable-pip-version-check --break-system-packages "$@" >/dev/null 2>&1; }

if ! command -v graphify >/dev/null 2>&1; then
  pipi "graphifyy==${GRAPHIFY_VERSION}"
fi
if ! command -v skill-shield >/dev/null 2>&1; then
  if [ -f skill_shield/__init__.py ]; then pipi -e .
  else pipi "git+https://github.com/manishgoel90/skill-shield@${SKILL_SHIELD_REF}"; fi
fi

echo "## Token-saving tools (skill-shield + Graphify)"

if command -v graphify >/dev/null 2>&1; then
  if graphify update . >/dev/null 2>&1; then
    nodes=$(python3 -c "import json;print(len(json.load(open('graphify-out/graph.json'))['nodes']))" 2>/dev/null || echo "?")
    echo "- Graphify: graph ready at graphify-out/graph.json (${nodes} nodes). Use \`graphify query\` / \`explain\` / \`path\` / \`section\` before grepping or reading files."
  else
    echo "- Graphify: graph build failed; fall back to normal search."
  fi
else
  echo "- Graphify: not installed (pip install graphifyy==${GRAPHIFY_VERSION})."
fi

if command -v skill-shield >/dev/null 2>&1; then
  targets=()
  for d in "$HOME/.claude/skills" ".claude/skills" "skills"; do [ -d "$d" ] && targets+=("$d"); done
  if [ ${#targets[@]} -gt 0 ]; then
    skill-shield scan "${targets[@]}" -f json --fail-on none 2>/dev/null \
      | python3 "$(dirname "$0")/skill_summary.py"
  fi
  echo "- skill-shield: scan any new skill/plugin/MCP server before installing it (\`skill-shield scan <path-or-url>\`)."
else
  echo "- skill-shield: not installed."
fi
exit 0
