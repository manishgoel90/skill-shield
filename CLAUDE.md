# Token-saving rules (apply in every session)

A SessionStart hook (`.claude/hooks/token-tools.sh`) installs **skill-shield** and **Graphify**, builds the code graph and prints a token summary of the installed skills. Follow these rules:

## skill-shield
- Before installing, adding or trying any skill, plugin or MCP server, run `skill-shield scan <path-or-github-url> --fail-on none` and report the grade, token cost and any CRITICAL/HIGH findings. Do not install on CRITICAL/HIGH without the user's OK.
- When a skill's `compressible` tokens are large, suggest `skill-shield compress <dir> --out <dir>-compressed`.
- Prefer skills with low always-loaded tokens and progressive disclosure.

## graphify

This project has a knowledge graph at graphify-out/ with god nodes, community structure, and cross-file relationships.

Rules:
- When graphify-out/graph.json exists, run `graphify query "<question>"` before your first grep, search or source-file read for a codebase question, and put this rule in every subagent prompt that explores code. Read raw files only for lines the graph or an earlier read already located. Use `graphify path "<A>" "<B>"` for relationships and `graphify explain "<concept>"` for focused concepts. When the answer is under a Markdown heading, `graphify section "<heading>"` prints that section's text, so the .md need not be opened. These return a scoped subgraph, usually much smaller than GRAPH_REPORT.md or raw grep output.
- If graphify-out/wiki/index.md exists, use it for broad navigation instead of raw source browsing.
- Read graphify-out/GRAPH_REPORT.md only for broad architecture review or when query/path/explain do not surface enough context.
- After modifying code, run `graphify update .` to keep the graph current (AST-only, no API cost).
- graphify-out/ is gitignored and rebuilt at session start; do not commit it.
