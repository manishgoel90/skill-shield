# Launch kit

Ready-to-post copy for skill-shield. Every number comes from the real audit in [`audits/`](audits/) (27 Nov 2026), so it all holds up if someone checks. Post from your own accounts; attach a screenshot of the terminal scorecard (`skill-shield scan tests/fixtures/evil-skill`) and of the README audit table.

Repo: https://github.com/manishgoel90/skill-shield · Contact: info@aimmconsulting.in

---

## X / Twitter thread

**1/**
I scanned the 10 most-starred Agent Skill repos on GitHub: 1,313 skills you can `npx skills add` into Claude Code, Cursor or Codex.

Security: clean. 0 critical, 0 high.
Context bloat: not clean.

Here's what I found, and the open-source scanner I built to do it 🧵

**2/**
58% of those skills load more than 2,000 tokens into your context every time they fire. 15% load more than 5,000.

The biggest single skill is 32,874 tokens.

You pay for that in API credits *and* in worse agent accuracy (context rot).

**3/**
A third of the large skills (432) don't use progressive disclosure: one giant prompt instead of a short SKILL.md that links to reference files the agent opens only when needed.

183 break Anthropic's own 500-line guideline.

**4/**
Then there's the always-loaded cost: every installed skill puts its name and description in *every* session.

That's ~80 tokens per skill, so 100 skills means ~8,000 tokens gone before you type a word.

**5/**
Security was the reason I built this. A skill is a stranger's instructions plus scripts, handed to an agent with shell access.

skill-shield catches:
• invisible Unicode "ASCII smuggling" (it decodes the hidden text)
• hidden HTML-comment instructions
• `curl | sh`, base64 → exec
• scripts that read ~/.ssh or ~/.aws AND call the network

**6/**
It also audits MCP configs: unpinned `npx -y` servers that auto-update on every launch, hard-coded tokens, Docker servers mounting your whole disk, and tool-poisoning in tool descriptions.

**7/**
Honesty note: my first pass flagged 21 "high" findings in the top 10. I checked every one by hand. All 21 were false positives: security tools shipping attack test-vectors, docs warning *against* `curl | sh`.

Each became a rule fix plus a regression test. A scanner that cries wolf is useless.

**8/**
Zero dependencies, no API key, runs in seconds:

pipx install git+https://github.com/manishgoel90/skill-shield
skill-shield scan <any-github-url>

There's also a Claude Code plugin, a GitHub Action (SARIF), a Docker sandbox dry-run with honeytoken creds, and an optional Claude semantic pass.

**9/**
It's MIT and open source. Run it on the skill you're about to install and post your scorecard 👇

github.com/manishgoel90/skill-shield

Need a human-verified security & token report for your company's skills and MCP servers? Reach out to AIMM Consulting: info@aimmconsulting.in

---

## LinkedIn

**Before your developers install another AI agent skill, read this.**

Claude Code, Cursor and Codex can now install "skills": bundles of instructions and scripts that anyone can publish on GitHub. Developers add them with one command. The agent then follows those instructions with access to your source code, your shell and your credentials.

So I built **skill-shield**, an open-source scanner that audits a skill or MCP server *before* it's installed. It checks for prompt injection, hidden Unicode text, secret exfiltration, malicious shell commands and unpinned dependencies, and measures how many tokens the skill adds to every session.

Then I ran it on the 10 most-starred skill repositories, **1,313 skills** in total.

✅ **Security:** zero critical or high findings. The popular repos are clean, and I hand-verified every flag to make sure.
⚠️ **Cost & accuracy:** 58% of skills inject more than 2,000 tokens every time they run; 15% more than 5,000. A third of the large ones load everything up front instead of on demand. Across a team, that is real API spend and measurably worse agent output.

What this means for engineering leaders:
1. **Treat skills and MCP servers like dependencies.** Review them, pin them, scan them in CI.
2. **Budget context like you budget compute.** Every always-loaded skill taxes every session.
3. **Popular ≠ audited.** The top 10 are fine. The long tail of 45,000+ skills is where the risk is.

skill-shield is MIT-licensed, has zero dependencies, needs no API key, and ships as a CLI, a Claude Code plugin and a GitHub Action:
👉 https://github.com/manishgoel90/skill-shield

**Need a report for your company's skills?** The tool is free; if you want a human-verified security & token report on the skills, plugins and MCP servers your team actually uses, reach out to AIMM Consulting: **info@aimmconsulting.in** (subject: "Skill security report").

#AIAgents #ClaudeCode #MCP #AppSec #LLMSecurity #DevTools

---

## LinkedIn: company report offer (post 2–3 days after the launch post)

**Do you know which AI agent skills your developers have installed?**

Most teams don't. Skills and MCP servers are one-command installs for Claude Code, Cursor, Codex and Copilot, and each one hands a stranger's instructions and scripts to an agent that can read your code and run shell commands.

Last week I open-sourced skill-shield and used it to audit the 10 most-starred skill repos (1,313 skills). The popular ones were clean. The long tail is where the risk is, and where most of the token waste is.

**If you want to know where your company stands, AIMM Consulting now offers a Skill & MCP Security Report:**
🔍 Inventory of every skill, plugin and MCP server in use, and whether it's pinned
🛡️ Full security scan, with every serious finding verified by hand (no scanner noise)
🧪 Sandbox run: what each skill's scripts actually read, write and try to reach
🔐 Agent permissions review
💸 Token cost per skill, and what fixing the worst ones saves
✅ A prioritised fix list, optionally as ready-to-merge PRs, plus a CI guardrail so it stays clean

📩 **Reach out: info@aimmconsulting.in** (subject: "Skill security report")
Details: https://github.com/manishgoel90/skill-shield/blob/main/SERVICES.md

The scanner itself stays free and open source: https://github.com/manishgoel90/skill-shield

#AIAgents #AppSec #ClaudeCode #MCP #DevSecOps

---

## Hacker News (Show HN)

**Title:** Show HN: skill-shield – scan Agent Skills and MCP servers for injection and token bloat

**Text:**
Agent Skills (SKILL.md bundles for Claude Code, Cursor, Codex…) and MCP servers are installed with one command and then run with your agent's file and shell access. I wanted something like `npm audit` for them, so I built skill-shield.

It's a zero-dependency Python CLI. It flags hidden Unicode (tag-character "ASCII smuggling", which it decodes; bidi; zero-width), instructions hidden in HTML comments, instruction-override and concealment phrasing, `curl | sh` and decode-and-exec, credential-store reads correlated with network egress (via AST for Python, so `os.environ.copy()` for a subprocess doesn't trip it), and MCP configs with unpinned `npx -y` packages, inline shells or hard-coded tokens. It also profiles token cost in three layers: always-loaded metadata, the on-trigger body, and on-demand references.

I ran it on the 10 most-starred skill repos (1,313 skills). No critical or high findings after manual verification. The first pass had 21 highs, all false positives from security tools' own test corpora and docs quoting attacks, and I turned each into a rule fix plus a regression test. Tokens are the real issue: 58% of skills load more than 2k tokens on trigger, 15% more than 5k, and a third of the large ones don't use progressive disclosure.

Opt-in extras: a Docker sandbox dry-run (`--network none`, strace, honeytoken creds in a fake $HOME) and a semantic review with Claude. Static analysis is evadable; "no findings" means "nothing obvious", and the README says so.

Feedback welcome, especially false positives and evasions.

---

## Reddit: r/ClaudeAI (also r/cursor, r/LocalLLaMA)

**Title:** I audited the 10 most-starred skill repos (1,313 skills). Security is fine; 58% are token hogs. Open-source scanner inside.

**Body:**
Built a free scanner for skills and MCP configs, `skill-shield`. Run `skill-shield scan <github-url>` and you get a scorecard (security grade, token cost, injection/exfil/exec counts) in a few seconds, with no API key.

Results on the top 10 by stars:
- 0 critical or high security findings (I hand-checked everything it flagged)
- 766 / 1,313 skills load >2,000 tokens when they fire; 201 load >5,000
- 432 big skills don't split into reference files (no progressive disclosure)
- ~80 tokens per installed skill are loaded into *every* session just for the name and description

It also has `skill-shield compress` to write a slimmer copy of a skill (it moved 40% of the tokens out of my bloated test skill), a Claude Code plugin so you can just ask "is this skill safe to install?", and a GitHub Action.

Repo + full table: https://github.com/manishgoel90/skill-shield. Tell me what it gets wrong.

---

## Cold email (to teams that publish MCP servers or skills)

**Subject:** Ran a security + token audit on {{repo}}

Hi {{name}},

I maintain skill-shield, an open-source scanner for Agent Skills and MCP servers. I ran it on {{repo}}: {{one-line result, e.g. "no security issues; three skills load 6–9k tokens each on trigger, and the MCP config uses an unpinned `npx -y`, which auto-updates on every launch"}}.

Full scorecard: {{link to gist / issue}}

If useful, I can send a PR that splits the large skills into progressive-disclosure reference files and pins the server version, or do a deeper review of your agent's permissions and tool descriptions.

Manish
AIMM Consulting · info@aimmconsulting.in
https://github.com/manishgoel90/skill-shield
P.S. If a full report across all your skills and MCP servers would help, here's what it covers: https://github.com/manishgoel90/skill-shield/blob/main/SERVICES.md

---

## Posting tips

- **Lead with the data, not the tool.** "I scanned 1,313 skills" gets clicks; "I built a scanner" doesn't.
- **Show, don't claim.** Attach the terminal scorecard and the audit table as images.
- **Be generous to the projects.** They all came out clean on security; say so. Tag maintainers only to say something positive or to send a useful PR.
- **Answer every comment on day one,** especially false-positive reports. Fix them fast and reply with the commit link; that's what earns stars.
- **Best times:** Show HN on a weekday 8–10am US Eastern; X and LinkedIn on Tuesday–Thursday mornings.
- **Next step:** open polite PRs to 2–3 of the audited repos that compress an oversized skill. A merged PR in a 100k-star repo is the best portfolio item you can have.
