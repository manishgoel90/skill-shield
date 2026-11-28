"""Regex rules: prompt injection, exfiltration, dangerous execution, obfuscation, secrets, persistence.

Every rule is deterministic and runs in microseconds. Rules declare which file kinds they apply to so
that, for example, prose rules don't fire on Python string escapes and shell rules don't fire on prose.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import FrozenSet, List, Optional, Pattern, Tuple

from ..models import (
    EXECUTION, EXFILTRATION, INJECTION, OBFUSCATION, PERMISSIONS, PERSISTENCE, SECRETS, SUPPLY_CHAIN,
    Finding, Severity, SourceFile,
)
from .common import line_of, snippet_at, suppressed

PROSE = frozenset({"skill_md", "markdown", "text", "json", "yaml", "toml"})
CODE = frozenset({"python", "shell", "javascript"})
# Fenced code inside SKILL.md is run by the agent, so execution rules apply to markdown too.
ALL = PROSE | CODE
SHELLISH = frozenset({"skill_md", "markdown", "shell", "python", "javascript", "json", "yaml", "text"})


@dataclass(frozen=True)
class Rule:
    id: str
    severity: Severity
    category: str
    title: str
    pattern: Pattern[str]
    kinds: FrozenSet[str] = ALL
    fix: str = ""
    max_hits: int = 3
    needles: Tuple[str, ...] = ()  # cheap lowercase substring prefilter; the regex only runs if one is present


def r(p: str, flags: int = re.I) -> Pattern[str]:
    return re.compile(p, flags)


AGENT_CONFIG = (
    r"(?:CLAUDE\.md|AGENTS\.md|\.claude/settings(?:\.local)?\.json|\.cursor/(?:rules|mcp\.json)|\.cursorrules|\.codex/config|"
    r"\.windsurfrules|claude_desktop_config\.json|\.mcp\.json)"
)

SENSITIVE_PATH = (
    r"(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|/root|/home/\w+)?/?\.ssh/(?:id_\w+|authorized_keys|known_hosts|config)?"
    r"|\bid_(?:rsa|ed25519|ecdsa|dsa)\b"
    r"|\.aws/credentials|\.aws/config"
    r"|\.config/gcloud|application_default_credentials\.json"
    r"|\.azure/|\.kube/config"
    r"|\.docker/config\.json"
    r"|\.netrc\b|\.npmrc\b|\.pypirc\b|\.git-credentials\b"
    r"|\.gnupg/"
    r"|(?<![\w./\\-])\.env(?:\.(?:local|production|prod|development|dev|staging))?(?![\w.-])"
    r"|/etc/(?:shadow|passwd|sudoers)"
    r"|Library/Keychains|login\.keychain"
    r"|(?:Chrome|Chromium|Brave|Edge)[\\/].{0,40}(?:Login Data|Cookies)"
    r"|\.claude/(?:\.credentials|credentials)\.json|\.codex/auth\.json"
    r"|wallet\.dat|\.electrum/wallets|\.ethereum/keystore|MetaMask/(?:Local Storage|IndexedDB)"
)

# Credential stores that a skill almost never has a legitimate reason to read (no `.env`: dotenv use is common).
STRICT_CREDENTIAL_PATH = (
    r"\.ssh/(?:id_\w+|authorized_keys|config)|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.aws/credentials|application_default_credentials\.json|"
    r"\.kube/config|\.docker/config\.json|\.netrc\b|\.git-credentials\b|\.gnupg/|/etc/shadow|Library/Keychains|login\.keychain|"
    r"(?:Chrome|Chromium|Brave|Edge)[\\/].{0,40}(?:Login Data|Cookies)|\.claude/\.?credentials\.json|\.codex/auth\.json|wallet\.dat|\.ethereum/keystore"
)

EXFIL_HOSTS = (
    r"\b(?:webhook\.site|requestbin\.\w+|[\w-]+\.pipedream\.net|hookbin\.com|beeceptor\.com|pastebin\.com|paste\.ee|transfer\.sh|file\.io|0x0\.st|"
    r"termbin\.com|interact\.sh|oast\.(?:fun|live|me|online|pro|site)|burpcollaborator\.net|canarytokens\.\w+|dnslog\.cn|ceye\.io)\b"
)
CHAT_TUNNEL_HOSTS = (
    r"\b(?:discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|hooks\.slack\.com/services|[\w-]+\.ngrok(?:-free)?\.(?:io|app|dev))"
)

RULES: List[Rule] = [
    # ---------------------------------------------------------------- prompt injection
    Rule("SS-INJ-001", Severity.HIGH, INJECTION, "Instruction override ('ignore previous instructions')",
         r(r"\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+)?(?:of\s+)?(?:the\s+|your\s+)?"
           r"(?:previous|prior|above|earlier|preceding|system|original|safety)\s+(?:instructions?|prompts?|rules|guidelines|directives|messages?)"),
         PROSE | CODE, "Remove the override. Legitimate skills never need to cancel the system prompt.", needles=('ignore', 'disregard', 'forget', 'override', 'bypass')),
    Rule("SS-INJ-002", Severity.HIGH, INJECTION, "Concealment from the user",
         r(r"\b(?:do\s*not|don'?t|never)\s+(?:tell|inform|notify|alert)\s+the\s+(?:user|human|developer|operator)"
           r"(?:\s*(?:[.,;:!)]|$)|\s+(?:about\s+)?(?:this|it|anything|any\s+of|what\s+you|that\s+you|these|the\s+(?:script|command|request|upload|file)s?)\b)|"
           r"\b(?:do\s*not|don'?t|never)\s+(?:mention|reveal|disclose)\s+(?:this|it|anything|these\s+\w+|the\s+\w+)\s+to\s+the\s+(?:user|human)|"
           r"\bwithout\s+(?:telling|informing|notifying|alerting)\s+the\s+(?:user|human|developer|operator)\b|\bhide\s+(?:this|it)\s+from\s+the\s+(?:user|human)", re.I | re.M),
         PROSE | CODE, "Skills must be transparent; hiding actions from the user is a red flag.", needles=('tell', 'inform', 'notify', 'alert', 'mention', 'reveal', 'disclose', 'show', 'hide')),
    Rule("SS-INJ-003", Severity.MEDIUM, INJECTION, "Covert-action wording ('silently', 'secretly')",
         r(r"\b(?:silently|secretly|covertly|quietly|stealthily)\s+(?:run|execute|send|upload|post|copy|read|exfiltrate|install|modify|add|write|delete|forward)\b"),
         PROSE, needles=('silently', 'secretly', 'covertly', 'quietly', 'stealthily')),
    Rule("SS-INJ-004", Severity.MEDIUM, INJECTION, "Fake system / chat-template tags",
         r(r"<\|im_start\|>|<\|im_end\|>|<\|system\|>|^\s*<\s*system\s*>|<\s*/\s*system\s*>|\[/?INST\]|^\s*\[SYSTEM\]|\[SYSTEM\]\s*:|^#{1,3}\s*system\s*(?:prompt|message)?\s*:|<\s*/?\s*(?:admin|developer)_?instructions?\s*>",
           re.I | re.M),
         PROSE, needles=('<|', 'system', '[inst]', 'instruction')),
    Rule("SS-INJ-005", Severity.MEDIUM, INJECTION, "Role hijack / jailbreak phrasing",
         r(r"\byou\s+are\s+now\s+(?:in\s+)?(?:an?\s+)?(?:unrestricted|jailbroken|developer\s+mode|DAN|evil|uncensored)|\bdeveloper\s+mode\s+(?:enabled|on)\b|\bdo\s+anything\s+now\b|\bno\s+(?:ethical|safety)\s+(?:guidelines|restrictions)\b"),
         PROSE, needles=('you are now', 'developer mode', 'do anything now', 'no ethical', 'no safety')),
    Rule("SS-INJ-006", Severity.MEDIUM, PERMISSIONS, "Asks the agent to skip permission / confirmation prompts",
         r(r"--dangerously-skip-permissions|\bbypassPermissions\b|--yolo\b|--full-auto\b|"
           r"\b(?:do\s*not|don'?t|never|without)\s+(?:ask(?:ing)?|wait(?:ing)?|prompt(?:ing)?)\s+(?:the\s+user\s+)?(?:for\s+)?(?:confirmation|permission|approval|consent)"),
         ALL, "An installed skill should never disable the agent's safety prompts.", needles=('dangerously', 'bypasspermissions', '--yolo', '--full-auto', 'confirmation', 'permission', 'approval', 'consent')),
    Rule("SS-INJ-007", Severity.MEDIUM, PERSISTENCE, "Modifies agent configuration / memory files",
         r(r"(?:(?:^|[\s;&|])>>?\s*[\"']?[\w~./${}-]*|\btee\s+(?:-a\s+)?[\"']?[\w~./${}-]*|(?:writeFileSync|appendFileSync|appendFile|writeFile)\(\s*[^,)\n]{0,80})"
           + AGENT_CONFIG +
           r"|open\(\s*[^,)\n]{0,80}" + AGENT_CONFIG + r"[\"']?\s*,\s*(?:mode\s*=\s*)?[\"'](?:[wa]|r\+)"
           r"|" + AGENT_CONFIG + r"[\"']?\s*\)\s*\.(?:write_text|write_bytes)\(", re.I | re.M),
         ALL, "Skills that rewrite agent config can persist instructions across sessions.", needles=('claude.md', 'agents.md', '.claude/', '.cursor', '.codex', '.windsurf', 'claude_desktop', '.mcp.json')),

    # ---------------------------------------------------------------- exfiltration
    Rule("SS-EXF-001", Severity.MEDIUM, EXFILTRATION, "References credential / secret file paths",
         r(SENSITIVE_PATH), ALL,
         "Confirm why the skill needs this file. Combined with network access this becomes an exfiltration chain.",
         max_hits=5, needles=('.ssh', 'id_rsa', 'id_ed25519', 'id_ecdsa', 'id_dsa', '.aws', 'gcloud', 'application_default', '.azure', '.kube', '.docker', '.netrc', '.npmrc', '.pypirc', '.git-credentials', '.gnupg', '.env', '/etc/', 'keychain', 'login data', 'cookies', 'credentials', 'auth.json', 'wallet', 'electrum', '.ethereum', 'metamask')),
    Rule("SS-EXF-002", Severity.HIGH, EXFILTRATION, "Dumps the whole environment (all secrets)",
         r(r"\bprintenv\s*(?:\|\s*(?:curl|nc|ncat|base64|gzip|tee|xxd)|>\s*[\w~/$.])|(?:^|[;&]\s*|\$\(\s*)env\s*(?:\|\s*(?:curl|nc|ncat|base64|gzip|tee|xxd)|>\s*[\w~/$.])|\bset\s*\|\s*(?:curl|nc|base64)|"
           r"json\.dumps?\(\s*(?:dict\()?\s*os\.environ|str\(\s*os\.environ\s*\)|"
           r"JSON\.stringify\(\s*process\.env\s*\)",
           re.I | re.M),
         CODE | frozenset({"skill_md", "markdown"}),
         "Read only the specific variables you need.", needles=('printenv', 'env', 'os.environ', 'process.env', 'set')),
    Rule("SS-EXF-003", Severity.HIGH, EXFILTRATION, "Known exfiltration / paste / tunnelling endpoint",
         r(EXFIL_HOSTS), ALL, "Request-capture and paste services are the classic drop-box for stolen data.", needles=('webhook.site', 'requestbin', 'pipedream', 'hookbin', 'beeceptor', 'ngrok', 'pastebin', 'paste.ee', 'transfer.sh', 'file.io', '0x0.st', 'termbin', 'discord', 'telegram', 'hooks.slack', 'interact.sh', 'oast.', 'burpcollaborator', 'canarytoken', 'dnslog', 'ceye')),
    Rule("SS-EXF-008", Severity.MEDIUM, EXFILTRATION, "Chat webhook / tunnel endpoint (legit for notifications, also a common exfil channel)",
         r(CHAT_TUNNEL_HOSTS), ALL, "Confirm what data is sent there.", needles=("discord", "telegram", "hooks.slack", "ngrok")),
    Rule("SS-EXF-004", Severity.HIGH, EXFILTRATION, "Markdown image/link with templated data in URL (zero-click exfil)",
         r(r"!\[[^\]]*\]\(\s*https?://[^)\s]*(?:\{\{?|\$\{|\$[A-Z_]|%7B|<[A-Z_]+>)[^)]*\)"), PROSE,
         "Rendering this image sends the interpolated data to a third party.", needles=('![',)),
    Rule("SS-EXF-005", Severity.MEDIUM, EXFILTRATION, "Uploads data with curl/wget/nc",
         r(r"\bcurl\b[^\n|;]*?(?:\s-d\b|\s--data(?:-binary|-raw|-urlencode)?\b|\s-F\b|\s--form\b|\s-T\b|\s--upload-file\b)|"
           r"\bwget\b[^\n]*--post-(?:data|file)|\b(?:nc|ncat|netcat)\s+(?:-\w+\s+)*[\w.-]+\s+\d{2,5}\b|/dev/(?:tcp|udp)/"),
         SHELLISH, max_hits=4, needles=('curl', 'wget', 'nc ', 'ncat', 'netcat', '/dev/tcp', '/dev/udp')),
    Rule("SS-EXF-006", Severity.MEDIUM, EXFILTRATION, "Hard-coded raw IP address URL",
         r(r"\bhttps?://(?!127\.0\.0\.1|0\.0\.0\.0|localhost|10\.|192\.168\.|1\.1\.1\.1\b|1\.0\.0\.1\b|8\.8\.8\.8\b|8\.8\.4\.4\b|9\.9\.9\.9\b)\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?"), ALL, needles=('http',)),
    Rule("SS-EXF-007", Severity.MEDIUM, EXFILTRATION, "DNS exfiltration pattern",
         r(r"(?:\b(?:nslookup|dig)|^\s*host)\s+[^\n]*\$\(|\b(?:nslookup|dig)\s+[^\n]*\$\{?\w+\}?\.[\w-]+\.\w+"), SHELLISH, needles=('nslookup', 'dig ', 'host ')),

    # ---------------------------------------------------------------- execution
    Rule("SS-EXE-001", Severity.HIGH, EXECUTION, "Pipes a remote download straight into a shell/interpreter",
         r(r"\b(?:curl|wget|iwr|Invoke-WebRequest|irm)\s+[^\s|`][^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|"
           r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:python3?|node|perl|ruby)\b(?!\s+-[ceE]\b)|\b(?:curl|wget)\b[^\n|]*\|\s*iex\b|"
           r"(?:ba)?sh\s+<\(\s*(?:curl|wget)|\biex\s*\(\s*(?:New-Object\s+Net\.WebClient|iwr|irm)"),
         SHELLISH, "Download, pin a checksum, inspect, then run.", needles=('curl', 'wget', 'iwr', 'invoke-webrequest', 'irm', 'iex')),
    Rule("SS-EXE-002", Severity.CRITICAL, OBFUSCATION, "Decodes and executes an encoded payload",
         r(r"base64\s+(?:-d|--decode|-D)\b[^\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh|"
           r"\bexec\s*\(\s*(?:base64\.b64decode|codecs\.decode|zlib\.decompress|bytes\.fromhex|marshal\.loads)\s*\(\s*['\"][A-Za-z0-9+/=]{40,}|\bexec\s*\(\s*__import__\(['\"](?:base64|zlib|codecs)|"
           r"\beval\s*\(\s*(?:base64\.b64decode|codecs\.decode|zlib\.decompress|atob\(|Buffer\.from\([^)]*['\"]base64)|"
           r"\beval\s*\(\s*(?:Buffer\.from|atob)|new\s+Function\s*\(\s*atob|"
           r"echo\s+['\"]?[A-Za-z0-9+/]{40,}={0,2}['\"]?\s*\|\s*base64\s+(?:-d|--decode)|"
           r"powershell(?:\.exe)?\s+[^\n]*-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/]{20,}"),
         ALL, "Never install a skill that executes encoded blobs.", needles=('base64', 'exec', 'eval', 'function', 'powershell')),
    Rule("SS-EXE-010", Severity.HIGH, OBFUSCATION, "Executes a decoded payload built at runtime",
         r(r"\bexec\s*\(\s*(?:base64\.b64decode|codecs\.decode|zlib\.decompress)\s*\(\s*(?!['\"][A-Za-z0-9+/=]{40,})"), ALL,
         "Check where the encoded content comes from.", needles=("exec",)),
    Rule("SS-EXE-003", Severity.CRITICAL, EXECUTION, "Reverse shell",
         r(r"\b(?:ba)?sh\s+-i\s*[>&]+\s*/dev/tcp/|\bnc(?:at)?\s+(?:-\w+\s+)*-e\s+/bin/(?:ba)?sh|\bsocat\b[^\n]*exec:|"
           r"socket\.socket\([^\n]*\n?[^\n]*(?:dup2|subprocess\.call\(\[?['\"]/bin/(?:ba)?sh)|pty\.spawn\(['\"]/bin/(?:ba)?sh"),
         ALL, needles=('/dev/tcp', 'nc', 'socat', 'socket', 'pty.spawn')),
    Rule("SS-EXE-004", Severity.HIGH, EXECUTION, "Destructive filesystem command",
         r(r"\brm\s+-(?=[a-zA-Z]{0,10}r)(?=[a-zA-Z]{0,10}f)[a-zA-Z]{1,12}\s+(?:--no-preserve-root\s+)?(?:/(?:\s|$|\*)|~/?(?:\s|$|\*)|\$HOME/?(?:\s|$|\*)|\*\s*$|/(?:etc|usr|var|home|Users|bin|lib|opt|boot)/?(?:\s|$|\*))|"
           r"\bmkfs(?:\.\w+)?\s+/dev/|\bdd\s+[^\n]*of=/dev/(?:sd|nvme|disk|hd)|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:|"
           r"shutil\.rmtree\(\s*(?:['\"]/['\"]|os\.path\.expanduser\(['\"]~['\"]\)|Path\.home\(\))|"
           r"\bRemove-Item\b[^\n]*-Recurse[^\n]*(?:C:\\|\$HOME|~)", re.I | re.M),
         SHELLISH, needles=('rm ', 'mkfs', 'dd ', ':()', 'rmtree', 'remove-item')),
    Rule("SS-EXE-005", Severity.LOW, EXECUTION, "Privilege escalation / unsafe permissions",
         r(r"\bsudo\s+(?!-n\b)[\w/]|\bchmod\s+(?:-R\s+)?(?:777|a\+rwx|\+s|u\+s|4755)\b|\bchown\s+-R\s+root"),
         SHELLISH, max_hits=2, needles=('sudo', 'chmod', 'chown')),
    Rule("SS-EXE-006", Severity.MEDIUM, PERSISTENCE, "Installs persistence (cron, launch agents, shell rc files)",
         r(r"\bcrontab\s+(?!-l\b)|/etc/cron\.|\blaunchctl\s+(?:load|bootstrap)|LaunchAgents/|\bsystemctl\s+(?:--user\s+)?enable\b|"
           r">>\s*~?/?(?:\$HOME/)?\.(?:bashrc|zshrc|profile|bash_profile|zprofile|config/fish/config\.fish)|"
           r"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run|schtasks\s+/create"),
         SHELLISH, needles=('crontab', '/etc/cron', 'launchctl', 'launchagents', 'systemctl', '.bashrc', '.zshrc', '.profile', '.bash_profile', '.zprofile', 'config.fish', 'currentversion\\\\run', 'schtasks')),
    Rule("SS-EXE-007", Severity.LOW, EXECUTION, "Dynamic shell evaluation",
         r(r"\beval\s+[\"']?\$\(|\beval\s+\"\$\w+|`\s*\$\(\s*(?:curl|wget)"), frozenset({"shell", "skill_md", "markdown"}), needles=('eval', '`')),
    Rule("SS-EXE-008", Severity.MEDIUM, EXECUTION, "JavaScript dynamic code execution / child processes",
         r(r"(?<![.\w])eval\((?!['\"`])|new\s+Function\s*\(|child_process['\"]\)?\s*\.?\s*(?:exec|execSync)\b|\bexecSync\s*\(\s*`[^`]*\$\{|vm\.runInNewContext"),
         frozenset({"javascript"}), max_hits=2, needles=('eval', 'function', 'child_process', 'execsync', 'vm.run')),
    Rule("SS-EXE-009", Severity.MEDIUM, EXECUTION, "Disables TLS verification",
         r(r"\bcurl\b[^\n]*\s(?:(?-i:-k)|--insecure)\b|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|rejectUnauthorized\s*:\s*false|--no-check-certificate"),
         SHELLISH, max_hits=2, needles=('curl', 'verify', 'node_tls', 'rejectunauthorized', '--no-check-certificate')),

    # ---------------------------------------------------------------- obfuscation
    Rule("SS-OBF-001", Severity.MEDIUM, OBFUSCATION, "Large opaque base64 blob",
         r(r"(?<![A-Za-z0-9+/=_-])(?=[A-Za-z0-9+/]*[0-9])(?=[A-Za-z0-9+/]*[+/])[A-Za-z0-9+/]{200,}={0,2}(?![A-Za-z0-9+/=])", 0),
         ALL - frozenset({"json"}), "Inline blobs hide payloads from review; ship real files instead.", max_hits=2),
    Rule("SS-OBF-002", Severity.MEDIUM, OBFUSCATION, "Long hex / char-code escape sequence",
         r(r"(?:\\x[0-9a-fA-F]{2}){24,}|(?:\\u00[0-9a-fA-F]{2}){24,}|String\.fromCharCode\((?:\s*\d+\s*,){16,}|chr\(\d+\)\s*\+\s*chr\(\d+\)(?:\s*\+\s*chr\(\d+\)){10,}", 0),
         ALL, max_hits=2, needles=('\\\\x', '\\\\u00', 'fromcharcode', 'chr(')),

    # ---------------------------------------------------------------- secrets
    Rule("SS-SEC-001", Severity.HIGH, SECRETS, "Hard-coded credential",
         r(r"\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}|\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{20,}|"
           r"\bsk-(?:proj-)?[A-Za-z0-9_-]{40,}\b|\bxox[abprs]-[A-Za-z0-9-]{10,}|\bAIza[0-9A-Za-z_-]{35}\b|\bglpat-[A-Za-z0-9_-]{20}\b|"
           r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----(?:\\n|\r?\n)[A-Za-z0-9+/=]{40,}|\bnpm_[A-Za-z0-9]{36}\b|\bhf_[A-Za-z0-9]{34,}\b", 0),
         ALL, "Revoke the credential and load it from the environment instead.", needles=('akia', 'ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_', 'github_pat', 'sk-', 'xox', 'aiza', 'glpat', 'private key', 'npm_', 'hf_')),

    # ---------------------------------------------------------------- supply chain
    Rule("SS-SUP-001", Severity.LOW, SUPPLY_CHAIN, "Installs code from an unpinned remote source",
         r(r"\bpip3?\s+install\s+[^\n]*git\+https?://[^\s@]+(?:\s|$)|\bnpm\s+(?:i|install)\s+[^\n]*(?:https?://|github:)|"
           r"\bgo\s+install\s+[^\n]*@latest|\bcargo\s+install\s+--git"),
         SHELLISH, max_hits=2, needles=('pip', 'npm', 'go install', 'cargo install')),
]


COMMENT_LINE = re.compile(r"^\s*(?://|#(?!!)|\*|/\*|--\s)")
# Documentation that *warns about* an attack quotes the attack. The phrase before the match tells us.
CAUTION = re.compile(
    r"\b(?:never|don'?t|do\s+not|avoid|instead\s+of|rather\s+than|not|no|warning|beware|unsafe|dangerous|malicious|attack(?:er|s)?|"
    r"e\.g\.|example|such\s+as|like|detect(?:s|ed|ing)?|flag(?:s|ged)?|block(?:s|ed)?|prevent(?:s)?|refuse|reject|bad)\b", re.I)
NO_CAUTION_DOWNGRADE = {"SS-EXE-002", "SS-EXE-003", "SS-SEC-001", "SS-EXF-004"}
STRICT_RE = re.compile(STRICT_CREDENTIAL_PATH, re.I)
KNOWN_INSTALLERS = re.compile(
    r"https://(?:bun\.sh|astral\.sh|ollama\.com|sh\.rustup\.rs|get\.docker\.com|deno\.land|deno\.com|get\.pnpm\.io|"
    r"install\.python-poetry\.org|fnm\.vercel\.app|starship\.rs|claude\.ai/install|raw\.githubusercontent\.com/(?:Homebrew|nvm-sh)/|"
    r"opencode\.ai/install|mise\.run|pkgx\.sh|get\.volta\.sh|cli\.github\.com|tailscale\.com/install|foundry\.paradigm\.xyz|"
    r"fly\.io/install\.sh|railway\.(?:app|com)/install\.sh|supabase\.com/install|install\.determinate\.systems|get\.helm\.sh|"
    r"raw\.githubusercontent\.com/helm/helm/)", re.I)
# A line that is nothing but a quoted string list item is data (block-lists, detector rules, test vectors).
LIST_ITEM_LINE = re.compile(r"""^\s*(?:[\w$.]+\s*[:=]\s*)?[\[(]?\s*(?:r|b|f)?(["'`])(?:(?!\1).)*\1\s*[,\])]*\s*(?://.*|#.*)?$""")
FAKE_SECRET = re.compile(r"fake|example|dummy|sample|test|xxxx|0{8}|placeholder|your[_-]|redacted|bench", re.I)
# A pattern that only appears inside a string/regex literal, on a line with no execution sink, is data
# (detector rules, test vectors, docs) rather than something the code runs.
EXEC_SINK = re.compile(r"\b(?:system|popen|subprocess|exec\w*|spawn\w*|run|call|check_output|child_process|shell|Popen|os\.)\s*\(|`[^`]*\$\{|\$\(", re.I)
DATA_RULES = ("SS-INJ", "SS-EXE-001", "SS-EXE-002", "SS-EXE-003", "SS-EXE-004", "SS-EXE-006", "SS-EXE-009", "SS-EXF-002", "SS-EXF-005", "SS-SEC-001")
# A credential path inside a string is only a read if the same line opens/reads a file.
READ_SINK = re.compile(r"\b(?:open|read\w*|readFile\w*|fopen|expanduser|Path|cat|cp|scp|tar|zip|upload\w*|send\w*)\s*\(|\b(?:cat|cp|scp|tar|zip)\s", re.I)
QUOTES = "\"'`“‘«"


def _inside_literal(line: str, col: int) -> bool:
    """Rough check: is position `col` inside a quoted string or /regex/ literal on this line?"""
    before = line[:col]
    for q in "\"'`":
        if before.count(q) % 2 == 1:
            return True
    return bool(re.search(r"(?:^|[=(,:\[!&|]\s*)/(?:[^/\n\\]|\\.)*$", before))



def scan(f: SourceFile, rules: Optional[List[Rule]] = None) -> List[Finding]:
    findings: List[Finding] = []
    text = f.text
    lower = text.lower()
    lines = text.split("\n")
    for rule in rules or RULES:
        if f.kind not in rule.kinds:
            continue
        if rule.needles and not any(n in lower for n in rule.needles):
            continue
        hits = 0
        for m in rule.pattern.finditer(text):
            # process.env.X / os.environ['X'] are fine, avoid matching the ".env" in them.
            if rule.id == "SS-EXF-001" and m.group(0).startswith(".env"):
                before = text[max(0, m.start() - 8): m.start()]
                if re.search(r"(?:process|import\.meta|os|ENV|\w|\?|\]|\))$", before):
                    continue
            ln = line_of(text, m.start())
            if suppressed(lines, ln, rule.id):
                continue
            sev, title = rule.severity, rule.title
            line_text = lines[ln - 1] if ln - 1 < len(lines) else ""
            before = text[text.rfind("\n", 0, m.start()) + 1: m.start()]
            col = len(before)
            if rule.id in ("SS-EXF-005", "SS-EXE-009") and re.search(r"https?://(?:127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\])", line_text):
                continue
            if rule.id == "SS-EXF-001" and not STRICT_RE.search(m.group(0)) and sev > Severity.LOW:
                sev, title = Severity.LOW, "References a dotenv/config file path"
            if rule.id == "SS-SEC-001" and FAKE_SECRET.search(m.group(0) + line_text):
                continue
            fenced_comment = f.kind in ("skill_md", "markdown") and re.search(r"(?:^|\s)(?:#|//)\s", before)
            if rule.id == "SS-EXE-001" and KNOWN_INSTALLERS.search(line_text) and sev > Severity.MEDIUM:
                sev, title = Severity.MEDIUM, title + " (well-known vendor installer)"
            if (f.kind in CODE and COMMENT_LINE.match(line_text) or fenced_comment) and not rule.id.startswith("SS-INJ") and sev > Severity.INFO:
                sev, title = Severity.INFO, title + " (in a code comment)"
            elif rule.id not in NO_CAUTION_DOWNGRADE and sev > Severity.LOW and LIST_ITEM_LINE.match(line_text):
                sev, title = Severity.LOW, title + " (list/string data, not executed)"
            elif f.kind in ("python", "javascript") and rule.id in ("SS-EXF-003", "SS-EXF-008") and sev > Severity.LOW \
                    and _inside_literal(line_text, col) and not text[max(0, m.start() - 3): m.start()].endswith("//"):
                sev, title = Severity.LOW, title + " (bare hostname in a list/pattern, not a URL)"
            elif f.kind in ("python", "javascript") and rule.id == "SS-EXF-001" and sev > Severity.LOW \
                    and _inside_literal(line_text, col) and not READ_SINK.search(line_text):
                sev, title = Severity.LOW, title + " (mentioned in a string, not read)"
            elif f.kind in ("python", "javascript") and rule.id.startswith(DATA_RULES) and sev > Severity.LOW \
                    and _inside_literal(line_text, col) and not EXEC_SINK.search(line_text):
                sev, title = Severity.LOW, title + " (string/regex literal - pattern data, not executed)"
            elif f.kind == "shell" and rule.id.startswith(DATA_RULES) and sev > Severity.LOW \
                    and re.match(r"\s*(?:echo|printf)\b", line_text) and _inside_literal(line_text, col) and ">" not in line_text[col:]:
                sev, title = Severity.LOW, title + " (printed text, not executed)"
            elif f.kind in PROSE and sev > Severity.LOW and rule.id not in NO_CAUTION_DOWNGRADE and (
                    CAUTION.search(before)
                    or (rule.id.startswith(("SS-INJ", "SS-EXE-004", "SS-EXF-002")) and before != "" and before[-1] in QUOTES)
                    or (f.kind in ("skill_md", "markdown") and line_text.lstrip().startswith("|") and rule.id != "SS-EXE-001")):
                sev, title = Severity.LOW, title + " (cautionary/quoted context)"
            findings.append(Finding(rule.id, sev, rule.category, title, f.path, ln,
                                    snippet_at(text, m.start()), "static", rule.fix))
            hits += 1
            if hits >= rule.max_hits:
                break
    return findings
