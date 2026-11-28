"""Core data structures shared by every scanner."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any, Dict, List, Optional


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:  # pragma: no cover - argparse guards this
            raise ValueError(f"unknown severity: {value}") from exc

    @property
    def label(self) -> str:
        return self.name.lower()


# Finding categories. Kept as plain strings so they serialise cleanly.
INJECTION = "injection"
EXFILTRATION = "exfiltration"
EXECUTION = "execution"
OBFUSCATION = "obfuscation"
HIDDEN_TEXT = "hidden-text"
SECRETS = "secrets"
SUPPLY_CHAIN = "supply-chain"
PERSISTENCE = "persistence"
PERMISSIONS = "permissions"
BLOAT = "bloat"
STRUCTURE = "structure"

SECURITY_CATEGORIES = {
    INJECTION,
    EXFILTRATION,
    EXECUTION,
    OBFUSCATION,
    HIDDEN_TEXT,
    SECRETS,
    SUPPLY_CHAIN,
    PERSISTENCE,
    PERMISSIONS,
}


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    category: str
    message: str
    file: str = ""
    line: int = 0
    snippet: str = ""
    source: str = "static"  # static | ast | mcp | correlation | sandbox | llm | tokens
    fix: str = ""

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.label
        return d

    @property
    def is_security(self) -> bool:
        return self.category in SECURITY_CATEGORIES


@dataclass
class SourceFile:
    path: str  # relative to the scan root
    abspath: str
    kind: str  # skill_md | markdown | python | shell | javascript | json | yaml | toml | text
    text: str
    size: int


@dataclass
class TokenProfile:
    always_loaded: int = 0  # frontmatter name+description: in every session's system prompt
    on_trigger: int = 0  # SKILL.md body: loaded when the skill fires
    on_demand: int = 0  # reference docs the agent may open later
    scripts: int = 0  # executed, normally not read into context
    total: int = 0
    skill_md_lines: int = 0
    description_chars: int = 0
    referenced_files: List[str] = field(default_factory=list)
    unreferenced_files: List[str] = field(default_factory=list)
    uses_progressive_disclosure: bool = False
    compressible_tokens: int = 0  # estimated savings from `skill-shield compress`
    method: str = "estimate"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TraceEvent:
    kind: str  # exec | file_read | file_write | file_delete | network | env | blocked
    detail: str
    script: str = ""
    sensitive: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Report:
    target: str
    name: str
    kind: str  # skill | mcp | repo
    files_scanned: int = 0
    findings: List[Finding] = field(default_factory=list)
    tokens: Optional[TokenProfile] = None
    trace: List[TraceEvent] = field(default_factory=list)
    security_score: int = 100
    token_score: int = 100
    security_grade: str = "A"
    token_grade: str = "A"
    grade: str = "A"
    notes: List[str] = field(default_factory=list)

    def counts(self) -> Dict[str, int]:
        out = {s.label: 0 for s in Severity}
        for f in self.findings:
            out[f.severity.label] += 1
        return out

    def category_count(self, *categories: str) -> int:
        return sum(1 for f in self.findings if f.category in categories and f.severity >= Severity.LOW)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "name": self.name,
            "kind": self.kind,
            "grade": self.grade,
            "security": {"grade": self.security_grade, "score": self.security_score},
            "tokens": {
                "grade": self.token_grade,
                "score": self.token_score,
                **(self.tokens.to_dict() if self.tokens else {}),
            },
            "summary": {
                "files_scanned": self.files_scanned,
                "severity_counts": self.counts(),
                "injection_vectors": self.category_count(INJECTION, HIDDEN_TEXT),
                "exfiltration_vectors": self.category_count(EXFILTRATION, SECRETS),
                "execution_risks": self.category_count(EXECUTION, PERSISTENCE, OBFUSCATION),
            },
            "findings": [f.to_dict() for f in self.findings],
            "trace": [t.to_dict() for t in self.trace],
            "notes": self.notes,
        }
