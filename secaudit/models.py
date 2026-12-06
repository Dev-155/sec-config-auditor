"""Data models and risk scoring helpers for SecConfig Auditor."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
from typing import Any

SEVERITY_WEIGHTS: dict[str, int] = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
}

SEVERITY_ORDER: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}


def score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


@dataclass(slots=True)
class Finding:
    """Single security misconfiguration or exposed-secret finding."""

    rule_id: str
    severity: str  # "critical", "high", "medium", "low"
    category: str  # "dockerfile", "compose", "secrets"
    file_path: str
    line: int
    title: str
    remediation: str
    reference: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AuditReport:
    """Aggregated security scan report with weighted score and letter grade."""

    target: str
    files_scanned: int
    findings: list[Finding]
    score: int
    grade: str
    counts_by_severity: dict[str, int]

    @classmethod
    def from_findings(cls, target: str, files_scanned: int, findings: list[Finding]) -> "AuditReport":
        sorted_findings = sorted(
            findings,
            key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.file_path, f.line, f.rule_id),
        )
        penalty = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in sorted_findings)
        score = max(0, min(100, 100 - penalty))
        counts = Counter(f.severity for f in sorted_findings)
        return cls(
            target=target,
            files_scanned=files_scanned,
            findings=sorted_findings,
            score=score,
            grade=score_to_grade(score),
            counts_by_severity={
                "critical": counts.get("critical", 0),
                "high": counts.get("high", 0),
                "medium": counts.get("medium", 0),
                "low": counts.get("low", 0),
            },
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "score": self.score,
            "grade": self.grade,
            "counts_by_severity": self.counts_by_severity,
            "findings": [f.to_dict() for f in self.findings],
        }
