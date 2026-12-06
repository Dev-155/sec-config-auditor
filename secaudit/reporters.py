"""Output formatters (text, JSON, Markdown, and SARIF 2.1.0) for SecConfig Auditor."""

from __future__ import annotations

import json

from . import __version__
from .models import AuditReport

_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}


def format_text(report: AuditReport) -> str:
    lines = [
        f"SecConfig Audit: {report.target}",
        f"Files scanned: {report.files_scanned} | Score: {report.score}/100 (Grade {report.grade}) | Findings: {len(report.findings)}",
    ]
    if not report.findings:
        lines.append("No security issues found.")
        return "\n".join(lines)
    lines.append("-" * 78)
    for f in report.findings:
        lines.append(f"[{f.severity.upper():8}] {f.rule_id:10} {f.file_path}:{f.line} — {f.title}")
        lines.append(f"           Fix: {f.remediation} ({f.reference})")
    return "\n".join(lines)


def format_json(report: AuditReport) -> str:
    return json.dumps(report.to_dict(), indent=2)


def format_markdown(report: AuditReport) -> str:
    c = report.counts_by_severity
    lines = [
        "# SecConfig Security Audit Report",
        "",
        f"- **Target:** `{report.target}`",
        f"- **Files Scanned:** {report.files_scanned}",
        f"- **Security Score:** **{report.score}/100 (Grade {report.grade})**",
        f"- **Findings:** Critical: {c['critical']} | High: {c['high']} | Medium: {c['medium']} | Low: {c['low']}",
        "",
    ]
    if not report.findings:
        lines.append("_All checks passed with zero findings._")
        return "\n".join(lines)

    lines.extend(
        [
            "| Rule | Severity | Location | Issue | Remediation | Reference |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for f in report.findings:
        lines.append(
            f"| `{f.rule_id}` | {f.severity.upper()} | `{f.file_path}:{f.line}` | "
            f"{f.title} | {f.remediation} | {f.reference} |"
        )
    return "\n".join(lines)


def format_sarif(report: AuditReport) -> str:
    """Render findings as a SARIF 2.1.0 document compatible with GitHub Code Scanning."""
    rules_map: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []

    for f in report.findings:
        if f.rule_id not in rules_map:
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": {"text": f.title},
                "help": {"text": f"{f.remediation} Reference: {f.reference}"},
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(f.severity, "warning")},
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f"{f.title}. Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SecConfig Auditor",
                        "version": __version__,
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
