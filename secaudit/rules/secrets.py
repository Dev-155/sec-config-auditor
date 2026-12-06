"""Known secret pattern and Shannon-entropy credential detector."""

from __future__ import annotations

import math
import re

from ..models import Finding

_KNOWN_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Personal Access Token", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b")),
    ("GitHub Fine-Grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("Private Key Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("Stripe Live Secret Key", re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("JSON Web Token (JWT)", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
)

_ASSIGNMENT_RE = re.compile(
    r"^\s*(?:export\s+|ENV\s+|ARG\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*['\"]?([^'\"\s#]+)['\"]?"
)
_SECRET_KEY_HINT_RE = re.compile(
    r"(?:secret|token|password|passwd|api_key|apikey|private_key|access_key|signing_key|auth_key)",
    re.IGNORECASE,
)
_PLACEHOLDER_RE = re.compile(
    r"(?:^\$\{.*\}$|^<.*>$|^changeme$|^replace_me$|^example|^your_|^dummy|^placeholder|^test_)",
    re.IGNORECASE,
)


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits per character) of a string."""
    if not text:
        return 0.0
    length = len(text)
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def audit_secrets(content: str, file_path: str) -> list[Finding]:
    """Scan configuration text for known secret signatures and high-entropy credentials."""
    findings: list[Finding] = []
    is_example = file_path.lower().endswith(".example")

    for ln, raw in enumerate(content.splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue

        matched_known = False
        for label, pattern in _KNOWN_SECRET_PATTERNS:
            if pattern.search(raw):
                findings.append(
                    Finding(
                        rule_id="SECRET-001",
                        severity="critical",
                        category="secrets",
                        file_path=file_path,
                        line=ln,
                        title=f"Hardcoded {label} detected",
                        remediation="Revoke and rotate the credential immediately, and inject secrets via a vault or runtime environment.",
                        reference="OWASP Top 10 A07 / CWE-798",
                    )
                )
                matched_known = True
                break

        if matched_known or is_example:
            continue

        m = _ASSIGNMENT_RE.match(raw)
        if not m:
            continue
        key, val = m.group(1), m.group(2)
        if not _SECRET_KEY_HINT_RE.search(key):
            continue
        if len(val) < 20 or _PLACEHOLDER_RE.search(val):
            continue

        ent = shannon_entropy(val)
        if ent >= 3.8:
            findings.append(
                Finding(
                    rule_id="SECRET-002",
                    severity="high",
                    category="secrets",
                    file_path=file_path,
                    line=ln,
                    title=f"High-entropy value assigned to '{key}' (entropy={ent:.2f})",
                    remediation="Move secrets out of committed config files and load them from environment or secret manager.",
                    reference="CWE-798: Use of Hard-coded Credentials",
                )
            )

    return findings
