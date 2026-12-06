"""CIS Docker Benchmark and OWASP static checks for Dockerfiles."""

from __future__ import annotations

import re

from ..models import Finding

_SENSITIVE_VAR_RE = re.compile(
    r"(?:password|passwd|secret|token|api_key|apikey|private_key|access_key|auth_key)",
    re.IGNORECASE,
)
_PIPE_SHELL_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:/bin/)?(?:sh|bash|zsh)\b",
    re.IGNORECASE,
)


def _join_continuations(lines: list[str]) -> list[tuple[int, str]]:
    """Join backslash-continued Dockerfile instructions while keeping start line numbers."""
    joined: list[tuple[int, str]] = []
    buf = ""
    start_ln = 1
    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            continue
        if not buf:
            start_ln = idx
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
        else:
            buf += stripped
            joined.append((start_ln, buf.strip()))
            buf = ""
    if buf:
        joined.append((start_ln, buf.strip()))
    return joined


def audit_dockerfile(content: str, file_path: str) -> list[Finding]:
    """Audit a Dockerfile against CIS Docker Benchmark and OWASP container hardening rules."""
    findings: list[Finding] = []
    instructions = _join_continuations(content.splitlines())
    if not instructions:
        return findings

    # Track final stage for multi-stage Dockerfiles
    stages: list[list[tuple[int, str]]] = []
    current_stage: list[tuple[int, str]] = []
    for ln, instr in instructions:
        upper = instr.upper()
        if upper.startswith("FROM "):
            if current_stage:
                stages.append(current_stage)
            current_stage = [(ln, instr)]
        else:
            current_stage.append((ln, instr))
    if current_stage:
        stages.append(current_stage)

    # Global per-instruction checks across all stages
    for ln, instr in instructions:
        parts = instr.split(None, 1)
        kw = parts[0].upper()
        arg = parts[1].strip() if len(parts) > 1 else ""

        if kw == "FROM":
            image_ref = arg.split()[0]
            if image_ref.lower() != "scratch" and "@" not in image_ref:
                last_part = image_ref.rsplit("/", 1)[-1]
                if ":" not in last_part or last_part.endswith(":latest"):
                    findings.append(
                        Finding(
                            rule_id="DOCKER-002",
                            severity="medium",
                            category="dockerfile",
                            file_path=file_path,
                            line=ln,
                            title=f"Unpinned base image '{image_ref}'",
                            remediation="Pin an explicit immutable version tag or SHA256 digest (e.g., python:3.12-slim).",
                            reference="CIS Docker Benchmark 4.7",
                        )
                    )

        elif kw == "ADD":
            findings.append(
                Finding(
                    rule_id="DOCKER-003",
                    severity="low",
                    category="dockerfile",
                    file_path=file_path,
                    line=ln,
                    title="Use of ADD instead of COPY",
                    remediation="Use COPY for local files to avoid implicit archive extraction or remote URL fetching.",
                    reference="CIS Docker Benchmark 4.9",
                )
            )

        elif kw in ("ENV", "ARG"):
            # Extract variable name(s)
            tokens = re.findall(r"([A-Za-z_][A-Za-z0-9_]*)\s*=", arg) or [arg.split()[0]]
            for var_name in tokens:
                if _SENSITIVE_VAR_RE.search(var_name):
                    # Check if a literal non-empty value is assigned inline
                    m_val = re.search(rf"\b{re.escape(var_name)}\s*=\s*(\S+)", arg)
                    if m_val and m_val.group(1) not in ('""', "''", "${" + var_name + "}"):
                        findings.append(
                            Finding(
                                rule_id="DOCKER-005",
                                severity="critical",
                                category="dockerfile",
                                file_path=file_path,
                                line=ln,
                                title=f"Hardcoded secret-like {kw} '{var_name}' in Dockerfile",
                                remediation="Pass secrets at runtime via environment variables or Docker secrets, never bake them into image layers.",
                                reference="CIS Docker Benchmark 4.10",
                            )
                        )
                        break

        elif kw == "RUN":
            if _PIPE_SHELL_RE.search(arg):
                findings.append(
                    Finding(
                        rule_id="DOCKER-006",
                        severity="high",
                        category="dockerfile",
                        file_path=file_path,
                        line=ln,
                        title="Remote script piped directly to shell in RUN",
                        remediation="Download artifacts, verify SHA256/GPG signatures, and execute explicitly instead of piping curl/wget to sh.",
                        reference="OWASP Docker Security Cheat Sheet",
                    )
                )

    # Final runtime stage checks (USER and HEALTHCHECK)
    final_stage = stages[-1] if stages else instructions
    last_user: tuple[int, str] | None = None
    has_healthcheck = False
    stage_start_ln = final_stage[0][0]

    for ln, instr in final_stage:
        parts = instr.split(None, 1)
        kw = parts[0].upper()
        arg = parts[1].strip() if len(parts) > 1 else ""
        if kw == "USER":
            last_user = (ln, arg)
        elif kw == "HEALTHCHECK":
            if not arg.upper().startswith("NONE"):
                has_healthcheck = True

    if last_user is None:
        findings.append(
            Finding(
                rule_id="DOCKER-001",
                severity="high",
                category="dockerfile",
                file_path=file_path,
                line=stage_start_ln,
                title="Container runs as root (missing USER instruction)",
                remediation="Create a dedicated non-root user and switch to it via `USER appuser` in the final stage.",
                reference="CIS Docker Benchmark 4.1",
            )
        )
    else:
        user_val = last_user[1].split(":")[0].strip().lower()
        if user_val in ("root", "0"):
            findings.append(
                Finding(
                    rule_id="DOCKER-001",
                    severity="high",
                    category="dockerfile",
                    file_path=file_path,
                    line=last_user[0],
                    title="Final container USER is explicitly set to root",
                    remediation="Switch final USER to a non-root UID/username before CMD/ENTRYPOINT.",
                    reference="CIS Docker Benchmark 4.1",
                )
            )

    if not has_healthcheck:
        findings.append(
            Finding(
                rule_id="DOCKER-004",
                severity="low",
                category="dockerfile",
                file_path=file_path,
                line=stage_start_ln,
                title="Missing HEALTHCHECK instruction in final stage",
                remediation="Add a HEALTHCHECK directive so orchestrators can verify container liveness.",
                reference="CIS Docker Benchmark 4.6",
            )
        )

    return findings
