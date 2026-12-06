"""Pure-Python security checks for docker-compose.yml / compose.yml files."""

from __future__ import annotations

import re

from ..models import Finding

_SENSITIVE_PORTS = {"5432", "3306", "27017", "6379"}
_DANGEROUS_CAPS = {"SYS_ADMIN", "NET_ADMIN", "ALL", "SYS_PTRACE", "DAC_OVERRIDE"}


def audit_compose(content: str, file_path: str) -> list[Finding]:
    """Audit a Docker Compose YAML file without requiring third-party YAML packages."""
    findings: list[Finding] = []
    lines = content.splitlines()
    in_cap_add = False
    cap_indent = 0
    in_ports = False
    ports_indent = 0

    for ln, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))

        if in_cap_add and indent <= cap_indent and not stripped.startswith("-"):
            in_cap_add = False
        if in_ports and indent <= ports_indent and not stripped.startswith("-"):
            in_ports = False

        # COMPOSE-001: privileged: true
        if re.match(r"^privileged\s*:\s*true\b", stripped, re.IGNORECASE):
            findings.append(
                Finding(
                    rule_id="COMPOSE-001",
                    severity="critical",
                    category="compose",
                    file_path=file_path,
                    line=ln,
                    title="Service runs with privileged: true",
                    remediation="Remove `privileged: true` and grant only minimal required Linux capabilities.",
                    reference="CIS Docker Benchmark 5.4",
                )
            )

        # COMPOSE-002: network_mode: host or dangerous cap_add
        if re.match(r"^network_mode\s*:\s*[\"']?host[\"']?", stripped, re.IGNORECASE):
            findings.append(
                Finding(
                    rule_id="COMPOSE-002",
                    severity="high",
                    category="compose",
                    file_path=file_path,
                    line=ln,
                    title="Service uses host network namespace (network_mode: host)",
                    remediation="Use an isolated user-defined bridge network instead of sharing the host network stack.",
                    reference="CIS Docker Benchmark 5.9",
                )
            )

        if re.match(r"^cap_add\s*:", stripped, re.IGNORECASE):
            in_cap_add = True
            cap_indent = indent
            inline = stripped.split(":", 1)[1].strip()
            if any(cap in inline.upper() for cap in _DANGEROUS_CAPS):
                findings.append(
                    Finding(
                        rule_id="COMPOSE-002",
                        severity="high",
                        category="compose",
                        file_path=file_path,
                        line=ln,
                        title="Dangerous Linux capability granted in cap_add",
                        remediation="Drop ALL capabilities (`cap_drop: [ALL]`) and avoid SYS_ADMIN/NET_ADMIN/ALL.",
                        reference="CIS Docker Benchmark 5.3",
                    )
                )
            continue

        if in_cap_add and stripped.startswith("-"):
            cap_val = stripped.lstrip("-").strip().strip("\"'").upper()
            if cap_val in _DANGEROUS_CAPS:
                findings.append(
                    Finding(
                        rule_id="COMPOSE-002",
                        severity="high",
                        category="compose",
                        file_path=file_path,
                        line=ln,
                        title=f"Dangerous Linux capability '{cap_val}' granted in cap_add",
                        remediation="Remove broad capabilities and apply least privilege.",
                        reference="CIS Docker Benchmark 5.3",
                    )
                )

        # COMPOSE-003: Exposed database/cache ports without localhost binding
        if re.match(r"^ports\s*:", stripped, re.IGNORECASE):
            in_ports = True
            ports_indent = indent
            continue

        if in_ports and stripped.startswith("-"):
            port_spec = stripped.lstrip("-").strip().strip("\"'")
            # Matches "5432:5432", "0.0.0.0:5432:5432", "${PORT}:5432", etc.
            parts = port_spec.split(":")
            if len(parts) >= 2:
                container_port = parts[-1].split("/")[0]
                is_loopback = len(parts) == 3 and parts[0] in ("127.0.0.1", "::1", "localhost")
                if container_port in _SENSITIVE_PORTS and not is_loopback:
                    findings.append(
                        Finding(
                            rule_id="COMPOSE-003",
                            severity="high",
                            category="compose",
                            file_path=file_path,
                            line=ln,
                            title=f"Database/cache port {container_port} published on all interfaces ({port_spec})",
                            remediation=f"Keep DB ports internal to the Compose network or bind explicitly to 127.0.0.1:{container_port}:{container_port}.",
                            reference="OWASP Docker Security Cheat Sheet",
                        )
                    )

        # COMPOSE-004: Docker socket mount
        if "/var/run/docker.sock" in stripped:
            findings.append(
                Finding(
                    rule_id="COMPOSE-004",
                    severity="critical",
                    category="compose",
                    file_path=file_path,
                    line=ln,
                    title="Host Docker socket (/var/run/docker.sock) mounted into container",
                    remediation="Avoid mounting docker.sock into containers; it grants full root-equivalent control over the host.",
                    reference="CIS Docker Benchmark 5.31",
                )
            )

    return findings
