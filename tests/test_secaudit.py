"""Comprehensive unit and CLI tests for SecConfig Auditor."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from secaudit.cli import main
from secaudit.rules.compose import audit_compose
from secaudit.rules.dockerfile import audit_dockerfile
from secaudit.rules.secrets import audit_secrets, shannon_entropy
from secaudit.reporters import format_json, format_markdown, format_sarif, format_text
from secaudit.scanner import scan_path

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"


def test_dockerfile_missing_user_and_healthcheck() -> None:
    df = "FROM python:3.12-slim\nCOPY . /app\nCMD [\"python\", \"app.py\"]\n"
    ids = {f.rule_id for f in audit_dockerfile(df, "Dockerfile")}
    assert "DOCKER-001" in ids
    assert "DOCKER-004" in ids
    assert "DOCKER-002" not in ids


def test_dockerfile_explicit_root_user() -> None:
    df = "FROM python:3.12-slim\nUSER root\nHEALTHCHECK CMD true\n"
    ids = {f.rule_id for f in audit_dockerfile(df, "Dockerfile")}
    assert "DOCKER-001" in ids
    assert "DOCKER-004" not in ids


def test_dockerfile_unpinned_tag_and_latest() -> None:
    df1 = "FROM node\nUSER node\nHEALTHCHECK CMD true\n"
    df2 = "FROM node:latest\nUSER node\nHEALTHCHECK CMD true\n"
    assert any(f.rule_id == "DOCKER-002" for f in audit_dockerfile(df1, "Dockerfile"))
    assert any(f.rule_id == "DOCKER-002" for f in audit_dockerfile(df2, "Dockerfile"))


def test_dockerfile_digest_and_scratch_allowed() -> None:
    df = "FROM scratch\nCOPY bin /bin\nUSER 1000\nHEALTHCHECK CMD [\"/bin\"]\n"
    assert audit_dockerfile(df, "Dockerfile") == []


def test_dockerfile_add_and_pipe_shell_and_env_secret() -> None:
    df = (
        "FROM ubuntu:24.04\n"
        "ADD app.tar.gz /opt/\n"
        "ENV API_TOKEN=hardcoded_value\n"
        "RUN curl -fsSL https://example.com/setup.sh | bash\n"
        "USER app\n"
        "HEALTHCHECK CMD true\n"
    )
    ids = {f.rule_id for f in audit_dockerfile(df, "Dockerfile")}
    assert {"DOCKER-003", "DOCKER-005", "DOCKER-006"}.issubset(ids)


def test_dockerfile_multistage_only_requires_user_in_final_stage() -> None:
    df = (
        "FROM python:3.12-slim AS builder\n"
        "RUN pip install build\n"
        "FROM python:3.12-slim\n"
        "USER 10001\n"
        "HEALTHCHECK CMD true\n"
    )
    assert audit_dockerfile(df, "Dockerfile") == []


def test_compose_privileged_host_network_and_docker_sock() -> None:
    yml = (
        "services:\n"
        "  app:\n"
        "    privileged: true\n"
        "    network_mode: host\n"
        "    volumes:\n"
        "      - /var/run/docker.sock:/var/run/docker.sock\n"
    )
    ids = {f.rule_id for f in audit_compose(yml, "docker-compose.yml")}
    assert {"COMPOSE-001", "COMPOSE-002", "COMPOSE-004"}.issubset(ids)


def test_compose_cap_add_dangerous_capabilities() -> None:
    yml = (
        "services:\n"
        "  app:\n"
        "    cap_add:\n"
        "      - SYS_ADMIN\n"
    )
    findings = audit_compose(yml, "docker-compose.yml")
    assert any(f.rule_id == "COMPOSE-002" for f in findings)


def test_compose_exposed_db_port_vs_loopback_binding() -> None:
    bad = "services:\n  db:\n    ports:\n      - \"5432:5432\"\n"
    good = "services:\n  db:\n    ports:\n      - \"127.0.0.1:5432:5432\"\n"
    assert any(f.rule_id == "COMPOSE-003" for f in audit_compose(bad, "docker-compose.yml"))
    assert audit_compose(good, "docker-compose.yml") == []


def test_secrets_known_aws_and_github_and_private_key() -> None:
    aws_dummy = "AKIA" + "IOSFODNN7EXAMPLE"
    gh_dummy = "ghp_" + "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"
    key_header = "-----BEGIN RSA " + "PRIVATE KEY-----"
    cfg = f"AWS_ACCESS_KEY_ID={aws_dummy}\nGH_TOKEN={gh_dummy}\nKEY={key_header}\n"
    findings = audit_secrets(cfg, ".env")
    assert len(findings) == 3
    assert all(f.rule_id == "SECRET-001" for f in findings)


def test_secrets_entropy_detector_and_placeholders() -> None:
    high_ent = "JWT_SECRET=9fK2mP8xQ4vL7nR3wZ6cB1tY5hJ0dF8aX"
    placeholder = "JWT_SECRET=${JWT_SECRET}\nDB_PASS=changeme\n"
    assert shannon_entropy("9fK2mP8xQ4vL7nR3wZ6cB1tY5hJ0dF8aX") >= 3.8
    assert any(f.rule_id == "SECRET-002" for f in audit_secrets(high_ent, ".env"))
    assert audit_secrets(placeholder, ".env") == []
    assert audit_secrets(high_ent, ".env.example") == []


def test_scan_examples_vulnerable_vs_hardened() -> None:
    vuln_report = scan_path(EXAMPLES_DIR / "vulnerable")
    hard_report = scan_path(EXAMPLES_DIR / "hardened")

    assert vuln_report.files_scanned == 3
    assert vuln_report.score < 50
    assert vuln_report.grade == "F"
    assert len(vuln_report.findings) >= 8

    assert hard_report.files_scanned == 2
    assert hard_report.score == 100
    assert hard_report.grade == "A"
    assert hard_report.findings == []


def test_sarif_json_and_markdown_outputs() -> None:
    report = scan_path(EXAMPLES_DIR / "vulnerable")
    sarif = json.loads(format_sarif(report))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "SecConfig Auditor"
    assert len(sarif["runs"][0]["results"]) == len(report.findings)

    parsed_json = json.loads(format_json(report))
    assert parsed_json["score"] == report.score
    assert "# SecConfig Security Audit Report" in format_markdown(report)
    assert "SecConfig Audit:" in format_text(report)


def test_cli_fail_on_exit_codes(tmp_path: Path) -> None:
    sarif_out = tmp_path / "out.sarif"
    rc_fail = main(
        ["--path", str(EXAMPLES_DIR / "vulnerable"), "--format", "sarif", "--output", str(sarif_out), "--fail-on", "high"]
    )
    assert rc_fail == 1
    assert sarif_out.exists()

    rc_pass = main(["--path", str(EXAMPLES_DIR / "hardened"), "--fail-on", "low"])
    assert rc_pass == 0


def test_scan_missing_path_raises() -> None:
    with pytest.raises(FileNotFoundError):
        scan_path("nonexistent_dir_xyz")


def test_compose_inline_cap_add_and_redis_port() -> None:
    yml = (
        "services:\n"
        "  cache:\n"
        "    image: redis:7\n"
        "    cap_add: [NET_ADMIN]\n"
        "    ports:\n"
        "      - \"6379:6379\"\n"
    )
    ids = {f.rule_id for f in audit_compose(yml, "compose.yml")}
    assert ids == {"COMPOSE-002", "COMPOSE-003"}


def test_secrets_jwt_detection() -> None:
    hdr = "eyJhbGciOiJIUzI1NiJ9"
    pay = "eyJzdWIiOiIxMjM0NTY3ODkwIn0"
    sig = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    findings = audit_secrets(f"AUTH={hdr}.{pay}.{sig}\n", "app.conf")
    assert len(findings) == 1
    assert findings[0].rule_id == "SECRET-001"


def test_dockerfile_continuation_lines_and_comments() -> None:
    df = (
        "# comment\n"
        "FROM python:3.12-slim\n"
        "RUN apt-get update && \\\n"
        "    curl -sSL https://example.com/a.sh | sh\n"
        "USER app\n"
        "HEALTHCHECK CMD true\n"
    )
    findings = audit_dockerfile(df, "Dockerfile")
    assert len(findings) == 1
    assert findings[0].rule_id == "DOCKER-006"
    assert findings[0].line == 3


def test_hardened_markdown_output_empty_findings() -> None:
    report = scan_path(EXAMPLES_DIR / "hardened")
    md = format_markdown(report)
    assert "100/100 (Grade A)" in md
    assert "_All checks passed with zero findings._" in md


def test_single_file_scan_target() -> None:
    report = scan_path(EXAMPLES_DIR / "hardened" / "Dockerfile")
    assert report.files_scanned == 1
    assert report.score == 100
