"""Directory walker and rule dispatcher for SecConfig Auditor."""

from __future__ import annotations

import os
from pathlib import Path

from .models import AuditReport, Finding
from .rules.compose import audit_compose
from .rules.dockerfile import audit_dockerfile
from .rules.secrets import audit_secrets

_SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__", ".pytest_cache", "dist", "build"}
_SECRET_EXTS = {".env", ".sample", ".conf", ".cfg", ".ini", ".yml", ".yaml", ".json", ".toml", ".properties"}


def _is_dockerfile(path: Path) -> bool:
    name = path.name.lower()
    return name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile")


def _is_compose(path: Path) -> bool:
    name = path.name.lower()
    return name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml") or (
        name.startswith("docker-compose.") and name.endswith((".yml", ".yaml"))
    )


def _should_scan_secrets(path: Path) -> bool:
    name = path.name.lower()
    if _is_dockerfile(path) or _is_compose(path):
        return True
    if name.startswith(".env"):
        return True
    return path.suffix.lower() in _SECRET_EXTS


def _iter_target_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    files: list[Path] = []
    for root, dirs, filenames in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        for fname in sorted(filenames):
            p = Path(root) / fname
            if _is_dockerfile(p) or _is_compose(p) or _should_scan_secrets(p):
                files.append(p)
    return files


def scan_path(target: str | Path) -> AuditReport:
    """Scan a single file or directory tree and return an AuditReport."""
    root = Path(target)
    if not root.exists():
        raise FileNotFoundError(f"Target path does not exist: {root}")

    files = _iter_target_files(root)
    findings: list[Finding] = []
    base = root if root.is_dir() else root.parent

    for fpath in files:
        try:
            rel = fpath.relative_to(base).as_posix()
        except ValueError:
            rel = fpath.name
        content = fpath.read_text(encoding="utf-8", errors="replace")

        if _is_dockerfile(fpath):
            findings.extend(audit_dockerfile(content, rel))
        if _is_compose(fpath):
            findings.extend(audit_compose(content, rel))
        if _should_scan_secrets(fpath):
            findings.extend(audit_secrets(content, rel))

    return AuditReport.from_findings(target=str(root), files_scanned=len(files), findings=findings)
