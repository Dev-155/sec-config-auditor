"""SecConfig Auditor — Static security & CIS benchmark scanner for Docker, Compose, and config files."""

__version__ = "1.0.0"

from .models import AuditReport, Finding
from .scanner import scan_path

__all__ = ["AuditReport", "Finding", "__version__", "scan_path"]
