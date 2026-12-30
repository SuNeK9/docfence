"""DocFence — Deterministic X-Ray scanner and sanitizer for hidden prompt injections."""

from docfence.engine import scan_file, scan_text
from docfence.models import Finding, HiddenReason, ScanReport, Severity

__all__ = [
    "Finding",
    "HiddenReason",
    "ScanReport",
    "Severity",
    "scan_file",
    "scan_text",
]
__version__ = "0.1.0"
