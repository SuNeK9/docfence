"""Base interface for cross-format stealth detectors."""

from __future__ import annotations

from abc import ABC, abstractmethod

from docfence.models import Finding, ParsedDocument


class StealthDetector(ABC):
    """Plugin interface for cross-format hidden payload detectors."""

    name: str = "base"

    @abstractmethod
    def detect(self, doc: ParsedDocument) -> list[Finding]:
        """Inspect parsed document text/metadata and return deterministic findings."""
