"""Base plugin interface for document format parsers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from docfence.models import ParsedDocument


class DocumentParser(ABC):
    """Plugin interface for adding new document formats to DocFence."""

    name: str = "base"
    extensions: tuple[str, ...] = ()

    def supports(self, path: Path) -> bool:
        return path.suffix.lower() in self.extensions

    @abstractmethod
    def parse(self, path: Path) -> ParsedDocument:
        """Parse the document, identify structurally hidden spans, and extract texts."""
