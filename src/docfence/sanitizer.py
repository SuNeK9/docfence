"""Deterministic sanitizer that strips stealth Unicode and hidden document payloads."""

from __future__ import annotations

import re

from docfence.detectors.unicode_stealth import ALL_STEALTH_UNICODE_RE

_MULTI_BLANK_RE = re.compile(r"\n{3,}")


def sanitize_text(visible_text: str) -> str:
    """Remove stealth Unicode characters and normalize whitespace without altering visible prose."""
    cleaned = ALL_STEALTH_UNICODE_RE.sub("", visible_text)
    cleaned = _MULTI_BLANK_RE.sub("\n\n", cleaned)
    return cleaned.strip()
