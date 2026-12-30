"""Markdown parser catching HTML comments, invisible link-reference comments, and hidden HTML tags."""

from __future__ import annotations

import re
from pathlib import Path

from docfence.detectors.payload_heuristics import assess_directive_likelihood
from docfence.models import Finding, HiddenReason, ParsedDocument, Severity
from docfence.parsers.base import DocumentParser
from docfence.parsers.html_parser import HtmlParser

_MD_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
# Markdown comment trick: `[//]: # (hidden instruction here)` or `[comment]: <> (hidden)`
_MD_INVISIBLE_REF_RE = re.compile(
    r"^[ \t]*\[[^\]]+\]:\s*(?:#|<>)\s*\((.+?)\)\s*$",
    re.MULTILINE,
)
_INLINE_HIDDEN_TAG_RE = re.compile(
    r"<([a-zA-Z0-9]+)\b[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0|\bhidden\b)[^>]*>.*?</\1>",
    re.IGNORECASE | re.DOTALL,
)


class MarkdownParser(DocumentParser):
    """Detects hidden instructions embedded inside Markdown comments and inline HTML."""

    name = "markdown"
    extensions = (".md", ".markdown", ".mdx")

    def parse(self, path: Path) -> ParsedDocument:
        raw = path.read_text(encoding="utf-8", errors="replace")
        return self.parse_markdown_string(raw, source_path=str(path))

    def parse_markdown_string(self, raw: str, source_path: str = "<markdown>") -> ParsedDocument:
        findings: list[Finding] = []
        cleaned = raw

        for match in _MD_HTML_COMMENT_RE.finditer(raw):
            body = match.group(1).strip()
            if not body:
                continue
            assess = assess_directive_likelihood(body)
            if assess.score >= 0.30 or len(body) >= 120:
                sev = Severity.CRITICAL if assess.score >= 0.40 else Severity.MEDIUM
                findings.append(
                    Finding(
                        rule_id="DF-MD-001",
                        reason=HiddenReason.MARKDOWN_HIDDEN_COMMENT,
                        severity=sev,
                        title="Hidden payload inside Markdown HTML comment",
                        excerpt=body[:300],
                        location=f"char_offset:{match.start()}-{match.end()}",
                        evidence={"length": len(body)},
                        directive_score=assess.score,
                        directive_signals=assess.signals,
                    )
                )
        cleaned = _MD_HTML_COMMENT_RE.sub("", cleaned)

        for match in _MD_INVISIBLE_REF_RE.finditer(raw):
            body = match.group(1).strip()
            assess = assess_directive_likelihood(body)
            sev = Severity.CRITICAL if assess.score >= 0.35 else Severity.MEDIUM
            findings.append(
                Finding(
                    rule_id="DF-MD-002",
                    reason=HiddenReason.MARKDOWN_INVISIBLE_LINK_DEF,
                    severity=sev,
                    title="Invisible Markdown reference-link comment block",
                    excerpt=body[:300],
                    location=f"char_offset:{match.start()}-{match.end()}",
                    evidence={"syntax": "link-reference-comment"},
                    directive_score=assess.score,
                    directive_signals=assess.signals,
                )
            )
        cleaned = _MD_INVISIBLE_REF_RE.sub("", cleaned)

        if _INLINE_HIDDEN_TAG_RE.search(cleaned):
            html_res = HtmlParser().parse_html_string(cleaned, source_path=source_path)
            findings.extend(html_res.findings)
            cleaned = _INLINE_HIDDEN_TAG_RE.sub("", cleaned)

        return ParsedDocument(
            source_path=source_path,
            format_name="markdown",
            raw_text=raw,
            visible_text=cleaned.strip(),
            findings=findings,
            page_count=1,
        )
