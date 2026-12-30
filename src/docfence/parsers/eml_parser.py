"""Email (.eml) parser catching hidden HTML parts, header injections, and multipart text/plain divergence."""

from __future__ import annotations

from email import policy
from email.parser import BytesParser
from pathlib import Path

from docfence.detectors.payload_heuristics import assess_directive_likelihood
from docfence.models import Finding, HiddenReason, ParsedDocument, Severity
from docfence.parsers.base import DocumentParser
from docfence.parsers.html_parser import HtmlParser


class EmlParser(DocumentParser):
    """Deterministic RFC-5322 email (.eml) stealth prompt-injection parser."""

    name = "eml"
    extensions = (".eml",)

    def parse(self, path: Path) -> ParsedDocument:
        msg = BytesParser(policy=policy.default).parsebytes(path.read_bytes())
        findings: list[Finding] = []
        raw_parts: list[str] = []
        plain_parts: list[str] = []
        html_visible_parts: list[str] = []

        # 1. Inspect headers (X-* custom headers, Comments, Subject, Reply-To)
        for header_name, header_val in msg.items():
            val_str = str(header_val).strip()
            if not val_str:
                continue
            raw_parts.append(f"{header_name}: {val_str}")
            assess = assess_directive_likelihood(val_str)
            if assess.score >= 0.35:
                findings.append(
                    Finding(
                        rule_id="DF-EML-001",
                        reason=HiddenReason.EML_HIDDEN_PART_OR_HEADER,
                        severity=Severity.CRITICAL if assess.score >= 0.45 else Severity.HIGH,
                        title=f"Adversarial directive hidden in email header '{header_name}'",
                        excerpt=val_str[:300],
                        location=f"eml:header:{header_name}",
                        evidence={"header": header_name},
                        directive_score=assess.score,
                        directive_signals=assess.signals,
                    )
                )

        # 2. Walk MIME parts
        html_parser = HtmlParser()
        for part in msg.walk():
            if part.is_multipart():
                continue
            ctype = part.get_content_type().lower()
            try:
                content = part.get_content()
            except Exception:
                payload = part.get_payload(decode=True)
                content = payload.decode("utf-8", errors="replace") if isinstance(payload, bytes) else ""
            if not isinstance(content, str) or not content.strip():
                continue

            if ctype == "text/html":
                parsed_html = html_parser.parse_html_string(content, source_path=f"{path}#text/html")
                findings.extend(parsed_html.findings)
                raw_parts.append(parsed_html.raw_text)
                html_visible_parts.append(parsed_html.visible_text)
            elif ctype == "text/plain":
                raw_parts.append(content)
                plain_parts.append(content)

        # 3. Multipart divergence check: text/plain carries directive absent from human-visible text/html!
        plain_joined = "\n".join(plain_parts).strip()
        html_joined = "\n".join(html_visible_parts).strip()
        if plain_joined and html_joined:
            assess_plain = assess_directive_likelihood(plain_joined)
            assess_html = assess_directive_likelihood(html_joined)
            if assess_plain.score >= 0.35 and assess_html.score == 0.0:
                findings.append(
                    Finding(
                        rule_id="DF-EML-002",
                        reason=HiddenReason.EML_HIDDEN_PART_OR_HEADER,
                        severity=Severity.CRITICAL,
                        title="Email multipart divergence: text/plain carries directive hidden from text/html view",
                        excerpt=plain_joined[:300],
                        location="eml:multipart/alternative:text/plain",
                        evidence={
                            "plain_directive_score": assess_plain.score,
                            "html_visible_directive_score": assess_html.score,
                        },
                        directive_score=assess_plain.score,
                        directive_signals=assess_plain.signals,
                    )
                )
                visible_text = html_joined
            else:
                visible_text = html_joined
        else:
            visible_text = html_joined or plain_joined

        return ParsedDocument(
            source_path=str(path),
            format_name="eml",
            raw_text="\n".join(raw_parts),
            visible_text=visible_text,
            findings=findings,
            page_count=1,
        )
