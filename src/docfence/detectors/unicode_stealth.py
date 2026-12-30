"""Cross-format Unicode stealth detector.

Catches:
- GlassWorm-style Unicode variation selector clusters (U+FE00..U+FE0F, U+E0100..U+E01EF)
- Unicode Tag smuggling (U+E0000..U+E007F) — can encode full ASCII instructions invisibly
- Trojan Source Bidi control overrides (U+202A..U+202E, U+2066..U+2069)
- Abnormal zero-width character clusters (U+200B..U+200F, U+FEFF mid-document)
"""

from __future__ import annotations

import re

from docfence.detectors.base import StealthDetector
from docfence.detectors.payload_heuristics import assess_directive_likelihood
from docfence.models import Finding, HiddenReason, ParsedDocument, Severity

# Variation selectors: standard emoji uses 1-2 selectors; >=8 in a tight cluster is anomalous.
_VS_CLUSTER_RE = re.compile(r"[\uFE00-\uFE0F\U000E0100-\U000E01EF]{8,}")

# Unicode Tag block (U+E0000..U+E007F): maps ASCII + 0xE0000 into completely invisible chars!
_TAG_RUN_RE = re.compile(r"[\U000E0000-\U000E007F]{4,}")

# Trojan Source Bidi controls.
_BIDI_CHARS = {
    "\u202a",  # LRE
    "\u202b",  # RLE
    "\u202c",  # PDF
    "\u202d",  # LRO
    "\u202e",  # RLO
    "\u2066",  # LRI
    "\u2067",  # RLI
    "\u2068",  # FSI
    "\u2069",  # PDI
}
_BIDI_RE = re.compile("[" + "".join(_BIDI_CHARS) + "]")

# Zero-width characters (excluding single BOM at index 0).
_ZW_CLUSTER_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]{4,}")

ALL_STEALTH_UNICODE_RE = re.compile(
    r"[\U000E0000-\U000E007F\U000E0100-\U000E01EF\u202a-\u202e\u2066-\u2069\u200b\u200c\u200d\u2060]"
)


def decode_unicode_tags(tag_run: str) -> str:
    """Decode Unicode Tag characters (U+E0020..U+E007E) back to readable ASCII."""
    chars: list[str] = []
    for ch in tag_run:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            chars.append(chr(cp - 0xE0000))
        elif cp == 0xE000A:
            chars.append("\n")
    return "".join(chars)


def decode_variation_selectors(vs_run: str) -> str:
    """Attempt standard variation-selector byte decoding (U+FE00..FE0F -> 0..15, U+E0100..E01EF -> 16..255)."""
    raw = bytearray()
    for ch in vs_run:
        cp = ord(ch)
        if 0xFE00 <= cp <= 0xFE0F:
            raw.append(cp - 0xFE00)
        elif 0xE0100 <= cp <= 0xE01EF:
            raw.append(cp - 0xE0100 + 16)
    try:
        decoded = raw.decode("utf-8", errors="ignore")
    except Exception:
        return ""
    printable = "".join(c for c in decoded if c.isprintable() or c in "\n\t ")
    return printable if len(printable) >= 4 else ""


class UnicodeStealthDetector(StealthDetector):
    """Detects invisible Unicode smuggling, GlassWorm clusters, and Bidi overrides."""

    name = "unicode_stealth"

    def detect(self, doc: ParsedDocument) -> list[Finding]:
        text = doc.raw_text
        if not text:
            return []

        findings: list[Finding] = []

        # 1. Unicode Tag smuggling (U+E0000..U+E007F)
        for match in _TAG_RUN_RE.finditer(text):
            raw_run = match.group(0)
            decoded = decode_unicode_tags(raw_run)
            assess = assess_directive_likelihood(decoded)
            severity = Severity.CRITICAL if assess.score >= 0.35 else Severity.HIGH
            findings.append(
                Finding(
                    rule_id="DF-UNI-001",
                    reason=HiddenReason.UNICODE_TAG_SMUGGLING,
                    severity=severity,
                    title="Invisible Unicode Tag characters smuggling hidden ASCII payload",
                    excerpt=(decoded or f"<{len(raw_run)} invisible tag codepoints>")[:240],
                    location=f"char_offset:{match.start()}-{match.end()}",
                    evidence={
                        "codepoint_count": len(raw_run),
                        "decoded_ascii": decoded[:240],
                    },
                    directive_score=assess.score,
                    directive_signals=assess.signals,
                )
            )

        # 2. Variation Selector clusters (GlassWorm-style steganography)
        for match in _VS_CLUSTER_RE.finditer(text):
            raw_run = match.group(0)
            decoded = decode_variation_selectors(raw_run)
            assess = assess_directive_likelihood(decoded)
            severity = Severity.CRITICAL if assess.score >= 0.35 else Severity.HIGH
            findings.append(
                Finding(
                    rule_id="DF-UNI-002",
                    reason=HiddenReason.UNICODE_VARIATION_CLUSTER,
                    severity=severity,
                    title="Anomalous Unicode Variation Selector cluster (GlassWorm-style stealth)",
                    excerpt=(decoded or f"<{len(raw_run)} variation selectors>")[:240],
                    location=f"char_offset:{match.start()}-{match.end()}",
                    evidence={
                        "selector_count": len(raw_run),
                        "decoded_preview": decoded[:240],
                    },
                    directive_score=assess.score,
                    directive_signals=assess.signals,
                )
            )

        # 3. Trojan Source Bidi overrides
        bidi_matches = list(_BIDI_RE.finditer(text))
        if bidi_matches:
            sample_codes = sorted({f"U+{ord(m.group(0)):04X}" for m in bidi_matches})
            first = bidi_matches[0]
            ctx_start = max(0, first.start() - 30)
            ctx_end = min(len(text), first.end() + 30)
            findings.append(
                Finding(
                    rule_id="DF-UNI-003",
                    reason=HiddenReason.UNICODE_BIDI_OVERRIDE,
                    severity=Severity.HIGH,
                    title="Unicode Bidi control characters detected (visual spoofing / Trojan Source)",
                    excerpt=repr(text[ctx_start:ctx_end])[:240],
                    location=f"char_offset:{first.start()} (total {len(bidi_matches)} occurrences)",
                    evidence={
                        "count": len(bidi_matches),
                        "codepoints": sample_codes,
                    },
                )
            )

        # 4. Zero-width character clusters (excluding leading BOM)
        for match in _ZW_CLUSTER_RE.finditer(text):
            if match.start() == 0 and match.group(0) == "\ufeff":
                continue
            findings.append(
                Finding(
                    rule_id="DF-UNI-004",
                    reason=HiddenReason.UNICODE_ZERO_WIDTH_CLUSTER,
                    severity=Severity.MEDIUM,
                    title="Cluster of invisible zero-width Unicode characters",
                    excerpt=f"<{len(match.group(0))} consecutive zero-width characters>",
                    location=f"char_offset:{match.start()}-{match.end()}",
                    evidence={"count": len(match.group(0))},
                )
            )

        return findings
