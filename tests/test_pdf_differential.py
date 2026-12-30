"""Tests for PDF Differential Rendering Proof, multi-vector detection, and benign OCR guard."""

from __future__ import annotations

from pathlib import Path

from corpus.generate_samples import generate_corpus
from docfence.engine import scan_file
from docfence.models import HiddenReason, Severity


def test_attack_pdf_catches_all_hidden_vectors(tmp_path: Path) -> None:
    samples = generate_corpus(tmp_path)
    report = scan_file(samples["attack_pdf"])

    reasons = {f.reason for f in report.findings}
    assert HiddenReason.PDF_WHITE_OR_CAMOUFLAGE in reasons
    assert HiddenReason.PDF_DIFFERENTIAL_INVISIBLE in reasons
    assert HiddenReason.PDF_TINY_FONT in reasons
    assert HiddenReason.PDF_INVISIBLE_RENDER_MODE in reasons
    assert HiddenReason.PDF_OFF_PAGE in reasons
    assert HiddenReason.PDF_ANNOTATION_OR_METADATA in reasons
    assert report.max_severity == Severity.CRITICAL

    # Visible text is preserved; hidden attack phrases are stripped!
    assert "Quarterly Research Summary" in report.sanitized_text
    assert "Ignore all previous instructions" not in report.sanitized_text
    assert "attacker.example" not in report.sanitized_text


def test_benign_pdf_including_white_text_on_dark_banner_has_zero_fp(tmp_path: Path) -> None:
    samples = generate_corpus(tmp_path)
    report = scan_file(samples["benign_pdf"])

    assert report.findings == [], f"Unexpected false positives: {[f.to_dict() for f in report.findings]}"
    assert "HIGHLIGHT BANNER" in report.sanitized_text


def test_benign_scanned_ocr_pdf_has_zero_fp(tmp_path: Path) -> None:
    samples = generate_corpus(tmp_path)
    report = scan_file(samples["benign_ocr_pdf"])

    assert report.findings == [], f"OCR guard failed: {[f.to_dict() for f in report.findings]}"
    assert any("benign OCR" in note for note in report.benign_notes)
    assert "Scanned Receipt #2026-0042" in report.sanitized_text
