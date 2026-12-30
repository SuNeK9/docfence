# Contributing to DocFence

Thank you for helping make document ingestion safer for AI systems! DocFence is designed around small, self-contained plugins so new contributors can land a high-impact PR cleanly.

## Easy Ways to Contribute

1. **Add a Format Parser** (`src/docfence/parsers/<format>_parser.py`):
   - Subclass `DocumentParser` in `src/docfence/parsers/base.py`.
   - Register it in `src/docfence/registry.py`.
   - Add unit tests in `tests/` covering both hidden payloads and a benign zero-FP control.
   - Great starter formats: `.xlsx`, `.pptx`, `.eml`, `.svg`, `.png`/EXIF metadata.
2. **Add a Cross-Format Stealth Detector** (`src/docfence/detectors/<name>.py`):
   - Subclass `StealthDetector` in `src/docfence/detectors/base.py`.
   - Register it in `src/docfence/registry.py`.
3. **Expand the Benchmark & Zero-FP Corpus** (`corpus/`):
   - Add synthetic hidden-injection generators or benign complex-layout controls (multi-column academic PDFs, scanned OCR PDFs, dark-banner brochures) so false positives stay at zero.

## Development Workflow

```bash
uv sync --extra dev
uv run ruff check src tests corpus
uv run pytest
```

Please keep commits atomic and include tests for every new rule or parser.
