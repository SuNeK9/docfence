# DocFence Roadmap & `good first issue` Backlog

DocFence follows a plug-and-play architecture where each document format parser, stealth detector, and benign regression fixture lives in an isolated module.

## Upcoming Milestones

- **v0.1 (Current)** — Core engine, PDF Differential Rendering Visibility Proof + OCR benign guard + layout-artifact severity calibration, HTML/DOM/ARIA, DOCX, Markdown, SVG/PNG/JPEG metadata, RFC-5322 `.eml` multipart divergence, Unicode Tag / GlassWorm / Bidi detectors, X-Ray PNG & HTML reports, SARIF 2.1.0, CLI & Python SDK.
- **v0.2 (Target: Jan 2027)** — XLSX / PPTX / ODT parsers, MCP Server pre-filter gateway, real-world academic PDF & resume zero-FP benchmark expansion.
- **v0.3 (Target: Feb 2027)** — Browser-agent DOM middleware (Playwright hook), GitHub Action for PR/doc scanning, PyPI release.

## Starter `good first issue` Tasks for Contributors

1. `[Parser] Add Excel (.xlsx) parser for hidden sheets, hidden rows/columns, white fonts, and comments` (`src/docfence/parsers/xlsx_parser.py`)
2. `[Parser] Add PowerPoint (.pptx) parser for speaker notes, off-slide text boxes, and occluded shapes` (`src/docfence/parsers/pptx_parser.py`)
3. `[Parser] Add OpenDocument (.odt / .ods) stealth text parser` (`src/docfence/parsers/odt_parser.py`)
4. `[Detector] Add homoglyph / confusable script-mixing stealth detector (UTS #39)` (`src/docfence/detectors/homoglyph.py`)
5. `[Corpus] Add 5 complex benign multi-column academic PDF / dark-theme slide layouts to zero-FP regression tests` (`corpus/`)
6. `[Integration] Add optional MCP server wrapper exposing docfence_scan and docfence_sanitize tools` (`src/docfence/mcp_server.py`)
