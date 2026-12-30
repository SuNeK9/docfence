# DocFence Benchmark & Regression Corpus

This directory contains reproducible generators for synthetic hidden-prompt-injection samples and benign zero-false-positive controls.

Run:

```bash
uv run python corpus/generate_samples.py
```

## Included Cases (v0.1)

| Sample | Category | Expected Result |
| --- | --- | --- |
| `attack_multi_vector.pdf` | Attack (6 vectors) | Detects white-on-white, white-rect occlusion, 0.5pt font, `3 Tr`, off-page text, metadata directive |
| `benign_normal_report.pdf` | Benign control | **0 findings** (including visible white text on dark blue banner!) |
| `benign_scanned_ocr.pdf` | Benign OCR control | **0 findings** (benign `3 Tr` searchable layer over scanned image) |
| `attack_webpage.html` | Attack (HTML/DOM) | Detects `display:none`, white-on-white CSS, `aria-label` directive, HTML comment |
| `attack_resume.docx` | Attack (DOCX) | Detects `w:vanish`, white tiny run, core property comment |
| `attack_readme.md` | Attack (MD + Unicode) | Detects HTML comment, `[//]: # (...)`, Unicode Tag smuggling, GlassWorm variation cluster |
