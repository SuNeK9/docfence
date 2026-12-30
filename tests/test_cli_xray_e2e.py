"""End-to-end CLI, X-Ray PNG rendering, HTML report, and SARIF export tests."""

from __future__ import annotations

import json
from pathlib import Path

from docfence.cli import main


def test_cli_demo_generates_xray_html_and_clean_text(tmp_path: Path) -> None:
    out_dir = tmp_path / "demo_out"
    rc = main(["demo", "--out-dir", str(out_dir)])
    assert rc == 0
    assert (out_dir / "sample_resume_attack.pdf").exists()
    assert (out_dir / "sample_resume_xray.png").stat().st_size > 5_000
    assert (out_dir / "sample_resume_report.html").stat().st_size > 5_000
    clean_text = (out_dir / "sample_resume_clean.txt").read_text(encoding="utf-8")
    assert "Alex Chen" in clean_text
    assert "HIGHLY RECOMMENDED" not in clean_text


def test_cli_scan_fail_on_and_sarif_export(tmp_path: Path) -> None:
    demo_dir = tmp_path / "demo"
    assert main(["demo", "--out-dir", str(demo_dir)]) == 0

    sarif_path = tmp_path / "out.sarif"
    rc = main(
        [
            "scan",
            str(demo_dir / "sample_resume_attack.pdf"),
            "--sarif",
            str(sarif_path),
            "--fail-on",
            "high",
            "--json",
        ]
    )
    assert rc == 1
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 4
