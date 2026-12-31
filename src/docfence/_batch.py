"""Run the single-document scan command for GitHub Actions and pre-commit."""

from __future__ import annotations

import argparse
import json
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import quote

from .cli import main as cli

DOCUMENTS = {
    ".pdf",
    ".docx",
    ".html",
    ".htm",
    ".md",
    ".markdown",
    ".txt",
    ".svg",
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".eml",
}


def _targets(patterns: str) -> list[Path]:
    root = Path.cwd()
    files = set()
    for line in patterns.splitlines():
        pattern = line.strip()
        if not pattern:
            continue
        target = Path(pattern)
        if target.anchor or ".." in target.parts:
            raise ValueError(f"Expected a repository-relative path: {pattern!r}")
        if any(char in pattern for char in "*?["):
            matches = Path().glob(pattern)
        elif target.is_dir() and not target.is_symlink():
            matches = target.rglob("*")
        else:
            matches = [target]
        for path in matches:
            if path.suffix.lower() not in DOCUMENTS or {".git", ".venv"}.intersection(path.parts):
                continue
            # A PR can contain symlinks to files outside the checkout.
            if path.is_file() and path.resolve() == root / path:
                files.add(path)
    return sorted(files)


def _read_run(part: Path, path: Path) -> dict:
    run = json.loads(part.read_text(encoding="utf-8"))["runs"][0]
    # The CLI emits basenames. Code Scanning needs repository-relative URIs.
    uri = quote(path.as_posix())
    for result in run["results"]:
        for location in result["locations"]:
            location["physicalLocation"]["artifactLocation"]["uri"] = uri
    return run


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--paths", help="Newline-separated Action targets")
    parser.add_argument("--fail-on", default="")
    parser.add_argument("--sarif", type=Path)
    parser.add_argument("--html-dir", type=Path)
    parser.add_argument("files", nargs="*", type=Path, help="Literal pre-commit filenames")
    args = parser.parse_args(argv)
    if args.sarif and any(p.is_symlink() for p in (args.sarif, *args.sarif.parents)):
        parser.error("Refusing to write SARIF through a symlink")
    files = _targets(args.paths) if args.paths is not None else args.files
    if not files:
        print("DocFence: no matching documents found. Nothing to scan.")

    status = 0
    driver = {"name": "DocFence"}
    rules = {}
    results = []
    with TemporaryDirectory() as tmp:
        part = Path(tmp) / "scan.sarif"
        for path in files:
            command = ["scan"]
            if args.fail_on:
                command.extend(["--fail-on", args.fail_on])
            if args.html_dir:
                html = args.html_dir / path.parent / (path.name + ".html")
                html.parent.mkdir(parents=True, exist_ok=True)
                command.extend(["--html", str(html)])
            if not args.sarif:
                status = max(status, cli([*command, "--", str(path)]))
                continue

            # Keep untrusted document excerpts out of the Actions log.
            with redirect_stdout(None):
                status = max(status, cli([*command, "--sarif", str(part), "--", str(path)]))
            run = _read_run(part, path)
            print(f"DocFence: {str(path)!r} — {len(run['results'])} finding(s)")
            driver = run["tool"]["driver"]
            rules.update((rule["id"], rule) for rule in driver["rules"])
            results.extend(run["results"])

    if args.sarif:
        driver["rules"] = list(rules.values())
        run = {"tool": {"driver": driver}, "results": results}
        report = {"version": "2.1.0", "runs": [run]}
        args.sarif.parent.mkdir(parents=True, exist_ok=True)
        args.sarif.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
