# Security Policy

## Reporting a Vulnerability

If you discover a security bug or bypass in DocFence (for example, a document hiding technique that evades detection, a parser crash/DoS on malformed input, or a path-handling issue):

1. Please open a GitHub Private Security Advisory on this repository or report responsibly via GitHub Issues (without attaching live malicious binaries or confidential user documents).
2. Include a minimal synthetic reproducer (a script that constructs a clean test file is preferred).
3. We aim to acknowledge reports within 48 hours and address confirmed issues promptly.

## Scope & Ethics

DocFence is a defensive security tool for auditing, visualizing, and sanitizing hidden prompt injections. Synthetic examples in `corpus/` are strictly non-malicious test fixtures.
