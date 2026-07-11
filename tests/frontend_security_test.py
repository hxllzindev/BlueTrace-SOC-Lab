#!/usr/bin/env python3
"""Regression checks for the static frontend privacy boundary."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
script = (ROOT / "script.js").read_text(encoding="utf-8")
html = (ROOT / "index.html").read_text(encoding="utf-8")

checks = {
    "no dynamic HTML sink": "innerHTML" not in script,
    "no remote resources": "https://fonts." not in html and 'src="http' not in html and 'rel="stylesheet" href="http' not in html,
    "content security policy": "Content-Security-Policy" in html,
    "IOC output omits raw value": "return { value" not in script and "value," not in script,
    "synthetic frontend identities": "LAB\\\\" not in script and "NT AUTHORITY" not in script,
    "no direct contact or free sensitive input": "mailto:" not in html and "ioc-input" not in html and "alert-search" not in html,
    "no raw-looking HTML evidence": "process.command_line" not in html and "destination.ip" not in html and "203.0.113.42:443" not in html,
}

for label, passed in checks.items():
    print(f"[{'PASS' if passed else 'FAIL'}] {label}")

failed = [label for label, passed in checks.items() if not passed]
if failed:
    raise SystemExit(f"frontend security checks failed: {', '.join(failed)}")

print(f"\n{len(checks)}/{len(checks)} frontend security checks passed")
