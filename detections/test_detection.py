#!/usr/bin/env python3
"""Dependency-free behavior tests for the BlueTrace detection hypotheses."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).parent


def event(name: str) -> dict[str, str]:
    return json.loads((ROOT / "tests" / name).read_text(encoding="utf-8"))


def encoded_powershell(item: dict[str, str]) -> bool:
    image = item.get("Image", "").lower()
    command = f" {item.get('CommandLine', '').lower()} "
    return image.endswith(("\\powershell.exe", "\\pwsh.exe")) and any(flag in command for flag in (" -enc ", " -encodedcommand ", " -e "))


def scheduled_task(item: dict[str, str]) -> bool:
    image = item.get("Image", "").lower()
    command = f" {item.get('CommandLine', '').lower()} "
    return image.endswith("\\schtasks.exe") and " /create " in command and "programdata" in command


def system_discovery(item: dict[str, str]) -> bool:
    parent = item.get("ParentImage", "").lower()
    command = item.get("CommandLine", "").lower()
    return parent.endswith(("\\powershell.exe", "\\cmd.exe")) and any(value in command for value in ("systeminfo", "whoami /all"))


CASES = [
    ("encoded PowerShell positive", encoded_powershell, "powershell_encoded_event.json", True),
    ("encoded PowerShell negative", encoded_powershell, "benign_powershell_event.json", False),
    ("scheduled task positive", scheduled_task, "scheduled_task_event.json", True),
    ("scheduled task negative", scheduled_task, "system_discovery_event.json", False),
    ("system discovery positive", system_discovery, "system_discovery_event.json", True),
]


def main() -> int:
    failures = 0
    for label, detector, filename, expected in CASES:
        actual = detector(event(filename))
        passed = actual is expected
        failures += not passed
        print(f"[{'PASS' if passed else 'FAIL'}] {label}: expected={expected} actual={actual}")
    print(f"\n{len(CASES) - failures}/{len(CASES)} detection tests passed")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
