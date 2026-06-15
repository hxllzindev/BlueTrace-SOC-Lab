#!/usr/bin/env python3
"""Classify and normalize indicators without sending data to external services."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")
HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}


def classify(value: str) -> dict[str, object]:
    value = value.strip()
    result: dict[str, object] = {"value": value, "type": "unknown", "valid": False}

    try:
        address = ipaddress.ip_address(value)
        result.update(
            type="ip",
            valid=True,
            version=address.version,
            globally_routable=address.is_global,
            reserved=address.is_reserved,
        )
        return result
    except ValueError:
        pass

    lowered = value.lower()
    if len(lowered) in HASH_LENGTHS and all(char in "0123456789abcdef" for char in lowered):
        result.update(type="hash", valid=True, algorithm=HASH_LENGTHS[len(lowered)])
    elif DOMAIN_RE.fullmatch(lowered):
        result.update(type="domain", valid=True, normalized=lowered.rstrip("."))

    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Normalize IOCs into structured JSON.")
    parser.add_argument("indicators", nargs="+", help="IP, domain, MD5, SHA1, or SHA256")
    args = parser.parse_args()

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "report_id": hashlib.sha256("|".join(args.indicators).encode()).hexdigest()[:12],
        "indicators": [classify(indicator) for indicator in args.indicators],
    }
    print(json.dumps(report, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
