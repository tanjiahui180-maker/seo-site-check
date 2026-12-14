"""Command-line interface: ``seo-site-check <url> [--json]``."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error

from . import __version__
from .audit import audit_url

_ICONS = {"pass": "PASS", "warn": "WARN", "fail": "FAIL"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="seo-site-check",
        description="Zero-dependency SEO health check for any website.",
    )
    parser.add_argument("url", help="Page URL to audit, e.g. https://example.com/")
    parser.add_argument("--json", action="store_true", help="Print the report as JSON")
    parser.add_argument("--timeout", type=float, default=15.0,
                        help="Per-request timeout in seconds (default: 15)")
    parser.add_argument("--min-score", type=int, default=None,
                        help="Exit with code 1 if the score is below this value (CI gate)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    try:
        result = audit_url(args.url, timeout=args.timeout)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        print(f"error: could not fetch {args.url}: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(f"SEO check: {result.url}")
        print(f"Score: {result.score}/100")
        print("-" * 60)
        for check in result.checks:
            print(f"[{_ICONS.get(check.status, check.status.upper()):4}] "
                  f"{check.name:18} {check.detail}")

    if args.min_score is not None and result.score < args.min_score:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
