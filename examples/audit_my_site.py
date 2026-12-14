"""Example: audit a site from Python and print only the problems."""

import sys

from seo_site_check import audit_url


def main() -> int:
    url = sys.argv[1] if len(sys.argv) > 1 else "https://example.com/"
    result = audit_url(url)
    print(f"{url} -> {result.score}/100")
    for check in result.checks:
        if check.status != "pass":
            print(f"  {check.status.upper()}: {check.name} — {check.detail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
