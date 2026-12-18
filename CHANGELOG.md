# Changelog

## 0.1.0 — 2026-12-14

- First release.
- Page audit: title, meta description, H1, canonical, robots meta,
  Open Graph, JSON-LD, image alt coverage, internal/external links,
  viewport, html lang.
- Site probes: `robots.txt` (with `Disallow: /` warning) and `sitemap.xml`.
- CLI with text report, `--json` output and `--min-score` CI gate.
- Library API: `audit_url` and offline `audit_html`.

## 2.8.0 — 2026-12-18

- Sync the full zero-dependency checker (`seo_check.py`, ruleset
  2026-12-16-round2) that has been developed and used locally since
  the 0.1.0 release: site-wide sampling from sitemap/internal links,
  test/live indexing modes, dead-link checks, structured-data,
  hreflang, trust-page and content-quality checks, txt/json/html
  reports, and an offline regression suite (`--self-test`, 53/53).
- Read-only by design: GET/HEAD only, side-effect URLs (login, cart,
  checkout, admin) are skipped, nothing on the audited site is changed.
