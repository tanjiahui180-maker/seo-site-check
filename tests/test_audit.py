"""Tests for the offline HTML audit (no network needed)."""

import unittest

from seo_site_check import audit_html

GOOD_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
  <title>Best OBD2 Scanners for DIY Drivers in 2026</title>
  <meta name="description" content="Compare the best OBD2 scanners for home mechanics:
        live data, ABS and SRS coverage, app quality and prices explained clearly.">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <link rel="canonical" href="https://example.com/obd2-scanners/">
  <meta property="og:title" content="Best OBD2 Scanners">
  <meta property="og:description" content="Our picks compared.">
  <meta property="og:image" content="https://example.com/og.jpg">
  <script type="application/ld+json">{"@type": "Article", "headline": "Best OBD2 Scanners"}</script>
</head>
<body>
  <h1>Best OBD2 Scanners</h1>
  <img src="/a.jpg" alt="BlueDriver scanner plugged into a car">
  <a href="/jump-starters/">Jump starters</a>
  <a href="https://www.amazon.com/">Amazon</a>
</body>
</html>
"""

BAD_PAGE = "<html><head></head><body><p>hello</p><img src='/x.jpg'></body></html>"


def by_name(result):
    return {c.name: c for c in result.checks}


class AuditHtmlTests(unittest.TestCase):
    def test_good_page_scores_high(self):
        result = audit_html(GOOD_PAGE, "https://example.com/obd2-scanners/")
        checks = by_name(result)
        self.assertEqual(checks["title"].status, "pass")
        self.assertEqual(checks["h1"].status, "pass")
        self.assertEqual(checks["canonical"].status, "pass")
        self.assertEqual(checks["structured_data"].status, "pass")
        self.assertEqual(checks["image_alt"].status, "pass")
        self.assertGreaterEqual(result.score, 90)

    def test_bad_page_fails_core_checks(self):
        result = audit_html(BAD_PAGE, "https://example.com/")
        checks = by_name(result)
        self.assertEqual(checks["title"].status, "fail")
        self.assertEqual(checks["meta_description"].status, "fail")
        self.assertEqual(checks["h1"].status, "fail")
        self.assertEqual(checks["viewport"].status, "fail")
        self.assertLess(result.score, 50)

    def test_noindex_is_flagged(self):
        html = GOOD_PAGE.replace(
            '<meta name="viewport"',
            '<meta name="robots" content="noindex, nofollow"><meta name="viewport"',
        )
        checks = by_name(audit_html(html, "https://example.com/"))
        self.assertEqual(checks["robots_meta"].status, "warn")
        self.assertIn("noindex", checks["robots_meta"].detail)

    def test_broken_json_ld_warns(self):
        html = GOOD_PAGE.replace('{"@type": "Article", "headline": "Best OBD2 Scanners"}',
                                 "{not json")
        checks = by_name(audit_html(html, "https://example.com/"))
        self.assertEqual(checks["structured_data"].status, "warn")

    def test_multiple_h1_warns(self):
        html = GOOD_PAGE.replace("</body>", "<h1>Second</h1></body>")
        checks = by_name(audit_html(html, "https://example.com/"))
        self.assertEqual(checks["h1"].status, "warn")


if __name__ == "__main__":
    unittest.main()
