"""Core audit logic.

Everything here uses only the Python standard library, so the tool runs
anywhere Python 3.9+ is available — no pip install of third-party packages
is required to audit a page.

The checks intentionally mirror what a site owner can verify by hand:
title / meta description length, a single H1, canonical URL, robots meta,
Open Graph tags, JSON-LD structured data, image alt coverage, internal /
external link counts, robots.txt and sitemap.xml reachability, and basic
response timing. Each check returns a status of ``pass``, ``warn`` or
``fail`` plus a human-readable detail, and the overall score is the share
of passed checks weighted so failures hurt more than warnings.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from html.parser import HTMLParser

USER_AGENT = "seo-site-check/0.1 (+https://github.com/tanjiahui180-maker/seo-site-check)"


@dataclass
class Check:
    name: str
    status: str  # "pass" | "warn" | "fail"
    detail: str


@dataclass
class AuditResult:
    url: str
    status_code: int | None = None
    response_ms: int | None = None
    checks: list[Check] = field(default_factory=list)

    @property
    def score(self) -> int:
        """0-100 score: pass = 1, warn = 0.5, fail = 0, averaged."""
        if not self.checks:
            return 0
        points = {"pass": 1.0, "warn": 0.5, "fail": 0.0}
        total = sum(points.get(c.status, 0.0) for c in self.checks)
        return round(total / len(self.checks) * 100)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["score"] = self.score
        return data


class _PageParser(HTMLParser):
    """Collect the SEO-relevant signals from one HTML document."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title_parts: list[str] = []
        self._in_title = False
        self.meta: dict[str, str] = {}
        self.canonical: str | None = None
        self.h1_count = 0
        self.h2_count = 0
        self.images_total = 0
        self.images_with_alt = 0
        self.links: list[str] = []
        self.json_ld_blocks: list[str] = []
        self._in_json_ld = False
        self._json_ld_parts: list[str] = []
        self.lang: str | None = None
        self.has_viewport = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr = {k.lower(): (v or "") for k, v in attrs}
        if tag == "html":
            self.lang = attr.get("lang") or None
        elif tag == "title":
            self._in_title = True
        elif tag == "meta":
            key = (attr.get("name") or attr.get("property") or "").lower()
            if key:
                self.meta[key] = attr.get("content", "")
            if key == "viewport":
                self.has_viewport = True
        elif tag == "link":
            if "canonical" in attr.get("rel", "").lower():
                self.canonical = attr.get("href") or None
        elif tag == "h1":
            self.h1_count += 1
        elif tag == "h2":
            self.h2_count += 1
        elif tag == "img":
            self.images_total += 1
            if attr.get("alt", "").strip():
                self.images_with_alt += 1
        elif tag == "a":
            href = attr.get("href", "").strip()
            if href and not href.startswith(("#", "mailto:", "tel:", "javascript:")):
                self.links.append(href)
        elif tag == "script":
            if attr.get("type", "").lower() == "application/ld+json":
                self._in_json_ld = True
                self._json_ld_parts = []

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False
        elif tag == "script" and self._in_json_ld:
            self._in_json_ld = False
            self.json_ld_blocks.append("".join(self._json_ld_parts).strip())

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)
        if self._in_json_ld:
            self._json_ld_parts.append(data)

    @property
    def title(self) -> str:
        return re.sub(r"\s+", " ", "".join(self.title_parts)).strip()


def _length_check(name: str, value: str, low: int, high: int) -> Check:
    length = len(value)
    if not value:
        return Check(name, "fail", "missing")
    if low <= length <= high:
        return Check(name, "pass", f"{length} chars: {value!r}")
    return Check(name, "warn", f"{length} chars (ideal {low}-{high}): {value!r}")


def audit_html(html: str, url: str = "https://example.com/") -> AuditResult:
    """Audit one HTML document string. No network access."""
    parser = _PageParser()
    parser.feed(html)
    result = AuditResult(url=url)
    add = result.checks.append

    add(_length_check("title", parser.title, 30, 60))
    add(_length_check("meta_description", parser.meta.get("description", ""), 70, 160))

    if parser.h1_count == 1:
        add(Check("h1", "pass", "exactly one H1"))
    elif parser.h1_count == 0:
        add(Check("h1", "fail", "no H1 found"))
    else:
        add(Check("h1", "warn", f"{parser.h1_count} H1 elements (ideal: 1)"))

    if parser.canonical:
        add(Check("canonical", "pass", parser.canonical))
    else:
        add(Check("canonical", "warn", "no canonical link"))

    robots = parser.meta.get("robots", "").lower()
    if "noindex" in robots:
        add(Check("robots_meta", "warn", f"page is noindex: {robots!r}"))
    else:
        add(Check("robots_meta", "pass", robots or "indexable (no robots meta)"))

    og_missing = [k for k in ("og:title", "og:description", "og:image") if not parser.meta.get(k)]
    if not og_missing:
        add(Check("open_graph", "pass", "og:title, og:description, og:image present"))
    else:
        add(Check("open_graph", "warn", "missing " + ", ".join(og_missing)))

    if parser.json_ld_blocks:
        valid = 0
        for block in parser.json_ld_blocks:
            try:
                json.loads(block)
                valid += 1
            except (ValueError, TypeError):
                pass
        if valid == len(parser.json_ld_blocks):
            add(Check("structured_data", "pass", f"{valid} valid JSON-LD block(s)"))
        else:
            add(Check("structured_data", "warn",
                      f"{valid}/{len(parser.json_ld_blocks)} JSON-LD blocks parse as JSON"))
    else:
        add(Check("structured_data", "warn", "no JSON-LD structured data"))

    if parser.images_total == 0:
        add(Check("image_alt", "warn", "no images on page"))
    elif parser.images_with_alt == parser.images_total:
        add(Check("image_alt", "pass", f"all {parser.images_total} images have alt text"))
    else:
        missing = parser.images_total - parser.images_with_alt
        add(Check("image_alt", "warn",
                  f"{missing}/{parser.images_total} images missing alt text"))

    host = urllib.parse.urlparse(url).netloc
    internal = external = 0
    for href in parser.links:
        link_host = urllib.parse.urlparse(urllib.parse.urljoin(url, href)).netloc
        if link_host == host:
            internal += 1
        else:
            external += 1
    if internal == 0:
        add(Check("internal_links", "warn", "no internal links found"))
    else:
        add(Check("internal_links", "pass",
                  f"{internal} internal, {external} external links"))

    add(Check("viewport", "pass" if parser.has_viewport else "fail",
              "viewport meta present" if parser.has_viewport else "no viewport meta (mobile)"))
    add(Check("html_lang", "pass" if parser.lang else "warn",
              f"lang={parser.lang!r}" if parser.lang else "no lang attribute on <html>"))
    return result


def _fetch(url: str, timeout: float) -> tuple[int, str, int]:
    """Return (status_code, body_text, elapsed_ms). Raises on network errors."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    start = time.monotonic()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8", errors="replace")
            return response.status, body, round((time.monotonic() - start) * 1000)
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        return exc.code, body, round((time.monotonic() - start) * 1000)


def audit_url(url: str, timeout: float = 15.0) -> AuditResult:
    """Fetch ``url`` and audit it, including robots.txt / sitemap.xml probes."""
    if not re.match(r"^https?://", url):
        url = "https://" + url
    status, body, elapsed = _fetch(url, timeout)
    result = audit_html(body, url)
    result.status_code = status
    result.response_ms = elapsed

    result.checks.insert(0, Check(
        "http_status",
        "pass" if status == 200 else "fail",
        f"HTTP {status} in {elapsed} ms",
    ))
    result.checks.insert(1, Check(
        "https",
        "pass" if url.startswith("https://") else "fail",
        "served over HTTPS" if url.startswith("https://") else "not HTTPS",
    ))
    if elapsed > 3000:
        result.checks.append(Check("response_time", "warn", f"{elapsed} ms (slow)"))
    else:
        result.checks.append(Check("response_time", "pass", f"{elapsed} ms"))

    origin = "{0.scheme}://{0.netloc}".format(urllib.parse.urlparse(url))
    for name, path in (("robots_txt", "/robots.txt"), ("sitemap_xml", "/sitemap.xml")):
        try:
            probe_status, probe_body, _ = _fetch(origin + path, timeout)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            result.checks.append(Check(name, "warn", f"could not fetch {path}: {exc}"))
            continue
        if probe_status == 200 and probe_body.strip():
            detail = f"{path} reachable ({len(probe_body)} bytes)"
            if name == "robots_txt" and re.search(r"(?im)^\s*disallow:\s*/\s*$", probe_body):
                result.checks.append(Check(name, "warn", detail + "; blocks all crawlers (Disallow: /)"))
            else:
                result.checks.append(Check(name, "pass", detail))
        else:
            result.checks.append(Check(name, "warn", f"{path} returned HTTP {probe_status}"))
    return result
