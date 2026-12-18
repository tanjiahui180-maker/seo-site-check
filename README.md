# seo-site-check

A zero-dependency SEO health checker for any website. One command audits a
page the way a site owner would check it by hand — title, meta description,
headings, canonical, robots directives, Open Graph, structured data, image
alt text, internal links, `robots.txt`, `sitemap.xml` and response time —
and prints a 0–100 score with a pass / warn / fail line per check.

Built with only the Python standard library: no `pip install` of third-party
packages, no API keys, no accounts. If Python 3.9+ runs, this runs.

## Why

Small affiliate and content sites usually fail SEO on boring basics:
a missing canonical, a `noindex` left over from staging, images without alt
text, no sitemap. Commercial audit suites are overkill (and paid) for
checking those basics before and after every deploy. This tool is the free,
scriptable pre-flight check.

## Install

```bash
git clone https://github.com/tanjiahui180-maker/seo-site-check.git
cd seo-site-check
pip install .          # optional; or just run from the clone, see below
```

## Usage

```bash
seo-site-check https://example.com/
# or, without installing:
python3 -m seo_site_check https://example.com/
```

Example output:

```text
SEO check: https://example.com/
Score: 82/100
------------------------------------------------------------
[PASS] http_status        HTTP 200 in 412 ms
[PASS] https              served over HTTPS
[PASS] title              41 chars: 'Best OBD2 Scanners for DIY Drivers in 2026'
[WARN] meta_description   52 chars (ideal 70-160): '...'
[PASS] h1                 exactly one H1
[WARN] canonical          no canonical link
...
```

Machine-readable output and a CI gate:

```bash
seo-site-check https://example.com/ --json
seo-site-check https://example.com/ --min-score 80   # exit 1 below 80
```

## What it checks

| Check | What it looks at |
|---|---|
| `http_status` / `https` / `response_time` | Reachability, TLS, basic speed |
| `title` / `meta_description` | Presence and length (30–60 / 70–160 chars) |
| `h1` | Exactly one H1 |
| `canonical` | Canonical link present |
| `robots_meta` | Warns when the page is `noindex` |
| `open_graph` | `og:title`, `og:description`, `og:image` |
| `structured_data` | JSON-LD blocks present and parseable |
| `image_alt` | Share of images with alt text |
| `internal_links` | Internal vs external link counts |
| `viewport` / `html_lang` | Mobile viewport, language attribute |
| `robots_txt` / `sitemap_xml` | Reachable; warns on `Disallow: /` |

## Use as a library

```python
from seo_site_check import audit_url, audit_html

result = audit_url("https://example.com/")
print(result.score)
for check in result.checks:
    print(check.status, check.name, check.detail)

# Offline, e.g. in tests or against a staging snapshot:
result = audit_html(open("page.html").read(), "https://example.com/")
```

## Development

```bash
python3 -m unittest discover -s tests -v
```

No third-party dependencies are used at runtime or in tests.

## Roadmap

- [ ] Crawl mode: audit every URL in `sitemap.xml` and summarise
- [ ] Broken-link check for internal links (opt-in, rate-limited)
- [ ] Heading outline dump (H1–H3 tree)
- [ ] `--compare` two reports to catch regressions between deploys

## License

MIT — see [LICENSE](LICENSE).

---

## 中文说明

`seo-site-check` 是一个零依赖的网站 SEO 体检工具：一条命令检查页面标题、
描述、H1、canonical、robots、Open Graph、结构化数据、图片 alt、内链、
`robots.txt`、`sitemap.xml` 和响应时间，给出 0–100 分和逐项
通过/警告/失败。只用 Python 标准库，不用装第三方包、不用 API 密钥。
适合联盟站、内容站在每次上线前后做免费自检，也可以用 `--min-score`
放进 CI 做质量门。用法见上方英文部分。

## Full checker (v2.8.0)

`seo_check.py` in the repo root is the full zero-dependency site-wide
checker, beyond the single-page library above:

```
python3 seo_check.py --self-test          # offline regression suite
python3 seo_check.py https://example.com/ --mode live
python3 seo_check.py https://example.com/ --mode test   # staging: noindex is expected
```

It samples pages from `sitemap.xml` and internal links, checks indexing
directives, dead links, structured data, hreflang, trust pages and
content quality, and writes txt/json/html reports. Read-only: GET/HEAD
only, and login/cart/checkout/admin URLs are skipped.
