"""seo-site-check: a zero-dependency SEO health checker for any website."""

from .audit import AuditResult, audit_html, audit_url

__version__ = "0.1.0"
__all__ = ["AuditResult", "audit_html", "audit_url", "__version__"]
