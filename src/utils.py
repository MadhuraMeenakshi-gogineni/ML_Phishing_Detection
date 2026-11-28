"""Shared URL and registered-domain utilities for the phishing detector."""

from __future__ import annotations

from urllib.parse import urlparse, urlunparse

import tldextract


# Disable runtime suffix-list downloads so extraction works consistently offline.
_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())


def normalize_url(url: str) -> str:
    """Normalize an HTTP(S) URL without discarding its query string."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("Please provide a non-empty URL.")

    value = url.strip()
    if not value.lower().startswith(("http://", "https://")):
        value = "https://" + value

    parsed = urlparse(value)

    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are allowed.")
    if not parsed.hostname:
        raise ValueError("Invalid URL: hostname is missing.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing embedded credentials are not allowed.")

    # Accessing .port validates malformed port strings and range.
    port = parsed.port
    hostname = parsed.hostname.lower()

    # Preserve brackets around IPv6 literals.
    if ":" in hostname and not hostname.startswith("["):
        hostname_for_netloc = f"[{hostname}]"
    else:
        hostname_for_netloc = hostname

    if port == 80 and parsed.scheme.lower() == "http":
        port = None
    elif port == 443 and parsed.scheme.lower() == "https":
        port = None

    netloc = hostname_for_netloc
    if port is not None:
        netloc = f"{netloc}:{port}"

    return urlunparse((
        parsed.scheme.lower(),
        netloc,
        parsed.path or "/",
        "",
        parsed.query,
        "",
    ))


def extract_domain_parts(hostname: str):
    """Return tldextract's domain parts (subdomain, domain, suffix)."""
    if not isinstance(hostname, str) or not hostname.strip():
        raise ValueError("A valid hostname is required.")
    clean_hostname = hostname.strip().strip("[]").lower()
    return _TLD_EXTRACT(clean_hostname)
