"""URL-based lexical and structural feature extraction (10 features)."""

from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlparse

from config import ALLOWED_PORTS
from src.utils import extract_domain_parts, normalize_url

SHORTENING_SERVICES = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "adf.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "tiny.cc",
    "rebrand.ly",
    "bl.ink",
    "lnkd.in",
    "s.id",
}

_HEX_OR_INT_IP_PATTERN = re.compile(r"^(?:0x[0-9a-fA-F]+|\d+)$")
_HEX_DOTTED_IP_PATTERN = re.compile(
    r"^(?:0x[0-9a-fA-F]{1,2}|0[0-7]{1,3}|\d{1,3})"
    r"(?:\.(?:0x[0-9a-fA-F]{1,2}|0[0-7]{1,3}|\d{1,3})){3}$"
)


def _is_ip_hostname(hostname: str) -> bool:
    clean_host = hostname.strip().strip("[]").lower()
    try:
        ipaddress.ip_address(clean_host)
        return True
    except ValueError:
        pass

    if _HEX_OR_INT_IP_PATTERN.match(clean_host):
        return True
    if _HEX_DOTTED_IP_PATTERN.match(clean_host):
        return True
    return False


def extract_url_features_with_details(url: str) -> tuple[dict[str, int], dict[str, object]]:
    """
    Extract all 10 URL-based features using the exact -1/0/+1 training encoding.

    Features extracted:
    - having_IP_Address
    - URL_Length
    - Shortining_Service
    - having_At_Symbol
    - double_slash_redirecting
    - Prefix_Suffix
    - having_Sub_Domain
    - port
    - HTTPS_token
    - Abnormal_URL
    """
    normalized = normalize_url(url)
    parsed = urlparse(normalized)
    hostname = parsed.hostname

    if not hostname:
        raise ValueError("Invalid URL or hostname.")

    extracted = extract_domain_parts(hostname)
    registered_domain = extracted.domain or ""
    full_domain = (
        f"{extracted.domain}.{extracted.suffix}".lower()
        if extracted.domain and extracted.suffix
        else hostname.lower()
    )

    features: dict[str, int] = {}

    # 1. having_IP_Address
    features["having_IP_Address"] = -1 if _is_ip_hostname(hostname) else 1

    # 2. URL_Length
    url_len = len(normalized)
    if url_len < 54:
        features["URL_Length"] = 1
    elif url_len >= 75:
        features["URL_Length"] = -1
    else:
        features["URL_Length"] = 0

    # 3. Shortining_Service (match exact domain or hostname)
    host_lower = hostname.lower()
    is_shortener = (
        host_lower in SHORTENING_SERVICES
        or full_domain in SHORTENING_SERVICES
    )
    features["Shortining_Service"] = -1 if is_shortener else 1

    # 4. having_At_Symbol
    features["having_At_Symbol"] = -1 if "@" in normalized else 1

    # 5. double_slash_redirecting (any '//' after scheme://)
    scheme_sep = normalized.find("://")
    path_double_slash = normalized.find("//", scheme_sep + 3) if scheme_sep != -1 else -1
    features["double_slash_redirecting"] = -1 if path_double_slash != -1 else 1

    # 6. Prefix_Suffix
    features["Prefix_Suffix"] = -1 if "-" in hostname else 1

    # 7. having_Sub_Domain
    # Exclude the conventional "www" label; www.google.com has no
    # additional subdomain and should not be marked suspicious.
    subdomain_labels = [
        part for part in (extracted.subdomain or "").split(".")
        if part and part.lower() != "www"
    ]
    subdomain_count = len(subdomain_labels)
    if subdomain_count == 0:
        features["having_Sub_Domain"] = 1
    elif subdomain_count == 1:
        features["having_Sub_Domain"] = 0
    else:
        features["having_Sub_Domain"] = -1

    # 8. port
    port_number = parsed.port
    if port_number is not None:
        features["port"] = -1 if port_number not in ALLOWED_PORTS else 1
    else:
        features["port"] = 1

    # 9. HTTPS_token (deceptive 'https' inside domain or subdomain)
    has_https_token = (
        "https" in registered_domain.lower()
        or "https" in (extracted.subdomain or "").lower()
    )
    features["HTTPS_token"] = -1 if has_https_token else 1

    # 10. Abnormal_URL (embedded credentials, IP-only host, or unresolvable host)
    hostname_resolvable = False
    dns_error = None
    try:
        socket.getaddrinfo(hostname, None)
        hostname_resolvable = True
    except OSError as exc:
        dns_error = str(exc)

    has_credentials = parsed.username is not None or parsed.password is not None
    features["Abnormal_URL"] = (
        1 if (hostname_resolvable and not has_credentials) else -1
    )

    details = {
        "normalized_url": normalized,
        "hostname": hostname,
        "registered_domain": full_domain,
        "url_length": url_len,
        "subdomain_count": subdomain_count,
        "hostname_resolvable": hostname_resolvable,
        "dns_error": dns_error,
    }
    return features, details


def extract_url_features(url: str) -> dict[str, int]:
    """Extract the 10 URL-based features for the submitted URL."""
    features, _ = extract_url_features_with_details(url)
    return features
