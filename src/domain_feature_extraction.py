import socket
from datetime import datetime, timezone
from functools import lru_cache
from urllib.parse import urlparse

import dns.resolver
import dns.exception
import tldextract
import whois


DNS_TIMEOUT = 5

extract_domain = tldextract.TLDExtract(suffix_list_urls=())



def get_domain(url):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    hostname = urlparse(url).hostname

    if not hostname:
        raise ValueError("Invalid website URL")

    extracted = tldextract.TLDExtract(
        suffix_list_urls=(),
        include_psl_private_domains=True
    )(hostname)

    if not extracted.domain or not extracted.suffix:
        raise ValueError("Unable to identify registered domain")

    return extracted.domain + "." + extracted.suffix


def get_valid_date(date_value):
    if isinstance(date_value, list):
        valid_dates = [item for item in date_value if isinstance(item, datetime)]
        if not valid_dates:
            return None
        date_value = min(valid_dates)

    if not isinstance(date_value, datetime):
        return None

    if date_value.tzinfo is None:
        date_value = date_value.replace(tzinfo=timezone.utc)

    return date_value.astimezone(timezone.utc)


@lru_cache(maxsize=256)
def _lookup_whois_dates(domain):
    """
    Perform one WHOIS lookup and return both dates.
    Successful lookups are cached in-process to avoid duplicate/referral
    queries for the same domain during repeated app reruns.
    Failed lookups are not cached.
    """
    information = whois.whois(domain)
    creation_date = get_valid_date(
        getattr(information, "creation_date", None)
    )
    expiry_date = get_valid_date(
        getattr(information, "expiration_date", None)
    )
    return creation_date, expiry_date


def extract_registration_length_from_date(expiry_date):
    if expiry_date is None:
        return None

    remaining_days = (
        expiry_date - datetime.now(timezone.utc)
    ).days

    # Preserve the project's existing dataset-style encoding.
    return 1 if remaining_days > 365 else -1


def extract_domain_age_from_date(creation_date):
    if creation_date is None:
        return None

    age_days = (
        datetime.now(timezone.utc) - creation_date
    ).days

    # Preserve the project's existing dataset-style encoding.
    return 1 if age_days > 180 else -1


def extract_registration_length(domain):
    try:
        _, expiry_date = _lookup_whois_dates(domain)
        return extract_registration_length_from_date(expiry_date)
    except Exception as error:
        print("WHOIS registration error:", error)
        return None


def extract_domain_age(domain):
    try:
        creation_date, _ = _lookup_whois_dates(domain)
        return extract_domain_age_from_date(creation_date)
    except Exception as error:
        print("WHOIS age error:", error)
        return None


def extract_dns_record(domain):
    resolver = dns.resolver.Resolver()
    resolver.timeout = DNS_TIMEOUT
    resolver.lifetime = DNS_TIMEOUT

    for record_type in ("A", "AAAA", "NS", "MX"):
        try:
            answers = resolver.resolve(domain, record_type)
            if answers:
                return 1
        except dns.resolver.NXDOMAIN:
            return -1
        except dns.resolver.NoAnswer:
            continue
        except (dns.resolver.NoNameservers, dns.exception.Timeout):
            # Try the operating system resolver as a fallback.
            try:
                socket.getaddrinfo(
                    domain, None, type=socket.SOCK_STREAM
                )
                return 1
            except (socket.gaierror, OSError):
                return None
        except Exception as error:
            print("DNS lookup error:", error)
            return None

    return -1

def extract_domain_features(url):
    domain = get_domain(url)

    print("\nRegistered domain:", domain)

    # One WHOIS request supplies both date-based features.
    try:
        creation_date, expiry_date = _lookup_whois_dates(domain)
    except Exception as error:
        print("WHOIS lookup unavailable:", error)
        creation_date = None
        expiry_date = None

    return {
        "Domain_registeration_length":
            extract_registration_length_from_date(expiry_date),
        "age_of_domain":
            extract_domain_age_from_date(creation_date),
        "DNSRecord": extract_dns_record(domain),
    }

if __name__ == "__main__":
    for test_url in (
        "https://www.google.com",
        "https://www.wikipedia.org",
        "https://github.com",
    ):
        print("\n" + "=" * 55)
        print("WEBSITE:", test_url)
        print("=" * 55)
        try:
            for feature, value in extract_domain_features(test_url).items():
                print(f"{feature}: {value}")
        except Exception as error:
            print("Extraction error:", error)


