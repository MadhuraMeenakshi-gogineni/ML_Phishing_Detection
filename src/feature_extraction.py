
import re
import socket
import ipaddress
from urllib.parse import urlparse
import tldextract


# -------------------------------------------------
# URL FEATURE EXTRACTION
# -------------------------------------------------

def normalize_url(url):

    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    return url


def extract_url_features(url):

    url = normalize_url(url)
    parsed = urlparse(url)

    hostname = parsed.hostname

    if not hostname:
        raise ValueError("Invalid URL or hostname")

    features = {}

    # 1. IP ADDRESS
    try:
        ipaddress.ip_address(hostname)
        features["having_IP_Address"] = -1

    except ValueError:
        features["having_IP_Address"] = 1

    # 2. URL LENGTH
    if len(url) < 54:
        features["URL_Length"] = 1
    elif len(url) >= 75:
        features["URL_Length"] = -1
    else:
        features["URL_Length"] = 0

    # 3. URL SHORTENING SERVICE
    shortening_services = [
        "bit.ly", "tinyurl.com", "t.co",
        "goo.gl", "ow.ly", "is.gd",
        "buff.ly", "adf.ly"
    ]

    if any(service in hostname.lower()
           for service in shortening_services):
        features["Shortining_Service"] = -1
    else:
        features["Shortining_Service"] = 1

    # 4. AT SYMBOL
    features["having_At_Symbol"] = (
        -1 if "@" in url else 1
    )

    # 5. DOUBLE SLASH REDIRECTING
    # Check for // after the authority section.
    path_position = url.find(
        "//", url.find("://") + 3
    )

    features["double_slash_redirecting"] = (
        -1 if path_position != -1 else 1
    )

    # 6. PREFIX SUFFIX
    extracted = tldextract.extract(url)

    registered_domain = extracted.domain

    features["Prefix_Suffix"] = (
        -1 if "-" in registered_domain else 1
    )

    # 7. SUBDOMAIN
    subdomain_count = (
        len(extracted.subdomain.split("."))
        if extracted.subdomain else 0
    )

    if subdomain_count == 0:
        features["having_Sub_Domain"] = 1
    elif subdomain_count == 1:
        features["having_Sub_Domain"] = 0
    else:
        features["having_Sub_Domain"] = -1

    # 8. PORT
    port_number = parsed.port

    if port_number is not None:
      features["port"] = -1 if port_number not in [80, 443] else 1
    else:
       features["port"] = 1     

    

    # 9. HTTPS TOKEN
    # Detect HTTPS appearing in the registered domain,
    # rather than simply checking the protocol.
    features["HTTPS_token"] = (
        -1 if "https" in registered_domain.lower()
        else 1
    )

    # 10. SSL FINAL STATE
    # Initial approximation only. A real certificate
    # verification will be implemented in the next step.
    features["SSLfinal_State"] = (
        1 if parsed.scheme == "https" else -1
    )

    # 11. ABNORMAL URL
    # Basic hostname validation. This is not a full
    # WHOIS-based abnormal URL check.
    try:
        socket.getaddrinfo(hostname, None)
        features["Abnormal_URL"] = 1

    except socket.gaierror:
        features["Abnormal_URL"] = -1

    return features


# -------------------------------------------------
# TESTING
# -------------------------------------------------

if __name__ == "__main__":

    test_urls = [
        "https://www.google.com",
        "http://192.168.1.1/login",
        "https://example-login-security.com"
    ]

    for test_url in test_urls:

        print("\nURL:", test_url)

        try:
            result = extract_url_features(test_url)

            for feature, value in result.items():
                print(f"{feature}: {value}")

        except Exception as error:
            print("Error:", error)
