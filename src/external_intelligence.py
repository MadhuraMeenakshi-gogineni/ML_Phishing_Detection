
import requests
from urllib.parse import urlparse, urlunparse


# ---------------------------------------------
# CONFIGURATION
# ---------------------------------------------

FEED_URL = (
    "https://raw.githubusercontent.com/"
    "openphish/public_feed/main/feed.txt"
)

TIMEOUT = 30

HEADERS = {
    "User-Agent": "ML-Phishing-Detection-Research/1.0"
}

# Cache feed during one program execution
_phishing_urls = None


# ---------------------------------------------
# 1. NORMALIZE URL
# ---------------------------------------------

def normalize_url(url):

    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Invalid URL scheme")

    if not parsed.hostname:
        raise ValueError("Invalid website URL")

    hostname = parsed.hostname.lower()

    # Remove default ports
    port = parsed.port

    if port == 80 and parsed.scheme == "http":
        port = None

    if port == 443 and parsed.scheme == "https":
        port = None

    netloc = hostname

    if port:
        netloc = f"{hostname}:{port}"

    return urlunparse((
        parsed.scheme.lower(),
        netloc,
        parsed.path or "/",
        "",
        parsed.query,
        ""
    ))


# ---------------------------------------------
# 2. DOWNLOAD PHISHING FEED
# ---------------------------------------------

def download_phishing_feed():

    global _phishing_urls

    if _phishing_urls is not None:
        return _phishing_urls

    try:

        print("Downloading OpenPhish feed...")

        response = requests.get(
            FEED_URL,
            headers=HEADERS,
            timeout=TIMEOUT
        )

        response.raise_for_status()

        urls = set()

        for line in response.text.splitlines():

            line = line.strip()

            if not line:
                continue

            try:
                urls.add(normalize_url(line))

            except (ValueError, TypeError):
                continue

        if not urls:
            print("Feed returned no usable URLs.")
            return None

        _phishing_urls = urls

        print("Feed downloaded successfully.")
        print("Phishing URLs loaded:", len(urls))

        return _phishing_urls

    except requests.exceptions.RequestException as error:

        print("Feed download failed:", error)
        return None


# ---------------------------------------------
# 3. CHECK WEBSITE
# ---------------------------------------------

def extract_statistical_report(url):

    try:

        normalized_url = normalize_url(url)

        phishing_urls = download_phishing_feed()

        if phishing_urls is None:
            return None

        if normalized_url in phishing_urls:

            print("Warning: URL found in phishing feed.")

            return -1

        print("URL not found in current phishing feed.")

        return 1

    except Exception as error:

        print("Threat intelligence error:", error)

        return None


# ---------------------------------------------
# 4. EXTERNAL FEATURE EXTRACTION
# ---------------------------------------------

def extract_external_features(url):

    features = {}

    features["Statistical_report"] = (
        extract_statistical_report(url)
    )

    return features


# ---------------------------------------------
# 5. TESTING
# ---------------------------------------------

if __name__ == "__main__":

    test_urls = [
        "https://www.google.com",
        "https://www.wikipedia.org",
        "https://github.com"
    ]

    for url in test_urls:

        print("\n" + "=" * 55)
        print("WEBSITE:", url)
        print("=" * 55)

        features = extract_external_features(url)

        for feature, value in features.items():

            print(f"{feature}: {value}")

            if value == -1:
                print("Result: Listed as phishing")

            elif value == 1:
                print("Result: Not listed in current feed")

            else:
                print("Result: Unknown or unavailable")
