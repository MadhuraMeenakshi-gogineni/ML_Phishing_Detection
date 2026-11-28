import requests
import socket
import ipaddress
import tldextract
import ssl
from datetime import datetime, timezone
from requests.exceptions import SSLError, ConnectionError, Timeout, RequestException

from bs4 import BeautifulSoup
from urllib.parse import urlparse, urljoin


# -------------------------------------------------
# CONFIGURATION
# -------------------------------------------------

TIMEOUT = 15
MAX_REDIRECTS = 5
MAX_HTML_SIZE = 1_000_000  # 1 MB

HEADERS = {
    "User-Agent": "PhishingDetectionResearch/1.0"
}


# -------------------------------------------------
# 1. URL AND NETWORK SECURITY
# -------------------------------------------------

def validate_public_url(url):

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are allowed")

    if not parsed.hostname:
        raise ValueError("Invalid hostname")

    if parsed.username or parsed.password:
        raise ValueError("URLs containing credentials are not allowed")

    hostname = parsed.hostname

    # Resolve first so private gateway redirects are identified before
    # the non-standard-port check (e.g. 172.16.x.x:8090).
    try:
        addresses = socket.getaddrinfo(
            hostname,
            parsed.port or (443 if parsed.scheme == "https" else 80),
            type=socket.SOCK_STREAM
        )
    except socket.gaierror:
        raise ValueError(
            f"Unable to resolve website hostname: {hostname}"
        )

    resolved_ips = set()
    for address in addresses:
        ip = ipaddress.ip_address(address[4][0])
        if not ip.is_global:
            raise ValueError(
                "Private or non-public network destination blocked "
                f"({hostname} -> {ip}). This may be a network security "
                "gateway intercepting the request, or an unsafe redirect. "
                "No website prediction was made."
            )
        resolved_ips.add(str(ip))

    if not resolved_ips:
        raise ValueError("No public IP address found")

    if parsed.port not in (None, 80, 443):
        raise ValueError(
            f"Non-standard port {parsed.port} blocked for {hostname}. "
            "If this followed a redirect, your network may have intercepted "
            "the request. No website prediction was made."
        )

    return url


# -------------------------------------------------
# 2. FETCH WEBPAGE SAFELY
# -------------------------------------------------


def fetch_webpage(url):

    session = requests.Session()
    session.trust_env = False

    current_url = url
    redirect_count = 0

    try:
        while True:
            parsed = urlparse(current_url)

            print("Checking URL:", current_url)
            print("Detected port:", parsed.port)
            print("Scheme:", parsed.scheme)

            validate_public_url(current_url)

            try:
                response = session.get(
                    current_url,
                    headers=HEADERS,
                    timeout=TIMEOUT,
                    allow_redirects=False,
                    stream=True,
                    verify=True
                )

            except SSLError as e:
                raise ValueError(
                    "SSL certificate verification failed. "
                    "The website cannot be safely analysed."
                ) from e

            except Timeout as e:
                raise ValueError(
                    "Website connection timed out."
                ) from e

            except ConnectionError as e:
                raise ValueError(
                    "Unable to connect to the website. "
                    "Check DNS or network connectivity."
                ) from e

            except RequestException as e:
                raise ValueError(
                    "Website request failed."
                ) from e

            try:
                print("HTTP Status:", response.status_code)
                print(
                    "Redirect Location:",
                    response.headers.get("Location")
                )

                if response.status_code in [301, 302, 303, 307, 308]:

                    location = response.headers.get("Location")

                    if not location:
                        raise ValueError("Redirect location missing")

                    if redirect_count >= MAX_REDIRECTS:
                        raise ValueError("Too many redirects")

                    current_url = urljoin(current_url, location)
                    redirect_count += 1
                    continue

                response.raise_for_status()

                content_type = response.headers.get(
                    "Content-Type", ""
                ).lower()

                if "text/html" not in content_type:
                    raise ValueError(
                        "Website did not return HTML content"
                    )

                html_content = bytearray()

                for chunk in response.iter_content(chunk_size=8192):
                    html_content.extend(chunk)

                    if len(html_content) > MAX_HTML_SIZE:
                        raise ValueError(
                            "Webpage exceeds 1 MB limit"
                        )

                html = bytes(html_content).decode(
                    response.encoding or "utf-8",
                    errors="replace"
                )

                return html, current_url, redirect_count

            finally:
                response.close()

    finally:
        session.close()


# -------------------------------------------------
# 3. DOMAIN COMPARISON
# -------------------------------------------------


def get_registered_domain(url):
    hostname = urlparse(url).hostname

    if not hostname:
        return ""

    extracted = tldextract.TLDExtract(
        suffix_list_urls=(),
        include_psl_private_domains=True
    )(hostname)

    if extracted.domain and extracted.suffix:
        return f"{extracted.domain}.{extracted.suffix}".lower()

    return hostname.lower()


def is_external(resource_url, website_url):
    if not resource_url:
        return False

    absolute_url = urljoin(website_url, resource_url)
    parsed = urlparse(absolute_url)

    if parsed.scheme.lower() not in ("http", "https"):
        return False

    resource_domain = get_registered_domain(absolute_url)
    website_domain = get_registered_domain(website_url)

    if not resource_domain or not website_domain:
        return False

    return resource_domain != website_domain



# -------------------------------------------------


def extract_ssl_final_state(url):
    """
    UCI-style SSL feature encoding:
      1  = HTTPS, trusted certificate, age >= 365 days
      0  = HTTPS, trusted certificate, age < 365 days
     -1  = HTTP or invalid/untrusted certificate
    """
    parsed = urlparse(url)

    if parsed.scheme.lower() != "https":
        return -1

    hostname = parsed.hostname
    if not hostname:
        return -1

    port = parsed.port or 443
    context = ssl.create_default_context()

    try:
        with socket.create_connection(
            (hostname, port), timeout=TIMEOUT
        ) as raw:
            with context.wrap_socket(
                raw, server_hostname=hostname
            ) as tls:

                cert = tls.getpeercert()
                not_before = cert.get("notBefore")

                if not not_before:
                    return None

                cert_start = datetime.fromtimestamp(
                    ssl.cert_time_to_seconds(not_before),
                    tz=timezone.utc
                )

                age_days = (
                    datetime.now(timezone.utc) - cert_start
                ).days

                if age_days >= 365:
                    return 1

                return 0

    except ssl.SSLCertVerificationError:
        return -1

    except (socket.timeout, TimeoutError, OSError):
        return None



# 4. WEBPAGE FEATURE EXTRACTION
# -------------------------------------------------

def extract_webpage_features(url):

    html, final_url, redirect_count = fetch_webpage(url)

    soup = BeautifulSoup(html, "html.parser")

    features = {}

    # 0. SSL FINAL STATE
    features["SSLfinal_State"] = extract_ssl_final_state(final_url)
    if features["SSLfinal_State"] is None:
        raise ValueError(
            "SSLfinal_State could not be checked because the TLS connection "
            "was unavailable. No prediction was made."
        )

    # 1. FAVICON

    favicon_tags = soup.find_all(
        "link",
        rel=lambda value: value and "icon" in str(value).lower()
    )

    external_favicon = any(
        is_external(tag.get("href"), final_url)
        for tag in favicon_tags
    )

    features["Favicon"] = (
        -1 if external_favicon else 1
    )

    # 2. REQUEST URL
    # Check images, audio and video resources.
     
# REQUEST URL
    resources = []

    for tag in soup.find_all(["img", "audio", "video", "source"]):
      resource = tag.get("src")
      if resource:
        resources.append(resource)

    if resources:
      external_resources = sum(
        is_external(resource, final_url)
        for resource in resources
    )
      external_ratio = (
        external_resources / len(resources)
    )   * 100
    else:
      external_ratio = 0

    if external_ratio < 22:
      features["Request_URL"] = 1
    elif external_ratio <= 61:
     features["Request_URL"] = 0
    else:
      features["Request_URL"] = -1


# URL OF ANCHOR
    
    # URL OF ANCHOR
    # Count only HTTP/HTTPS anchors pointing to a different
    # registered domain. Ignore fragments and non-web protocols.

    anchors = soup.find_all("a", href=True)
    usable_anchors = []

    for anchor in anchors:
        href = (anchor.get("href") or "").strip()

        if not href:
            continue

        absolute_url = urljoin(final_url, href)
        parsed_anchor = urlparse(absolute_url)

        if parsed_anchor.scheme.lower() not in ("http", "https"):
            continue

        usable_anchors.append(href)

    if not usable_anchors:
        features["URL_of_Anchor"] = 0
    else:
        external_anchors = sum(
            1 for href in usable_anchors
            if is_external(href, final_url)
        )

        external_anchor_ratio = (
            external_anchors / len(usable_anchors)
        ) * 100

        if external_anchor_ratio < 31:
            features["URL_of_Anchor"] = 1
        elif external_anchor_ratio <= 67:
            features["URL_of_Anchor"] = 0
        else:
            features["URL_of_Anchor"] = -1

    


    # 4. LINKS IN TAGS
    # Examine links in meta, script and link tags.

    tags = soup.find_all(["meta", "script", "link"])

    tag_urls = []

    for tag in tags:

        resource = tag.get("href") or tag.get("src")

        if resource:
            tag_urls.append(resource)

    if tag_urls:

        external_tag_links = sum(
            is_external(resource, final_url)
            for resource in tag_urls
        )

        external_tag_ratio = (
            external_tag_links / len(tag_urls)
        ) * 100

    else:
        external_tag_ratio = 0

    if external_tag_ratio < 17:
        features["Links_in_tags"] = 1
    elif external_tag_ratio <= 81:
        features["Links_in_tags"] = 0
    else:
        features["Links_in_tags"] = -1

    # 5. SFH (SERVER FORM HANDLER)

    forms = soup.find_all("form")

    if not forms:
        features["SFH"] = 1

    else:

        form_actions = [
            form.get("action", "").strip()
            for form in forms
        ]

        suspicious_form = False
        external_form = False

        for action in form_actions:

            if action.lower() in ("", "about:blank"):
                suspicious_form = True
                continue

            if is_external(action, final_url):
                external_form = True

        if suspicious_form:
            features["SFH"] = -1
        elif external_form:
            features["SFH"] = 0
        else:
            features["SFH"] = 1

    # 6. SUBMITTING TO EMAIL

    email_submission = False

    for form in forms:

        action = form.get("action", "").lower()

        if action.startswith("mailto:"):
            email_submission = True

        if "mailto:" in str(form).lower():
            email_submission = True

    features["Submitting_to_email"] = (
        -1 if email_submission else 1
    )

    # 7. REDIRECT

    if redirect_count == 0:
        features["Redirect"] = 1
    elif redirect_count <= 3:
        features["Redirect"] = 0
    else:
        features["Redirect"] = -1

    # 8. ON MOUSEOVER

    mouseover_found = False

    for tag in soup.find_all():

        event = tag.get("onmouseover", "")

        if "window.status" in event.lower():
            mouseover_found = True
            break

    features["on_mouseover"] = (
        -1 if mouseover_found else 1
    )

    # 9. RIGHT CLICK

    page_script = " ".join(
        script.get_text()
        for script in soup.find_all("script")
    ).lower()

    right_click_disabled = (
        "contextmenu" in page_script
        and (
            "preventdefault" in page_script
            or "return false" in page_script
        )
    )

    features["RightClick"] = (
        -1 if right_click_disabled else 1
    )

    # 10. POPUP WINDOW

    popup_found = (
        "window.open" in page_script
    )

    features["popUpWidnow"] = (
        -1 if popup_found else 1
    )

    # 11. IFRAME

    iframe_found = False

    for iframe in soup.find_all("iframe"):

        style = iframe.get("style", "").lower()

        hidden = (
            "display:none" in style.replace(" ", "")
            or "visibility:hidden" in style.replace(" ", "")
            or iframe.get("width") == "0"
            or iframe.get("height") == "0"
        )

        if hidden:
            iframe_found = True
            break

    features["Iframe"] = (
        -1 if iframe_found else 1
    )

    return features, final_url, redirect_count


# -------------------------------------------------
# 5. TESTING
# -------------------------------------------------

if __name__ == "__main__":

    test_urls = [
        "https://www.google.com",
        "https://www.wikipedia.org",
        "https://www.github.com"
    ]

    for url in test_urls:

        print("\n" + "=" * 55)
        print("WEBSITE:", url)
        print("=" * 55)

        try:

            features, final_url, redirects = (
                extract_webpage_features(url)
            )

            print("Final URL:", final_url)
            print("Redirect count:", redirects)

            for feature, value in features.items():
                print(f"{feature}: {value}")

        except Exception as error:

            print("Extraction error:", error)