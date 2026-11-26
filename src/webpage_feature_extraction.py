
import requests
import socket
import ipaddress
import tldextract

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

    if parsed.port not in (None, 80, 443):
      print("BLOCKED URL:", url)
      print("BLOCKED HOST:", parsed.hostname)
      print("BLOCKED PORT:", parsed.port)

      raise ValueError(
        f"Non-standard port {parsed.port} detected "
        f"for {parsed.hostname}"
    )
    
    hostname = parsed.hostname

    try:
        addresses = socket.getaddrinfo(
            hostname,
            parsed.port or (443 if parsed.scheme == "https" else 80),
            type=socket.SOCK_STREAM
        )

    except socket.gaierror:
        raise ValueError("Unable to resolve website hostname")

    resolved_ips = set()

    for address in addresses:

        ip = ipaddress.ip_address(address[4][0])

        if not ip.is_global:
            raise ValueError(
                "Private or non-public network addresses are blocked"
            )

        resolved_ips.add(str(ip))

    if not resolved_ips:
        raise ValueError("No public IP address found")

    return url


# -------------------------------------------------
# 2. FETCH WEBPAGE SAFELY
# -------------------------------------------------

def fetch_webpage(url):

    session = requests.Session()

    # Avoid automatically following redirects.
    # Each redirect destination is validated separately.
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

            response = session.get(
                current_url,
                headers=HEADERS,
                timeout=TIMEOUT,
                allow_redirects=False,
                stream=True
            )
            print("HTTP Status:", response.status_code)
            print("Redirect Location:", response.headers.get("Location"))

            if response.status_code in [301, 302, 303, 307, 308]:

                location = response.headers.get("Location")
                response.close()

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
                response.close()
                raise ValueError("Website did not return HTML content")

            html_content = bytearray()

            for chunk in response.iter_content(chunk_size=8192):

                html_content.extend(chunk)

                if len(html_content) > MAX_HTML_SIZE:
                    response.close()
                    raise ValueError("Webpage exceeds 1 MB limit")

            response.close()

            html = bytes(html_content).decode(
                response.encoding or "utf-8",
                errors="replace"
            )

            return html, current_url, redirect_count

    finally:
        session.close()


# -------------------------------------------------
# 3. DOMAIN COMPARISON
# -------------------------------------------------

def get_registered_domain(url):

    hostname = urlparse(url).hostname

    if not hostname:
        return ""

    extracted = tldextract.extract(hostname)

    return (
        extracted.domain + "." + extracted.suffix
        if extracted.suffix
        else hostname.lower()
    )


def is_external(resource_url, website_url):

    if not resource_url:
        return False

    absolute_url = urljoin(website_url, resource_url)

    parsed = urlparse(absolute_url)

    if parsed.scheme not in ("http", "https"):
        return False

    return (
        get_registered_domain(absolute_url)
        != get_registered_domain(website_url)
    )


# -------------------------------------------------
# 4. WEBPAGE FEATURE EXTRACTION
# -------------------------------------------------

def extract_webpage_features(url):

    html, final_url, redirect_count = fetch_webpage(url)

    soup = BeautifulSoup(html, "html.parser")

    features = {}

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
    anchors = soup.find_all("a", href=True)

    if anchors:
      external_anchors = sum(
        is_external(anchor.get("href"), final_url)
        for anchor in anchors
    )
      external_anchor_ratio = (
        external_anchors / len(anchors)
    ) * 100
    else:
      external_anchor_ratio = 100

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
