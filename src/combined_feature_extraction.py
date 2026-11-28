from src.feature_extraction import extract_url_features, normalize_url
from src.webpage_feature_extraction import extract_webpage_features
from src.domain_feature_extraction import extract_domain_features


# Must match the exact order used by train_model_25.py.
EXPECTED_FEATURES = [
    "having_IP_Address",
    "URL_Length",
    "Shortining_Service",
    "having_At_Symbol",
    "double_slash_redirecting",
    "Prefix_Suffix",
    "having_Sub_Domain",
    "SSLfinal_State",
    "Domain_registeration_length",
    "Favicon",
    "port",
    "HTTPS_token",
    "Request_URL",
    "URL_of_Anchor",
    "Links_in_tags",
    "SFH",
    "Submitting_to_email",
    "Abnormal_URL",
    "Redirect",
    "on_mouseover",
    "RightClick",
    "popUpWidnow",
    "Iframe",
    "age_of_domain",
    "DNSRecord",
]


def extract_all_features(url):
    """Return exactly 25 valid model features in training order."""
    normalized_url = normalize_url(url)

    url_features = extract_url_features(normalized_url)
    webpage_features, final_url, redirect_count = (
        extract_webpage_features(normalized_url)
    )
    domain_features = extract_domain_features(normalized_url)

    for label, feature_dict in (
        ("URL", url_features),
        ("webpage", webpage_features),
        ("domain", domain_features),
    ):
        if not isinstance(feature_dict, dict):
            raise TypeError(
                f"{label} extractor must return a dictionary; "
                f"received {type(feature_dict).__name__}."
            )

    all_features = {}
    for feature_dict in (url_features, webpage_features, domain_features):
        duplicates = set(all_features).intersection(feature_dict)
        if duplicates:
            raise ValueError(
                "Duplicate feature names returned by extractors: "
                + ", ".join(sorted(duplicates))
            )
        all_features.update(feature_dict)

    missing = [name for name in EXPECTED_FEATURES if name not in all_features]
    unexpected = [name for name in all_features if name not in EXPECTED_FEATURES]

    if missing or unexpected:
        raise ValueError(
            "Feature schema mismatch. "
            f"Missing features: {missing}. Unexpected features: {unexpected}."
        )

    ordered_features = {
        name: all_features[name] for name in EXPECTED_FEATURES
    }

        # WHOIS features may be unavailable for shared-hosting domains.
    # Allow only these two missing values to reach the app's
    # sensitivity-analysis fallback.
    whois_features = {
        "Domain_registeration_length",
        "age_of_domain"
    }

    unavailable = [
        name for name, value in ordered_features.items()
        if value is None and name not in whois_features
    ]

    invalid = [
        name for name, value in ordered_features.items()
        if value is not None and value not in (-1, 0, 1)
    ]

    if unavailable or invalid:
        details = []

        if unavailable:
            details.append(
                "Unavailable features: " + ", ".join(unavailable)
            )

        if invalid:
            details.append(
                "Invalid feature values: " + ", ".join(invalid)
            )

        raise RuntimeError(
            "Website analysis could not produce a complete, valid "
            "25-feature input. " + "; ".join(details) +
            ". No prediction was made."
        )

    return ordered_features, final_url, redirect_count


def display_features(features):
    print("\n========== EXTRACTED FEATURES ==========")
    for index, (name, value) in enumerate(features.items(), start=1):
        print(f"{index:02d}. {name}: {value}")
    print("Total model features:", len(features))
    print("========================================")


if __name__ == "__main__":
    for test_url in (
        "https://www.google.com",
        "https://www.wikipedia.org",
        "https://github.com",
    ):
        print(f"\nTesting: {test_url}")
        try:
            values, final_url, redirects = extract_all_features(test_url)
            print("Final URL:", final_url)
            print("Redirect count:", redirects)
            display_features(values)
        except Exception as error:
            print("Feature extraction failed:", error)