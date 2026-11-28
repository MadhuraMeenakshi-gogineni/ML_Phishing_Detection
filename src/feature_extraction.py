"""Backwards-compatible re-export wrapper for URL feature extraction."""

from src.url_feature_extraction import (
    extract_url_features,
    extract_url_features_with_details,
)
from src.utils import normalize_url

__all__ = [
    "extract_url_features",
    "extract_url_features_with_details",
    "normalize_url",
]
