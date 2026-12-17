"""Additional offline features shared by RC6 training and inference."""
import re

from src.features.config import FEATURE_NAMES
from src.features.url_extractor import extract_features_from_parsed

EXTRA = ("doc_section", "host_digits", "host_hyphens", "longest_label",
         "suffix_length", "path_digits", "file_page", "longest_segment")
NAMES = (*FEATURE_NAMES, *EXTRA)
DOC = re.compile(r"^(?:docs?|documentation|developer[s]?|manual|help|reference|wiki|api|guides?|learn)$", re.I)


def extended(parsed):
    parts = parsed.path.strip("/").split("/")
    labels = parsed.hostname.split(".")
    return dict(extract_features_from_parsed(parsed),
                doc_section=int(any(DOC.fullmatch(x) for x in [*parsed.subdomain.split("."), *parts[:2]])),
                host_digits=sum(c.isdigit() for c in parsed.hostname),
                host_hyphens=parsed.hostname.count("-"),
                longest_label=max(map(len, labels)),
                suffix_length=len(parsed.suffix),
                path_digits=sum(c.isdigit() for c in parsed.path),
                file_page=int(parsed.path.lower().endswith((".htm", ".html", ".pdf"))),
                longest_segment=max(map(len, parts)))
