"""Freeze offline reference links from Python package descriptions. No URL is fetched."""
import re
from importlib.metadata import distributions
import pandas as pd
from src.features.url_parser import parse_url, URLValidationError
from src.utils.config import CLEAN_DATA_PATH, DATA_DIR

SNAPSHOT = DATA_DIR / "reference-v1.csv"
TRAIN = {"pydata.org", "pypi.org", "shields.io", "codecov.io", "readthedocs.io",
         "pytest.org", "streamlit.io", "numpy.org", "tiangolo.com", "pydantic.dev"}
HOLDOUT = {"github.com", "scipy.org", "scikit-learn.org", "matplotlib.org",
           "attrs.org", "pypa.io", "ietf.org", "wikipedia.org", "palletsprojects.com",
           "json-schema.org", "arxiv.org", "anaconda.org", "pepy.tech", "pre-commit.ci",
           "bestpractices.dev", "scientific-python.org", "doi.org", "theoj.org",
           "mybinder.org", "fury.io", "readthedocs.org", "nature.com"}

def freeze():
    excluded = set(pd.read_csv(CLEAN_DATA_PATH, usecols=["registered_domain"]).registered_domain)
    rows = {}
    for dist in sorted(distributions(path=[".venv/Lib/site-packages"]), key=lambda d: d.name):
        raw = dist.read_text("METADATA") or ""
        for link in re.findall(r'https://[^\s<>"()\[\]\x60|\\]+', raw):
            url = link.rstrip(".,;*'")
            if not url.isascii() or "@" in url or len(url) > 250 or "#" in url:
                continue
            try:
                p = parse_url(url, strict=True)
            except URLValidationError:
                continue
            domain = p.registered_domain
            if domain in excluded or domain not in TRAIN | HOLDOUT or len(p.path) <= 1:
                continue
            rows.setdefault(p.canonical_url, dict(
                url=url, registered_domain=domain, source=f"{dist.name}=={dist.version}",
                split="train" if domain in TRAIN else "holdout", label_quality="presumed_benign"))
    df = pd.DataFrame(rows.values()).sample(frac=1, random_state=42)
    df = df.groupby("registered_domain").head(40).sort_values("url")
    print(df.groupby("split").registered_domain.agg(["size", "nunique"]))
    df.to_csv(SNAPSHOT, index=False, mode="x", lineterminator="\n")

if __name__ == "__main__":
    freeze()
