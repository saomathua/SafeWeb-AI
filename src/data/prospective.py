"""Freeze a blind prospective temporal evaluation set collected after RC11.

Never visits or fetches any evaluated target URL. Only reads public threat-intel
feed lists (OpenPhish, Phishing.Database), Tranco top-1M domain rankings, and
official English Wikipedia external-link API metadata, then enforces strict
zero-domain-overlap against every domain in PhiUSIIL, EdgePhish, PhreshPhish
(train + test), and reference-v1.csv.
"""

from __future__ import annotations

import hashlib
import io
import json
import random
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd
import requests

from src.data.phresh import DEST as PHRESH_TEST
from src.data.phresh_train import EXTRA as PHRESH_TRAIN
from src.features.url_parser import URLValidationError, parse_url, validate_url
from src.models.rc6 import CACHE as EXTENDED_CACHE, SNAPSHOT as REFERENCE_SNAPSHOT
from src.utils.config import DATA_DIR

SNAPSHOT: Path = DATA_DIR / "prospective-2026-12.csv"
AUDIT_PATH: Path = DATA_DIR / "prospective-2026-12.json"

OPENPHISH_URL = "https://openphish.com/feed.txt"
PHISHING_DB_URL = (
    "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/"
    "master/phishing-links-ACTIVE.txt"
)
TRANCO_ZIP_URL = "https://tranco-list.eu/top-1m.csv.zip"
WIKIPEDIA_API_URL = "https://en.wikipedia.org/w/api.php"

USER_AGENT = "SafeWeb-AI-Research/1.1 (academic phishing URL evaluation)"

# Exclude archive mirrors, link shorteners, and Wikimedia self-links from deep benign sample
EXCLUDED_WIKI_DOMAINS: frozenset[str] = frozenset(
    {
        "archive.org",
        "archive.is",
        "archive.today",
        "archive.ph",
        "archive.md",
        "archive.vn",
        "webcitation.org",
        "perma.cc",
        "ghostarchive.org",
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "youtu.be",
        "wikipedia.org",
        "wikimedia.org",
        "wikidata.org",
        "wiktionary.org",
        "wikisource.org",
        "wikiquote.org",
        "wikibooks.org",
        "wikinews.org",
        "mediawiki.org",
        "toolforge.org",
        "wmflabs.org",
        "doi.org",
        "worldcat.org",
        "viaf.org",
        "id.loc.gov",
        "d-nb.info",
        "bnf.fr",
        "handle.net",
        "orcid.org",
        "geohack.toolforge.org",
    }
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_known_domains() -> set[str]:
    """Collect every registered domain present in any prior SafeWeb AI dataset."""
    known: set[str] = set()
    for path in (EXTENDED_CACHE, PHRESH_TRAIN, REFERENCE_SNAPSHOT):
        known.update(
            pd.read_csv(path, usecols=["registered_domain"])["registered_domain"]
            .dropna()
            .astype(str)
        )
    phresh_test_urls = pd.read_csv(PHRESH_TEST, usecols=["url"], keep_default_na=False)["url"]
    for raw_url in phresh_test_urls:
        try:
            parsed = parse_url(raw_url, strict=False)
            if parsed.registered_domain:
                known.add(parsed.registered_domain)
        except ValueError:
            continue
    return known


def _collect_phishing(
    session: requests.Session,
    known_domains: set[str],
    target: int = 400,
    seed: int = 42,
) -> tuple[list[dict[str, Any]], set[str], dict[str, int]]:
    stats: dict[str, int] = {
        "openphish_raw": 0,
        "openphish_kept": 0,
        "phishing_db_raw": 0,
        "phishing_db_eligible": 0,
        "phishing_overlap_removed": 0,
        "phishing_invalid_removed": 0,
    }
    all_phish_domains: set[str] = set()
    selected: list[dict[str, Any]] = []
    used_domains: set[str] = set()

    # 1. OpenPhish live community feed (highest freshness/curation priority)
    resp = session.get(OPENPHISH_URL, timeout=30)
    resp.raise_for_status()
    op_lines = [ln.strip() for ln in resp.text.splitlines() if ln.strip()]
    stats["openphish_raw"] = len(op_lines)
    for raw in op_lines:
        try:
            cleaned = validate_url(raw)
            parsed = parse_url(cleaned, strict=True)
        except URLValidationError:
            stats["phishing_invalid_removed"] += 1
            continue
        dom = parsed.registered_domain
        all_phish_domains.add(dom)
        if dom in known_domains:
            stats["phishing_overlap_removed"] += 1
            continue
        if dom in used_domains or len(selected) >= target:
            continue
        used_domains.add(dom)
        selected.append(
            {
                "url": cleaned,
                "canonical_url": parsed.canonical_url,
                "registered_domain": dom,
                "is_phishing": 1,
                "source": "openphish_community_feed",
                "slice": "phishing_https" if parsed.explicit_scheme == "https" else "phishing_http",
                "label_quality": "public_phishing_feed",
            }
        )
    stats["openphish_kept"] = len(selected)

    # 2. Phishing.Database active links feed to fill up to target
    resp_db = session.get(PHISHING_DB_URL, timeout=60)
    resp_db.raise_for_status()
    db_lines = [ln.strip() for ln in resp_db.text.splitlines() if ln.strip() and not ln.startswith("#")]
    stats["phishing_db_raw"] = len(db_lines)

    pool_by_domain: dict[str, dict[str, Any]] = {}
    for raw in db_lines:
        try:
            cleaned = validate_url(raw)
            parsed = parse_url(cleaned, strict=True)
        except URLValidationError:
            stats["phishing_invalid_removed"] += 1
            continue
        dom = parsed.registered_domain
        all_phish_domains.add(dom)
        if dom in known_domains:
            stats["phishing_overlap_removed"] += 1
            continue
        if dom in used_domains or dom in pool_by_domain:
            continue
        pool_by_domain[dom] = {
            "url": cleaned,
            "canonical_url": parsed.canonical_url,
            "registered_domain": dom,
            "is_phishing": 1,
            "source": "phishing_database_active",
            "slice": "phishing_https" if parsed.explicit_scheme == "https" else "phishing_http",
            "label_quality": "public_phishing_feed",
        }
    stats["phishing_db_eligible"] = len(pool_by_domain)

    need = target - len(selected)
    if need > 0:
        rng = random.Random(seed)
        keys = sorted(pool_by_domain)
        rng.shuffle(keys)
        for dom in keys[:need]:
            selected.append(pool_by_domain[dom])
            used_domains.add(dom)

    return selected, all_phish_domains, stats


def _collect_benign_root(
    session: requests.Session,
    blocked: set[str],
    target: int = 200,
    seed: int = 42,
) -> tuple[list[dict[str, Any]], set[str], dict[str, int]]:
    resp = session.get(TRANCO_ZIP_URL, timeout=60)
    resp.raise_for_status()
    with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
        csv_name = zf.namelist()[0]
        raw_text = zf.read(csv_name).decode("utf-8", errors="ignore")

    candidates: dict[str, dict[str, Any]] = {}
    scanned = 0
    for line in raw_text.splitlines()[:100_000]:
        parts = line.strip().split(",")
        if len(parts) < 2:
            continue
        scanned += 1
        host = parts[1].strip().lower()
        url = f"https://{host}"
        try:
            cleaned = validate_url(url)
            parsed = parse_url(cleaned, strict=True)
        except URLValidationError:
            continue
        dom = parsed.registered_domain
        if not dom or parsed.has_ip_address or dom in blocked or dom in candidates:
            continue
        # Only keep clean apex domains matching their registered domain
        if parsed.hostname != dom:
            continue
        candidates[dom] = {
            "url": cleaned,
            "canonical_url": parsed.canonical_url,
            "registered_domain": dom,
            "is_phishing": 0,
            "source": "tranco_top100k",
            "slice": "benign_root_https",
            "label_quality": "presumed_benign",
        }

    rng = random.Random(seed)
    keys = sorted(candidates)
    rng.shuffle(keys)
    picked = [candidates[dom] for dom in keys[:target]]
    used = {row["registered_domain"] for row in picked}
    return picked, used, {"tranco_top100k_scanned": scanned, "tranco_eligible": len(candidates)}


def _collect_benign_deep(
    session: requests.Session,
    blocked: set[str],
    target: int = 200,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    picked: list[dict[str, Any]] = []
    used: set[str] = set()
    api_calls = 0
    raw_links = 0

    for _ in range(40):
        if len(picked) >= target:
            break
        api_calls += 1
        resp = session.get(
            WIKIPEDIA_API_URL,
            params={
                "action": "query",
                "generator": "random",
                "grnnamespace": 0,
                "grnlimit": 50,
                "prop": "extlinks",
                "ellimit": 500,
                "format": "json",
            },
            timeout=25,
        )
        resp.raise_for_status()
        pages = resp.json().get("query", {}).get("pages", {})
        for page in pages.values():
            for link in page.get("extlinks", []):
                url = link.get("*", "") if isinstance(link, dict) else ""
                raw_links += 1
                if not url.startswith("https://") or len(url) > 250 or "@" in url:
                    continue
                try:
                    cleaned = validate_url(url)
                    parsed = parse_url(cleaned, strict=True)
                except URLValidationError:
                    continue
                dom = parsed.registered_domain
                if (
                    not dom
                    or parsed.has_ip_address
                    or len(parsed.path) <= 1
                    or dom in blocked
                    or dom in EXCLUDED_WIKI_DOMAINS
                    or dom in used
                ):
                    continue
                used.add(dom)
                picked.append(
                    {
                        "url": cleaned,
                        "canonical_url": parsed.canonical_url,
                        "registered_domain": dom,
                        "is_phishing": 0,
                        "source": "wikipedia_external_refs",
                        "slice": "benign_deep_https",
                        "label_quality": "presumed_benign",
                    }
                )
                if len(picked) >= target:
                    break
            if len(picked) >= target:
                break

    return picked, {"wiki_api_calls": api_calls, "wiki_raw_links": raw_links}


def freeze(
    n_phishing: int = 400,
    n_benign_root: int = 200,
    n_benign_deep: int = 200,
    seed: int = 42,
) -> dict[str, Any]:
    if SNAPSHOT.exists():
        raise FileExistsError(f"Frozen snapshot already exists: {SNAPSHOT}")

    print("Loading all known SafeWeb AI domains (PhiUSIIL + EdgePhish + PhreshPhish + Reference)...", flush=True)
    known = load_known_domains()
    print(f"Known blocked domains: {len(known):,}", flush=True)

    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})

    print("Collecting active phishing URLs (OpenPhish + Phishing.Database)...", flush=True)
    phish_rows, all_phish_domains, phish_stats = _collect_phishing(
        session, known, target=n_phishing, seed=seed
    )
    print(f"Phishing collected: {len(phish_rows)} ({phish_stats})", flush=True)

    blocked_for_benign = known | all_phish_domains
    print("Collecting unseen benign root HTTPS domains (Tranco top 100k)...", flush=True)
    root_rows, root_domains, root_stats = _collect_benign_root(
        session, blocked_for_benign, target=n_benign_root, seed=seed
    )
    print(f"Benign root collected: {len(root_rows)} ({root_stats})", flush=True)

    print("Collecting unseen benign deep-path HTTPS URLs (Wikipedia external refs)...", flush=True)
    deep_rows, deep_stats = _collect_benign_deep(
        session, blocked_for_benign | root_domains, target=n_benign_deep
    )
    print(f"Benign deep collected: {len(deep_rows)} ({deep_stats})", flush=True)

    all_rows = phish_rows + root_rows + deep_rows
    df = pd.DataFrame(all_rows)
    if len(df) != n_phishing + n_benign_root + n_benign_deep:
        raise ValueError(f"Incomplete snapshot: got {len(df)} rows")
    if df["registered_domain"].nunique() != len(df):
        raise ValueError("Duplicate registered_domain detected in prospective snapshot")
    if set(df["registered_domain"]) & known:
        raise ValueError("Domain overlap with prior training/validation/test sets detected")

    df = df.sort_values(["is_phishing", "slice", "registered_domain"]).reset_index(drop=True)
    df.to_csv(SNAPSHOT, index=False, mode="x", lineterminator="\n", encoding="utf-8")

    audit = {
        "collected_at_utc": datetime.now(timezone.utc).isoformat(),
        "snapshot_file": str(SNAPSHOT.relative_to(DATA_DIR.parent)).replace("\\", "/"),
        "snapshot_sha256": sha256_file(SNAPSHOT),
        "known_blocked_domains": len(known),
        "domain_overlap_with_prior_sets": 0,
        "total_rows": int(len(df)),
        "unique_registered_domains": int(df["registered_domain"].nunique()),
        "class_counts": {
            "benign": int((df["is_phishing"] == 0).sum()),
            "phishing": int((df["is_phishing"] == 1).sum()),
        },
        "slice_counts": {str(k): int(v) for k, v in df["slice"].value_counts().items()},
        "source_counts": {str(k): int(v) for k, v in df["source"].value_counts().items()},
        "collection_stats": {**phish_stats, **root_stats, **deep_stats},
        "seed": seed,
        "note": (
            "Collected strictly after RC11 model freeze (2026-12-13). Zero overlap with any "
            "registered domain in PhiUSIIL, EdgePhish, PhreshPhish (train/test), or reference-v1.csv. "
            "Benign URLs are proxy-benign (Tranco top-100k + Wikipedia citations); phishing URLs come "
            "from live public community feeds (OpenPhish + Phishing.Database)."
        ),
    }
    AUDIT_PATH.write_text(json.dumps(audit, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(audit, indent=2))
    return audit


if __name__ == "__main__":
    freeze()
