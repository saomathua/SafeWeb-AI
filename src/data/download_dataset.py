"""Reproducible downloader for the official PhiUSIIL Phishing URL Dataset (UCI ID 967).

Preserves the raw dataset untouched in data/raw/ and records SHA-256 checksum
and official UCI metadata.
"""

from __future__ import annotations

import hashlib
import json
import urllib.request
from pathlib import Path
from typing import Any

from src.utils.config import (
    DATA_RAW_DIR,
    RAW_DATASET_PATH,
    UCI_DATA_CSV_URL,
    UCI_METADATA_PATH,
    UCI_METADATA_URL,
)


def compute_sha256(file_path: Path) -> str:
    """Compute SHA-256 hex digest of a local file."""
    hasher = hashlib.sha256()
    with file_path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 256), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def download_phiusiil(force: bool = False) -> dict[str, Any]:
    """Download official UCI metadata and PhiUSIIL raw CSV into data/raw/."""
    DATA_RAW_DIR.mkdir(parents=True, exist_ok=True)
    headers = {"User-Agent": "SafeWebAI-Research/1.0"}

    if force or not UCI_METADATA_PATH.exists():
        req = urllib.request.Request(UCI_METADATA_URL, headers=headers)
        with urllib.request.urlopen(req, timeout=30) as resp:
            UCI_METADATA_PATH.write_bytes(resp.read())

    if force or not RAW_DATASET_PATH.exists():
        req = urllib.request.Request(UCI_DATA_CSV_URL, headers=headers)
        with urllib.request.urlopen(req, timeout=300) as resp, RAW_DATASET_PATH.open("wb") as out:
            while True:
                chunk = resp.read(1024 * 256)
                if not chunk:
                    break
                out.write(chunk)

    checksum = compute_sha256(RAW_DATASET_PATH)
    size_bytes = RAW_DATASET_PATH.stat().st_size

    meta = json.loads(UCI_METADATA_PATH.read_text(encoding="utf-8"))
    info = {
        "dataset_name": meta.get("data", {}).get("name"),
        "uci_id": meta.get("data", {}).get("uci_id"),
        "source_url": UCI_DATA_CSV_URL,
        "file_path": str(RAW_DATASET_PATH),
        "size_bytes": size_bytes,
        "sha256": checksum,
    }
    return info


if __name__ == "__main__":
    result = download_phiusiil(force=False)
    print(json.dumps(result, indent=2))
