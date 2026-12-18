"""Download the pinned sample logs into data/raw/samples and verify their checksums.

The files are not committed because some carry licences that differ from this repository's.
M2 extends this script to the full datasets.
"""

import hashlib
import io
import json
import sys
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "data" / "samples" / "manifest.json"
DESTINATION = ROOT / "data" / "raw" / "samples"


def sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def extract(entry: dict[str, Any], download: bytes) -> bytes:
    """Verify a download and return the log file inside it."""
    if sha256(download) != entry["download_sha256"]:
        raise ValueError("download checksum mismatch")
    content = download
    if member := entry.get("zip_member"):
        with zipfile.ZipFile(io.BytesIO(download)) as archive:
            content = archive.read(member)
    if sha256(content) != entry["sha256"]:
        raise ValueError("content checksum mismatch")
    return content


def fetch(entry: dict[str, Any]) -> str:
    target = DESTINATION / entry["file"]
    if target.exists() and sha256(target.read_bytes()) == entry["sha256"]:
        return "already present"
    if not entry["url"].startswith("https://"):
        raise ValueError("refusing a non-HTTPS URL")
    with urllib.request.urlopen(entry["url"], timeout=30) as response:  # noqa: S310 - HTTPS only
        content = extract(entry, response.read())
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)
    return "downloaded"


def main() -> int:
    failed = False
    for entry in json.loads(MANIFEST.read_text(encoding="utf-8")):
        try:
            print(f"{entry['file']}: {fetch(entry)}")
        except (OSError, KeyError, ValueError, zipfile.BadZipFile) as exc:
            print(f"{entry['file']}: FAILED: {exc}", file=sys.stderr)
            failed = True
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
