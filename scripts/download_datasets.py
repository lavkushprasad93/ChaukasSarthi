"""Download the pinned public datasets into data/raw and verify their checksums.

data/manifest.csv lists every file, and data/manifest_excluded.csv the ones left out and why.
Nothing is redistributed here, because some sources carry licences that differ from this
repository's.
"""

import argparse
import csv
import hashlib
import http.client
import json
import shutil
import sys
import tarfile
import threading
import zipfile
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import IO
from urllib.parse import urljoin, urlsplit

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "data" / "manifest.csv"
SAMPLES = ROOT / "data" / "samples" / "expected_counts.json"
RAW = ROOT / "data" / "raw"

ARCHIVE_SUFFIXES = (".zip", ".tgz", ".tar.gz")
LOG_SUFFIXES = (".evtx", ".json", ".log")
WORKERS = 8
ATTEMPTS = 3
CONNECT_TIMEOUT = 3
READ_TIMEOUT = 60
MAX_REDIRECTS = 5


class _Connection(http.client.HTTPSConnection):
    """Gives up quickly on an unreachable address so the host's next one is tried.

    GitHub resolves to several addresses; when one is blocked, the default wait is over 20 seconds.
    """

    def connect(self) -> None:
        self.timeout = CONNECT_TIMEOUT
        super().connect()
        self.sock.settimeout(READ_TIMEOUT)


_thread = threading.local()


def _connection(host: str) -> _Connection:
    """Reuse one connection per thread and host; there are hundreds of small files."""
    connections = _thread.__dict__.setdefault("connections", {})
    return connections.setdefault(host, _Connection(host))


def _get(url: str, file: IO[bytes]) -> None:
    for _ in range(MAX_REDIRECTS):
        parts = urlsplit(url)
        if parts.scheme != "https":
            raise ValueError("refusing a non-HTTPS URL")
        connection = _connection(parts.netloc)
        try:
            connection.request("GET", parts._replace(scheme="", netloc="").geturl())
            response = connection.getresponse()
            if location := response.getheader("Location"):
                response.read()
                url = urljoin(url, location)
                continue
            if response.status != http.client.OK:
                raise OSError(f"HTTP {response.status}")
            shutil.copyfileobj(response, file)
            return
        except BaseException:
            connection.close()
            raise
    raise OSError("too many redirects")


@dataclass(frozen=True)
class Entry:
    """One downloadable file and the label its logs carry."""

    source: str
    path: str
    url: str
    size: int
    sha256: str
    license: str
    group: str
    label: str
    techniques: str
    label_basis: str

    @property
    def archive_suffix(self) -> str | None:
        return next((s for s in ARCHIVE_SUFFIXES if self.path.endswith(s)), None)

    def download_path(self, raw: Path) -> Path:
        folder = raw / "_archives" if self.archive_suffix else raw
        return folder / self.source / self.path

    def log_path(self, raw: Path) -> Path:
        """The log itself, or the folder its archive is unpacked into."""
        return raw / self.source / self.path.removesuffix(self.archive_suffix or "")


def load_manifest(path: Path = MANIFEST) -> list[Entry]:
    with path.open(encoding="utf-8", newline="") as file:
        return [Entry(**{**row, "size": int(row["size"])}) for row in csv.DictReader(file)]


def is_valid(path: Path, entry: Entry) -> bool:
    if not path.is_file() or path.stat().st_size != entry.size:
        return False
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest() == entry.sha256


def download(entry: Entry, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    partial = target.with_name(target.name + ".part")
    for attempt in range(1, ATTEMPTS + 1):
        try:
            with partial.open("wb") as file:
                _get(entry.url, file)
            break
        except (OSError, http.client.HTTPException):
            if attempt == ATTEMPTS:
                raise
    if not is_valid(partial, entry):
        partial.unlink()
        raise ValueError("checksum mismatch")
    partial.replace(target)


def is_log(name: str) -> bool:
    # macOS adds "__MACOSX/._name" metadata files that share the log's extension.
    return name.lower().endswith(LOG_SUFFIXES) and not name.startswith("__MACOSX/")


def archive_members(path: Path) -> Iterator[tuple[str, int, IO[bytes]]]:
    """Yield the name, size and content of each log in an archive."""
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                if is_log(info.filename):
                    with archive.open(info) as content:
                        yield info.filename, info.file_size, content
        return
    with tarfile.open(path) as tar:
        for member in tar:
            if member.isfile() and is_log(member.name):
                content = tar.extractfile(member)
                if content is not None:
                    with closing(content):
                        yield member.name, member.size, content


def unpack(path: Path, folder: Path) -> None:
    """Extract the logs that are not already in place."""
    count = 0
    for name, size, content in archive_members(path):
        relative = PurePosixPath(name)
        if relative.is_absolute() or ".." in relative.parts or ":" in name or "\\" in name:
            raise ValueError(f"unsafe path in archive: {name}")
        target = folder / relative
        count += 1
        if target.is_file() and target.stat().st_size == size:
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("wb") as file:
            shutil.copyfileobj(content, file)
    if count == 0:
        raise ValueError("archive contains no logs")


def fetch(entry: Entry, raw: Path = RAW) -> str | None:
    """Make one entry available locally. Returns an error message, or None."""
    try:
        target = entry.download_path(raw)
        if not is_valid(target, entry):
            download(entry, target)
        if entry.archive_suffix:
            unpack(target, entry.log_path(raw))
    except (
        OSError,
        http.client.HTTPException,
        ValueError,
        zipfile.BadZipFile,
        tarfile.TarError,
    ) as exc:
        return f"{entry.source}/{entry.path}: {exc}"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", action="store_true", help="only the files the tests use")
    entries = load_manifest()
    if parser.parse_args().samples:
        wanted = json.loads(SAMPLES.read_text(encoding="utf-8")).keys()
        entries = [e for e in entries if any(w.startswith(_prefix(e)) for w in wanted)]

    print(f"Checking {len(entries)} files ({sum(e.size for e in entries) / 1e6:.0f} MB download)")
    with ThreadPoolExecutor(WORKERS) as pool:
        errors = [error for error in pool.map(fetch, entries) if error]
    for error in errors:
        print(f"FAILED {error}", file=sys.stderr)
    print(f"{len(entries) - len(errors)} of {len(entries)} files ready in {RAW}")
    return int(bool(errors))


def _prefix(entry: Entry) -> str:
    relative = entry.log_path(Path()).as_posix()
    return f"{relative}/" if entry.archive_suffix else relative


if __name__ == "__main__":
    raise SystemExit(main())
