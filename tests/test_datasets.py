"""Dataset manifest, unpacking and labelling. No network access."""

import hashlib
import io
import re
import tarfile
import zipfile
from dataclasses import replace
from pathlib import Path

import pytest
from build_labels import assign_splits, label_rows
from download_datasets import Entry, fetch, is_valid, load_manifest, unpack

ENTRIES = load_manifest()
PINNED_URL = re.compile(r"https://\S+/([0-9a-f]{40}|releases/download/v[\d.]+)/\S+")


def make_entry(path: str, content: bytes = b"") -> Entry:
    digest = hashlib.sha256(content).hexdigest()
    return Entry(
        "src", path, "http://insecure", len(content), digest, "MIT", "g", "attack", "T1003", "x"
    )


def test_manifest_is_pinned_and_unique() -> None:
    assert len({(e.source, e.path.lower()) for e in ENTRIES}) == len(ENTRIES)
    assert len({e.sha256 for e in ENTRIES}) == len(ENTRIES)
    for entry in ENTRIES:
        assert PINNED_URL.fullmatch(entry.url), entry.url
        assert re.fullmatch(r"[0-9a-f]{64}", entry.sha256)
        assert entry.size > 0


def test_manifest_labels_are_consistent() -> None:
    for entry in ENTRIES:
        techniques = entry.techniques.split(";") if entry.techniques else []
        assert all(re.fullmatch(r"T\d{4}(\.\d{3})?", t) for t in techniques), entry.path
        assert entry.label in {"attack", "benign"}
        if entry.label == "benign":
            assert (techniques, entry.label_basis) == ([], "benign_capture")
        else:
            assert bool(techniques) == (entry.label_basis != "none"), entry.path


def test_no_group_mixes_attack_and_benign() -> None:
    labels: dict[str, set[str]] = {}
    for entry in ENTRIES:
        labels.setdefault(entry.group, set()).add(entry.label)
    assert all(len(found) == 1 for found in labels.values())


def test_unpack_restores_missing_and_truncated_files(tmp_path: Path) -> None:
    archive = tmp_path / "a.zip"
    with zipfile.ZipFile(archive, "w") as file:
        file.writestr("one.json", "{}")
        file.writestr("sub/two.evtx", "data")
        file.writestr("readme.txt", "ignored")
        file.writestr("__MACOSX/._one.json", "ignored")
    out = tmp_path / "out"
    unpack(archive, out)
    assert sorted(p.name for p in out.rglob("*.*")) == ["one.json", "two.evtx"]
    (out / "one.json").unlink()
    (out / "sub/two.evtx").write_text("da")
    unpack(archive, out)
    assert (out / "one.json").read_text() == "{}"
    assert (out / "sub/two.evtx").read_text() == "data"


@pytest.mark.parametrize("name", ["../evil.json", "/evil.json", "C:/evil.json"])
def test_unpack_refuses_paths_outside_the_folder(tmp_path: Path, name: str) -> None:
    archive = tmp_path / "a.tgz"
    with tarfile.open(archive, "w:gz") as file:
        info = tarfile.TarInfo(name)
        info.size = 2
        file.addfile(info, io.BytesIO(b"{}"))
    with pytest.raises(ValueError, match="unsafe path"):
        unpack(archive, tmp_path / "out")
    assert not (tmp_path / "evil.json").exists()


def test_altered_file_is_detected(tmp_path: Path) -> None:
    entry = make_entry("a.json", b"{}")
    target = entry.download_path(tmp_path)
    target.parent.mkdir(parents=True)
    target.write_bytes(b"{}")
    assert is_valid(target, entry)
    assert fetch(entry, tmp_path) is None
    target.write_bytes(b"[]")
    assert not is_valid(target, entry)
    assert "non-HTTPS" in (fetch(entry, tmp_path) or "")


def test_labels_cover_every_log_and_require_all_entries(tmp_path: Path) -> None:
    plain, archive = make_entry("z.json"), make_entry("dir/pack.zip")
    for name in ("z.json", "dir/pack/b.json", "dir/pack/a.json"):
        path = tmp_path / "src" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}")
    rows = label_rows([plain, archive], tmp_path)
    assert [r["file"] for r in rows] == ["src/dir/pack/a.json", "src/dir/pack/b.json", "src/z.json"]
    assert {r["techniques"] for r in rows} == {"T1003"}
    with pytest.raises(FileNotFoundError, match="missing"):
        label_rows([replace(plain, path="gone.json")], tmp_path)


def test_splits_share_out_every_technique() -> None:
    splits = assign_splits(ENTRIES)
    assert splits.keys() == {e.group for e in ENTRIES}
    assert splits == assign_splits(list(reversed(ENTRIES)))
    strata: dict[tuple[str, str], dict[str, set[str]]] = {}
    for entry in ENTRIES:
        if entry.label_basis == "emulation_plan":
            assert splits[entry.group] == "campaign"
            continue
        sides = strata.setdefault((entry.label, entry.techniques), {"dev": set(), "test": set()})
        sides[splits[entry.group]].add(entry.group)
    for stratum, sides in strata.items():
        assert abs(len(sides["dev"]) - len(sides["test"])) <= 1, stratum


def test_a_group_with_two_labels_cannot_be_split() -> None:
    entry = make_entry("a.json")
    # Enough strata that the shared group must land on both sides.
    entries = [replace(entry, techniques=f"T{1000 + i}") for i in range(20)]
    with pytest.raises(ValueError, match="more than one label"):
        assign_splits(entries)
