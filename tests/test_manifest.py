from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from sentinelai.manifest import (
    ManifestError,
    Status,
    load_manifest,
    main,
    parse_manifest,
    verify,
)

PAYLOAD = b"flow,label\n1,benign\n"
PAYLOAD_SHA256 = hashlib.sha256(PAYLOAD).hexdigest()


def manifest_text(path: str = "flows.csv", size: int | str = len(PAYLOAD), digest: str = "") -> str:
    return f"""
schema = 1

[dataset]
name = "fixture"
source = "https://example.org/fixture"
terms = "test data"
retrieved = 2026-11-29

[[files]]
path = '{path}'
size = {size}
sha256 = "{digest or PAYLOAD_SHA256}"
"""


@pytest.fixture
def data_root(tmp_path: Path) -> Path:
    root = tmp_path / "data"
    root.mkdir()
    (root / "flows.csv").write_bytes(PAYLOAD)
    return root


def test_parse_valid_manifest() -> None:
    manifest = parse_manifest(manifest_text())
    assert manifest.name == "fixture"
    assert manifest.retrieved.isoformat() == "2026-11-29"
    assert len(manifest.files) == 1
    assert manifest.files[0].sha256 == PAYLOAD_SHA256


def test_uppercase_digest_is_normalised() -> None:
    manifest = parse_manifest(manifest_text(digest=PAYLOAD_SHA256.upper()))
    assert manifest.files[0].sha256 == PAYLOAD_SHA256


@pytest.mark.parametrize(
    "path",
    ["/etc/passwd", "../outside.csv", "a/../../b", "a//b", "./flows.csv", "C:/x.csv", "a\\b", ""],
)
def test_rejects_paths_that_could_escape_root(path: str) -> None:
    with pytest.raises(ManifestError, match="path"):
        parse_manifest(manifest_text(path=path))


@pytest.mark.parametrize("size", ["-1", "true", '"20"'])
def test_rejects_invalid_size(size: str) -> None:
    with pytest.raises(ManifestError, match="size"):
        parse_manifest(manifest_text(size=size))


def test_rejects_malformed_digest() -> None:
    with pytest.raises(ManifestError, match="sha256"):
        parse_manifest(manifest_text(digest="abc123"))


def test_rejects_unknown_schema() -> None:
    with pytest.raises(ManifestError, match="schema"):
        parse_manifest(manifest_text().replace("schema = 1", "schema = 2"))


def test_rejects_datetime_retrieved() -> None:
    text = manifest_text().replace("2026-11-29", "2026-11-29T10:00:00Z")
    with pytest.raises(ManifestError, match="retrieved"):
        parse_manifest(text)


def test_rejects_duplicate_paths() -> None:
    text = manifest_text()
    entry = text[text.index("[[files]]") :]
    with pytest.raises(ManifestError, match="duplicate"):
        parse_manifest(text + entry)


def test_rejects_invalid_toml() -> None:
    with pytest.raises(ManifestError, match="TOML"):
        parse_manifest("schema = ")


def test_verify_ok(data_root: Path) -> None:
    [result] = verify(parse_manifest(manifest_text()), data_root)
    assert result.status is Status.OK


def test_verify_missing(tmp_path: Path) -> None:
    [result] = verify(parse_manifest(manifest_text()), tmp_path)
    assert result.status is Status.MISSING


def test_verify_size_mismatch_skips_hashing(data_root: Path) -> None:
    (data_root / "flows.csv").write_bytes(PAYLOAD[:-1])
    [result] = verify(parse_manifest(manifest_text()), data_root)
    assert result.status is Status.SIZE_MISMATCH


def test_verify_hash_mismatch_same_size(data_root: Path) -> None:
    (data_root / "flows.csv").write_bytes(PAYLOAD.replace(b"1", b"2"))
    [result] = verify(parse_manifest(manifest_text()), data_root)
    assert result.status is Status.HASH_MISMATCH


def test_verify_rejects_symlink_outside_root(tmp_path: Path) -> None:
    outside = tmp_path / "outside.csv"
    outside.write_bytes(PAYLOAD)
    root = tmp_path / "data"
    root.mkdir()
    (root / "flows.csv").symlink_to(outside)
    [result] = verify(parse_manifest(manifest_text()), root)
    assert result.status is Status.MISSING
    assert "outside" in result.detail


def test_cli_exit_codes(data_root: Path, tmp_path: Path) -> None:
    good = tmp_path / "good.toml"
    good.write_text(manifest_text(), encoding="utf-8")
    assert main([str(good), "--root", str(data_root)]) == 0

    bad_hash = tmp_path / "bad.toml"
    bad_hash.write_text(manifest_text(digest="0" * 64), encoding="utf-8")
    assert main([str(bad_hash), "--root", str(data_root)]) == 1

    malformed = tmp_path / "malformed.toml"
    malformed.write_text("schema = 1", encoding="utf-8")
    assert main([str(malformed), "--root", str(data_root)]) == 2


def test_load_manifest_reads_utf8(tmp_path: Path) -> None:
    path = tmp_path / "m.toml"
    path.write_text(manifest_text().replace("test data", "données de test"), encoding="utf-8")
    assert load_manifest(path).terms == "données de test"


def test_rejects_control_characters_in_path() -> None:
    # TOML basic strings decode escapes, so "a\b" in a manifest becomes "a" + backspace.
    text = manifest_text().replace("path = 'flows.csv'", 'path = "a\\b.csv"')
    with pytest.raises(ManifestError, match="control"):
        parse_manifest(text)
