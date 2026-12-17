"""Dataset manifests: provenance records and checksum verification for downloaded files.

A manifest is a TOML file:

    schema = 1

    [dataset]
    name = "example"
    source = "https://example.org/dataset"
    terms = "Research use with citation."
    retrieved = 2026-12-01

    [[files]]
    path = "flows/day1.csv"
    size = 1048576
    sha256 = "<64 hexadecimal characters>"

File paths are relative to a data root chosen at verification time. Manifests are committed to
the repository; the files they describe are not.
"""

from __future__ import annotations

import argparse
import datetime as dt
import enum
import hashlib
import re
import sys
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

SCHEMA_VERSION = 1
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_CHUNK_SIZE = 1 << 20


class ManifestError(ValueError):
    """The manifest file is malformed or violates a constraint."""


@dataclass(frozen=True, slots=True)
class FileEntry:
    path: PurePosixPath
    size: int
    sha256: str


@dataclass(frozen=True, slots=True)
class Manifest:
    name: str
    source: str
    terms: str
    retrieved: dt.date
    files: tuple[FileEntry, ...]
    download: str | None = None


class Status(enum.Enum):
    OK = "ok"
    MISSING = "missing"
    SIZE_MISMATCH = "size-mismatch"
    HASH_MISMATCH = "hash-mismatch"


@dataclass(frozen=True, slots=True)
class FileResult:
    entry: FileEntry
    status: Status
    detail: str = ""


def _require(table: dict[str, Any], key: str, kind: type, where: str) -> Any:
    if key not in table:
        raise ManifestError(f"{where}: missing '{key}'")
    value = table[key]
    # bool is a subclass of int; a size of `true` must not pass as 1.
    if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
        raise ManifestError(f"{where}: '{key}' must be {kind.__name__}")
    return value


def _parse_path(raw: str, where: str) -> PurePosixPath:
    # Manifests come from the repository, but a path that escapes the data root would let a
    # crafted manifest read or report on arbitrary files, so the check is strict.
    path = PurePosixPath(raw)
    if not raw or path.is_absolute() or "\\" in raw or ":" in raw:
        raise ManifestError(f"{where}: path must be relative POSIX form: {raw!r}")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in raw):
        raise ManifestError(f"{where}: path contains control characters: {raw!r}")
    if any(part in ("", ".", "..") for part in raw.split("/")):
        raise ManifestError(f"{where}: path must not contain '.', '..' or empty parts: {raw!r}")
    return path


def parse_manifest(text: str) -> Manifest:
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ManifestError(f"invalid TOML: {exc}") from exc

    schema = _require(doc, "schema", int, "manifest")
    if schema != SCHEMA_VERSION:
        raise ManifestError(f"unsupported manifest schema {schema}; expected {SCHEMA_VERSION}")

    dataset = _require(doc, "dataset", dict, "manifest")
    retrieved = _require(dataset, "retrieved", dt.date, "dataset")
    if isinstance(retrieved, dt.datetime):
        raise ManifestError("dataset: 'retrieved' must be a date without time")

    raw_files = _require(doc, "files", list, "manifest")
    if not raw_files:
        raise ManifestError("manifest: 'files' is empty")

    files: list[FileEntry] = []
    seen: set[PurePosixPath] = set()
    for index, item in enumerate(raw_files):
        where = f"files[{index}]"
        if not isinstance(item, dict):
            raise ManifestError(f"{where}: must be a table")
        path = _parse_path(_require(item, "path", str, where), where)
        if path in seen:
            raise ManifestError(f"{where}: duplicate path {path}")
        seen.add(path)
        size = _require(item, "size", int, where)
        if size < 0:
            raise ManifestError(f"{where}: size must be non-negative")
        digest = _require(item, "sha256", str, where).lower()
        if not _SHA256_RE.fullmatch(digest):
            raise ManifestError(f"{where}: sha256 must be 64 hexadecimal characters")
        files.append(FileEntry(path=path, size=size, sha256=digest))

    download = dataset.get("download")
    if download is not None and (
        not isinstance(download, str) or not download.startswith("https://")
    ):
        raise ManifestError("dataset: 'download' must be an https:// URL")

    return Manifest(
        download=download,
        name=_require(dataset, "name", str, "dataset"),
        source=_require(dataset, "source", str, "dataset"),
        terms=_require(dataset, "terms", str, "dataset"),
        retrieved=retrieved,
        files=tuple(files),
    )


def load_manifest(path: Path) -> Manifest:
    return parse_manifest(path.read_text(encoding="utf-8"))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def verify_file(entry: FileEntry, root: Path) -> FileResult:
    resolved_root = root.resolve()
    target = (resolved_root / entry.path).resolve()
    if not target.is_relative_to(resolved_root):
        # Reached only through a symlink under the root that points outside it.
        return FileResult(entry, Status.MISSING, "resolves outside the data root")
    if not target.is_file():
        return FileResult(entry, Status.MISSING)

    # The size check is cheap and catches truncated downloads before hashing gigabytes.
    size = target.stat().st_size
    if size != entry.size:
        return FileResult(entry, Status.SIZE_MISMATCH, f"expected {entry.size}, found {size}")

    actual = sha256_file(target)
    if actual != entry.sha256:
        return FileResult(entry, Status.HASH_MISMATCH, f"found {actual}")
    return FileResult(entry, Status.OK)


def verify(manifest: Manifest, root: Path) -> list[FileResult]:
    return [verify_file(entry, root) for entry in manifest.files]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sentinelai-manifest",
        description="Verify dataset files against a manifest.",
    )
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--root", type=Path, required=True, help="directory holding the files")
    args = parser.parse_args(argv)

    try:
        manifest = load_manifest(args.manifest)
    except (OSError, ManifestError) as exc:
        print(f"error: {args.manifest}: {exc}", file=sys.stderr)
        return 2

    results = verify(manifest, args.root)
    for result in results:
        line = f"{result.status.value:<14} {result.entry.path}"
        print(f"{line}  {result.detail}" if result.detail else line)
    return 0 if all(r.status is Status.OK for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
