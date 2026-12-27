"""Load custom offline OSV advisory bundles (JSON file, ZIP archive, or directory).

Accepted shapes for every JSON document:

* a SupplyRadar bundle ``{"catalog_version": ..., "advisories": [...]}``;
* a single OSV record ``{"id": ..., "affected": [...]}`` (as published in the
  per-ecosystem ``all.zip`` dumps and the ``osv.dev`` git mirrors);
* a JSON array of OSV records.

A path may point at one ``.json`` file, one ``.zip`` archive of OSV records
(read in memory, never extracted to disk), or a directory scanned recursively
for ``*.json`` files in sorted order. Every record is validated with Pydantic
v2; loading is strict and fails closed with :class:`CatalogError`. Records
sharing an id are de-duplicated deterministically (latest ``modified`` wins).
Loading only reads local files: it never performs network access.
"""

from __future__ import annotations

import io
import json
import zipfile
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from pydantic import ValidationError

from supply_radar.secops.catalog import CatalogError
from supply_radar.secops.osv import (
    AdvisoryDatabase,
    OsvAdvisory,
    OsvCatalog,
    build_database,
    parse_osv_catalog,
)

MAX_DOCUMENT_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 250_000
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 2 * 1024 * 1024 * 1024
MAX_DIRECTORY_FILES = 250_000


@dataclass(frozen=True, slots=True)
class Document:
    """A raw JSON document and a human-readable origin for error messages."""

    source: str
    data: bytes


@dataclass(frozen=True, slots=True)
class CollectedAdvisories:
    """Validated advisories plus the sources rejected in lenient mode."""

    advisories: tuple[OsvAdvisory, ...]
    skipped: tuple[str, ...]
    bundle_version: str | None


# --------------------------------------------------------------------------- #
# Reading documents
# --------------------------------------------------------------------------- #


def _read_file(path: Path) -> bytes:
    try:
        size = path.stat().st_size
        if size > MAX_DOCUMENT_BYTES:
            raise CatalogError(
                f"{path} is {size} bytes; limit is {MAX_DOCUMENT_BYTES} bytes"
            )
        return path.read_bytes()
    except OSError as exc:
        raise CatalogError(f"Cannot read OSV bundle {path}: {exc}") from exc


def _checked_members(archive: zipfile.ZipFile, label: str) -> list[zipfile.ZipInfo]:
    members = [
        info
        for info in archive.infolist()
        if not info.is_dir() and info.filename.lower().endswith(".json")
    ]
    if len(members) > MAX_ARCHIVE_MEMBERS:
        raise CatalogError(f"{label}: more than {MAX_ARCHIVE_MEMBERS} JSON members")
    total = sum(info.file_size for info in members)
    if total > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
        raise CatalogError(f"{label}: archive expands to {total} bytes")
    return sorted(members, key=lambda info: info.filename)


def _read_member(archive: zipfile.ZipFile, info: zipfile.ZipInfo, label: str) -> bytes:
    with archive.open(info) as handle:
        data = handle.read(MAX_DOCUMENT_BYTES + 1)
    if len(data) > MAX_DOCUMENT_BYTES:
        raise CatalogError(f"{label}!{info.filename}: member exceeds size limit")
    return data


def iter_zip_documents(data: bytes, label: str) -> Iterator[Document]:
    """Yield every ``*.json`` member of an in-memory ZIP (bomb-size bounded)."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in _checked_members(archive, label):
                member = _read_member(archive, info, label)
                yield Document(f"{label}!{info.filename}", member)
    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        raise CatalogError(f"{label}: invalid ZIP archive: {exc}") from exc


def _directory_files(path: Path) -> list[Path]:
    try:
        files = sorted(item for item in path.rglob("*.json") if item.is_file())
    except OSError as exc:
        raise CatalogError(f"Cannot scan OSV bundle directory {path}: {exc}") from exc
    if len(files) > MAX_DIRECTORY_FILES:
        raise CatalogError(f"{path}: more than {MAX_DIRECTORY_FILES} JSON files")
    return files


def iter_path_documents(path: Path) -> Iterator[Document]:
    """Yield the JSON documents stored at ``path`` (file, ZIP, or directory)."""
    if path.is_dir():
        for item in _directory_files(path):
            yield Document(str(item), _read_file(item))
        return
    if not path.is_file():
        raise CatalogError(f"OSV bundle not found: {path}")
    data = _read_file(path)
    if path.suffix.lower() == ".zip":
        yield from iter_zip_documents(data, str(path))
    else:
        yield Document(str(path), data)


# --------------------------------------------------------------------------- #
# Validation and merging
# --------------------------------------------------------------------------- #


def decode_document(document: Document) -> object:
    """Parse a document's bytes as JSON (data only, never executed)."""
    try:
        return json.loads(document.data)
    except ValueError as exc:
        raise CatalogError(f"{document.source}: invalid JSON: {exc}") from exc


def _validate_records(records: Iterable[object], source: str) -> list[OsvAdvisory]:
    try:
        return [OsvAdvisory.model_validate(record) for record in records]
    except ValidationError as exc:
        raise CatalogError(f"{source}: invalid OSV advisory: {exc}") from exc


def advisories_from_data(
    data: object, source: str
) -> tuple[list[OsvAdvisory], str | None]:
    """Validate one decoded document; return its advisories and bundle version."""
    if isinstance(data, dict) and "advisories" in data:
        try:
            catalog = parse_osv_catalog(data)
        except CatalogError as exc:
            raise CatalogError(f"{source}: {exc}") from exc
        return list(catalog.advisories), catalog.catalog_version
    if isinstance(data, dict):
        return _validate_records([data], source), None
    if isinstance(data, list):
        return _validate_records(data, source), None
    raise CatalogError(f"{source}: expected an OSV record, list, or bundle object")


def _recency(advisory: OsvAdvisory) -> str:
    return advisory.modified or ""


def merge_advisories(advisories: Iterable[OsvAdvisory]) -> tuple[OsvAdvisory, ...]:
    """De-duplicate by id (latest ``modified`` wins, first seen on ties)."""
    merged: dict[str, OsvAdvisory] = {}
    for advisory in advisories:
        current = merged.get(advisory.id)
        if current is None or _recency(advisory) > _recency(current):
            merged[advisory.id] = advisory
    return tuple(merged[key] for key in sorted(merged))


def collect_advisories(
    documents: Iterable[Document], *, strict: bool = True
) -> CollectedAdvisories:
    """Validate and merge documents; lenient mode skips invalid documents."""
    advisories: list[OsvAdvisory] = []
    skipped: list[str] = []
    versions: list[str] = []
    for document in documents:
        try:
            data = decode_document(document)
            found, version = advisories_from_data(data, document.source)
        except CatalogError:
            if strict:
                raise
            skipped.append(document.source)
            continue
        advisories.extend(found)
        if version is not None:
            versions.append(version)
    bundle_version = versions[0] if len(versions) == 1 else None
    merged = merge_advisories(advisories)
    return CollectedAdvisories(merged, tuple(skipped), bundle_version)


def build_catalog(
    advisories: tuple[OsvAdvisory, ...], version: str, description: str
) -> OsvCatalog:
    """Assemble a validated :class:`OsvCatalog` from merged advisories."""
    if not advisories:
        raise CatalogError(f"{description} contains no valid advisories")
    try:
        # Advisories are already validated instances (not re-validated here).
        return OsvCatalog(
            catalog_version=version, description=description, advisories=advisories
        )
    except ValidationError as exc:
        raise CatalogError(f"Invalid OSV advisory catalog: {exc}") from exc


# --------------------------------------------------------------------------- #
# Public loader
# --------------------------------------------------------------------------- #


def load_osv_catalog(path: Path) -> OsvCatalog:
    """Strictly load and validate a custom OSV bundle at ``path``."""
    collected = collect_advisories(iter_path_documents(path))
    version = collected.bundle_version or f"custom:{path.name}"
    return build_catalog(
        collected.advisories, version, f"Custom offline OSV bundle {path.name}"
    )


@lru_cache(maxsize=8)
def _cached_bundle(resolved: Path) -> AdvisoryDatabase:
    return build_database(load_osv_catalog(resolved))


def load_osv_bundle(path: Path) -> AdvisoryDatabase:
    """Load a custom OSV bundle into a compiled database (memoized per path).

    The cache is separate from the bundled ``advisory_database`` cache, so
    custom bundles never leak into default analyses.
    """
    return _cached_bundle(path.resolve())
