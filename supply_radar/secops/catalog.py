"""Versioned, offline YAML catalogs backing the SecOps detectors.

Catalogs are read with ``yaml.safe_load`` only, validated with Pydantic v2,
and memoized with ``lru_cache`` so every analysis is fast and deterministic.

Operators may supply a custom trusted catalog with :func:`load_trusted_catalog`;
it is returned as a separate immutable object and never replaces the bundled,
process-cached default returned by :func:`trusted_catalog`.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from functools import cached_property, lru_cache
from pathlib import Path
from types import MappingProxyType
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

CATALOG_DIR = Path(__file__).resolve().parent.parent / "catalogs"
TRUSTED_PACKAGES_FILE = "trusted_packages.yaml"
SPDX_LICENSES_FILE = "spdx_licenses.yaml"
MAX_CUSTOM_CATALOG_BYTES = 8 * 1024 * 1024

Normalization = Literal["pep503", "lowercase", "docker"]
KnownLicenseCategory = Literal[
    "permissive", "weak_copyleft", "copyleft", "source_available"
]


class CatalogError(RuntimeError):
    """Raised when a bundled or custom catalog is missing, unreadable, or invalid."""


class EcosystemCatalog(BaseModel):
    """Trusted package snapshot for a single ecosystem."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    normalization: Normalization
    aliases: tuple[str, ...] = ()
    packages: tuple[str, ...] = Field(min_length=1)


class HallucinationPatterns(BaseModel):
    """Anchor prefixes and generic suffixes typical of hallucinated names."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    anchors: dict[str, tuple[str, ...]]
    suffixes: tuple[str, ...] = Field(min_length=1)


class TrustedCatalog(BaseModel):
    """Curated trusted-package registry snapshot and detector heuristics."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    version: str = Field(min_length=1)
    ecosystems: dict[str, EcosystemCatalog] = Field(min_length=1)
    hallucination: HallucinationPatterns
    mutable_references: tuple[str, ...] = Field(min_length=1)
    homoglyphs: dict[str, str]

    @field_validator("homoglyphs")
    @classmethod
    def _single_character_keys(cls, value: dict[str, str]) -> dict[str, str]:
        invalid = sorted(key for key in value if len(key) != 1)
        if invalid:
            raise ValueError(f"Homoglyph keys must be single characters: {invalid}")
        return value

    @cached_property
    def fingerprint(self) -> str:
        """SHA-256 of the canonical JSON dump; equal catalogs share a fingerprint."""
        canonical = self.model_dump_json().encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def __hash__(self) -> int:
        """Content hash so per-catalog detector indexes can be memoized safely."""
        return hash(self.fingerprint)

    def resolve_ecosystem(self, ecosystem: str) -> str | None:
        """Map an ecosystem name or alias to its canonical catalog key."""
        lowered = ecosystem.strip().lower()
        if lowered in self.ecosystems:
            return lowered
        for name, entry in sorted(self.ecosystems.items()):
            if lowered in entry.aliases:
                return name
        return None


class LicenseEntry(BaseModel):
    """A single SPDX license identifier and its risk category."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    category: KnownLicenseCategory


class SpdxCatalog(BaseModel):
    """Versioned SPDX license classification."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    version: str = Field(min_length=1)
    licenses: tuple[LicenseEntry, ...] = Field(min_length=1)

    @field_validator("licenses")
    @classmethod
    def _unique_ids(cls, value: tuple[LicenseEntry, ...]) -> tuple[LicenseEntry, ...]:
        seen: set[str] = set()
        for entry in value:
            key = entry.id.lower()
            if key in seen:
                raise ValueError(f"Duplicate SPDX identifier: {entry.id}")
            seen.add(key)
        return value


def read_yaml(path: Path) -> object:
    """Read a YAML document with ``yaml.safe_load`` (never ``yaml.load``)."""
    try:
        with path.open(encoding="utf-8") as handle:
            return yaml.safe_load(handle)
    except (OSError, yaml.YAMLError) as exc:
        raise CatalogError(f"Cannot read catalog {path.name}: {exc}") from exc


def parse_trusted_catalog(data: object) -> TrustedCatalog:
    """Validate raw YAML data as a :class:`TrustedCatalog`."""
    try:
        return TrustedCatalog.model_validate(data)
    except ValidationError as exc:
        raise CatalogError(f"Invalid trusted package catalog: {exc}") from exc


def parse_spdx_catalog(data: object) -> SpdxCatalog:
    """Validate raw YAML data as a :class:`SpdxCatalog`."""
    try:
        return SpdxCatalog.model_validate(data)
    except ValidationError as exc:
        raise CatalogError(f"Invalid SPDX license catalog: {exc}") from exc


def _require_file(path: Path, limit: int) -> None:
    try:
        if not path.is_file():
            raise CatalogError(f"Catalog file not found: {path}")
        size = path.stat().st_size
    except OSError as exc:
        raise CatalogError(f"Cannot read catalog {path}: {exc}") from exc
    if size > limit:
        raise CatalogError(f"Catalog {path} is {size} bytes; limit is {limit} bytes")


def load_trusted_catalog(path: Path) -> TrustedCatalog:
    """Load and validate a custom trusted-package catalog YAML from ``path``.

    The result is independent of the bundled :func:`trusted_catalog` cache, so
    a custom catalog fully overrides the default only where it is passed in.
    """
    _require_file(path, MAX_CUSTOM_CATALOG_BYTES)
    try:
        return parse_trusted_catalog(read_yaml(path))
    except CatalogError as exc:
        raise CatalogError(f"{path}: {exc}") from exc


@lru_cache(maxsize=1)
def trusted_catalog() -> TrustedCatalog:
    """Load the bundled trusted-package catalog once per process."""
    return parse_trusted_catalog(read_yaml(CATALOG_DIR / TRUSTED_PACKAGES_FILE))


@lru_cache(maxsize=1)
def spdx_catalog() -> SpdxCatalog:
    """Load the bundled SPDX license catalog once per process."""
    return parse_spdx_catalog(read_yaml(CATALOG_DIR / SPDX_LICENSES_FILE))


@lru_cache(maxsize=1)
def spdx_index() -> Mapping[str, LicenseEntry]:
    """Case-insensitive, read-only ``identifier -> entry`` lookup."""
    entries = {entry.id.lower(): entry for entry in spdx_catalog().licenses}
    return MappingProxyType(entries)
