"""Shared, fail-closed primitives for TTL-bound risk suppression rules.

Both ``.supply-radar-ignore.yaml`` entries and OpenVEX v0.2.0 statements are
normalized into immutable :class:`SuppressionRule` values. Every rule carries a
mandatory human justification and a mandatory ``expires`` TTL:

* a bare ``YYYY-MM-DD`` date is valid *through* that UTC day (it ends at the
  next midnight UTC); a datetime ends at that exact instant (naive -> UTC);
* a rule is active while ``as_of < expires`` and expired afterwards.

Anything missing or malformed raises :class:`SuppressionError` so a broken
suppression can never silently hide risk.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from typing import get_args
from urllib.parse import unquote

from supply_radar.schemas import FindingCategory, SuppressionSource
from supply_radar.secops.ecosystems import canonical_ecosystem

# The TTL alarm itself can never be suppressed.
SUPPRESSIBLE_CATEGORIES: frozenset[str] = frozenset(get_args(FindingCategory)) - {
    "expired_suppression"
}
# Ecosystems whose purl namespace is part of the package name in the graph.
_NAMESPACED_ECOSYSTEMS = frozenset({"npm", "go", "github-actions"})
_PEP503_SEPARATORS = re.compile(r"[-_.]+")


class SuppressionError(ValueError):
    """Raised when a suppression document is malformed (always fail-closed)."""


def normalize_name(name: str, ecosystem: str | None) -> str:
    """Normalize a package name for matching (PEP 503 for PyPI, else lowercase)."""
    lowered = name.strip().lower()
    if ecosystem == "pypi":
        return _PEP503_SEPARATORS.sub("-", lowered)
    return lowered


def to_utc(value: datetime) -> datetime:
    """Return ``value`` as an aware UTC datetime (naive values are UTC)."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def normalize_as_of(as_of: date | datetime) -> datetime:
    """Normalize an evaluation instant; a bare date means its UTC midnight."""
    if isinstance(as_of, datetime):
        return to_utc(as_of)
    return datetime.combine(as_of, time.min, tzinfo=UTC)


def _date_expiry(day: date) -> datetime:
    return datetime.combine(day + timedelta(days=1), time.min, tzinfo=UTC)


def _parse_expiry_text(text: str, where: str) -> datetime:
    stripped = text.strip()
    try:
        if len(stripped) == 10:
            return _date_expiry(date.fromisoformat(stripped))
        return to_utc(datetime.fromisoformat(stripped))
    except ValueError:
        raise SuppressionError(
            f"{where}: 'expires' must be an ISO-8601 date or datetime, got {stripped!r}"
        ) from None


def parse_expires(value: object, where: str) -> datetime:
    """Parse a mandatory ``expires`` TTL (date, datetime, or ISO-8601 string)."""
    if isinstance(value, datetime):
        return to_utc(value)
    if isinstance(value, date):
        return _date_expiry(value)
    if isinstance(value, str) and value.strip():
        return _parse_expiry_text(value, where)
    raise SuppressionError(f"{where}: missing mandatory 'expires' TTL")


def require_text(value: object, field: str, where: str) -> str:
    """Return a stripped non-blank string or raise :class:`SuppressionError`."""
    if not isinstance(value, str) or not value.strip():
        raise SuppressionError(f"{where}: missing mandatory '{field}'")
    return value.strip()


def optional_text(value: object, field: str, where: str) -> str | None:
    """Return a stripped string, ``None`` when absent, or raise on bad types."""
    if value is None:
        return None
    return require_text(value, field, where)


@dataclass(frozen=True, slots=True)
class ProductMatcher:
    """A package selector: ``name`` plus optional ecosystem and exact version."""

    name: str
    ecosystem: str | None = None
    version: str | None = None

    @classmethod
    def create(
        cls, name: str, ecosystem: str | None, version: str | None
    ) -> ProductMatcher:
        """Build a matcher with canonical ecosystem and normalized name."""
        canonical = None if ecosystem is None else canonical_ecosystem(ecosystem)
        return cls(normalize_name(name, canonical), canonical, version)

    def matches(self, name: str, ecosystem: str, version: str | None) -> bool:
        """Match a package; a pinned version never matches an unknown one."""
        canonical = canonical_ecosystem(ecosystem)
        if self.ecosystem is not None and self.ecosystem != canonical:
            return False
        if self.name != normalize_name(name, canonical):
            return False
        return self.version is None or self.version == version


def _purl_body(purl: str, where: str) -> tuple[str, str]:
    if not purl.startswith("pkg:") or "/" not in purl:
        raise SuppressionError(f"{where}: invalid package URL {purl!r}")
    body = purl[4:].split("#", 1)[0].split("?", 1)[0]
    purl_type, _, path = body.partition("/")
    if not purl_type or not path.strip("/"):
        raise SuppressionError(f"{where}: invalid package URL {purl!r}")
    return canonical_ecosystem(purl_type), path.strip("/")


def product_from_purl(purl: str, where: str) -> ProductMatcher:
    """Parse ``pkg:<type>/<namespace>/<name>@<version>`` into a matcher."""
    ecosystem, path = _purl_body(purl.strip(), where)
    path, _, version = path.partition("@")
    segments = [unquote(segment) for segment in path.split("/") if segment]
    name = segments[-1]
    if ecosystem in _NAMESPACED_ECOSYSTEMS:
        name = "/".join(segments)
    return ProductMatcher.create(name, ecosystem, unquote(version) or None)


@dataclass(frozen=True, slots=True)
class SuppressionRule:
    """One normalized, TTL-bound suppression (ignore-file entry or VEX statement).

    Exactly one selector family applies: ``vulnerabilities`` (advisory ids or
    aliases) match CVEs; otherwise ``finding`` and/or ``category`` match
    security findings, and ``category == 'license_risk'`` also exempts the
    matching packages from the ``deny_licenses`` gate. ``products`` (when set)
    narrow every selector to specific packages.
    """

    rule_id: str
    source: SuppressionSource
    origin: str
    justification: str
    expires: datetime
    vulnerabilities: tuple[str, ...] = ()
    finding: str | None = None
    category: str | None = None
    products: tuple[ProductMatcher, ...] = ()
    status: str | None = None

    def is_active(self, as_of: datetime) -> bool:
        """Return whether the TTL has not elapsed at ``as_of``."""
        return as_of < self.expires

    def matches_package(self, name: str, ecosystem: str, version: str | None) -> bool:
        """Return whether the product selector (if any) covers this package."""
        if not self.products:
            return True
        return any(p.matches(name, ecosystem, version) for p in self.products)

    def matches_vulnerability(self, ids: tuple[str, ...]) -> bool:
        """Return whether any advisory id/alias is selected (case-insensitive)."""
        wanted = {item.upper() for item in self.vulnerabilities}
        return any(item.upper() in wanted for item in ids)

    def matches_finding(self, finding_id: str, category: str) -> bool:
        """Return whether a finding-family rule selects this finding."""
        if self.vulnerabilities:
            return False
        if self.finding is not None and self.finding != finding_id:
            return False
        return self.category is None or self.category == category

    @property
    def exempts_licenses(self) -> bool:
        """Whether this rule exempts packages from the ``deny_licenses`` gate."""
        return self.category == "license_risk" and self.finding is None

    @property
    def expires_iso(self) -> str:
        """The expiry instant as an ISO-8601 UTC string."""
        return self.expires.isoformat().replace("+00:00", "Z")
