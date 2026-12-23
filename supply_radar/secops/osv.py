"""Offline OSV advisory matcher with transitive reachability and remediation pins.

The bundled ``osv_advisories.json`` catalog follows the OSV JSON schema
(https://ossf.github.io/osv-schema/). It is validated with Pydantic v2, compiled
once into a ``(ecosystem, normalized name)`` index, and memoized per path, so
every match is deterministic and runs with zero network access and zero
package code execution.

Range semantics follow the OSV specification: events of a ``SEMVER`` or
``ECOSYSTEM`` range are sorted by version; ``introduced`` is inclusive,
``fixed`` exclusive, and ``last_affected`` inclusive. Explicit ``versions``
lists are matched exactly.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from supply_radar.schemas import (
    DependencyEdge,
    DependencyNode,
    Severity,
    VulnerabilityFinding,
)
from supply_radar.secops.catalog import CATALOG_DIR, CatalogError
from supply_radar.secops.ecosystems import (
    canonical_ecosystem as _canonical_ecosystem,
)
from supply_radar.secops.reachability import (
    DEFAULT_MAX_PATHS,
    Reachability,
    ReachabilityGraph,
)
from supply_radar.secops.slopsquatting import normalize_name
from supply_radar.secops.versions import VersionKey, VersionParser, version_parser

OSV_ADVISORIES_FILE = "osv_advisories.json"

EventKind = Literal["introduced", "fixed", "last_affected"]
_EVENT_KINDS: tuple[EventKind, ...] = ("introduced", "fixed", "last_affected")
_ORDERED_RANGE_TYPES = frozenset({"SEMVER", "ECOSYSTEM"})
_SEVERITY_ALIASES: Mapping[str, Severity] = MappingProxyType(
    {
        "critical": "critical",
        "high": "high",
        "moderate": "medium",
        "medium": "medium",
        "low": "low",
    }
)
_SEVERITY_RANK: Mapping[str, int] = MappingProxyType(
    {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
)
_CVSS_BANDS: tuple[tuple[float, Severity], ...] = (
    (9.0, "critical"),
    (7.0, "high"),
    (4.0, "medium"),
    (0.1, "low"),
)
_UNREACHABLE_DEPTH = 1 << 30


# --------------------------------------------------------------------------- #
# OSV schema models
# --------------------------------------------------------------------------- #


class OsvPackage(BaseModel):
    """The package an ``affected`` entry refers to."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    ecosystem: str = Field(min_length=1)
    name: str = Field(min_length=1)
    purl: str | None = None


class OsvEvent(BaseModel):
    """A single range event; exactly one version field must be set."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    introduced: str | None = None
    fixed: str | None = None
    last_affected: str | None = None
    limit: str | None = None

    @model_validator(mode="after")
    def _exactly_one(self) -> OsvEvent:
        present = [
            value
            for value in (self.introduced, self.fixed, self.last_affected, self.limit)
            if value is not None
        ]
        if len(present) != 1:
            raise ValueError("An OSV event must define exactly one version field")
        return self

    @property
    def kind(self) -> EventKind | None:
        """Event kind relevant to matching (``limit`` is ignored)."""
        for kind in _EVENT_KINDS:
            if getattr(self, kind) is not None:
                return kind
        return None

    @property
    def version(self) -> str:
        """The raw version string carried by this event."""
        values = (self.introduced, self.fixed, self.last_affected, self.limit)
        return next(value for value in values if value is not None)


class OsvRange(BaseModel):
    """A ``SEMVER``, ``ECOSYSTEM`` or ``GIT`` affected range."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    type: Literal["SEMVER", "ECOSYSTEM", "GIT"]
    repo: str | None = None
    events: tuple[OsvEvent, ...] = Field(min_length=1)


class OsvAffected(BaseModel):
    """Affected versions of one package."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    package: OsvPackage
    ranges: tuple[OsvRange, ...] = ()
    versions: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _parseable_bounds(self) -> OsvAffected:
        if not self.ranges and not self.versions:
            raise ValueError(
                f"Affected entry for {self.package.name!r} needs ranges or versions"
            )
        parser = version_parser(self.package.ecosystem)
        if parser is None:
            return self
        for event in _ordered_events(self.ranges):
            if not _is_zero(event) and parser(event.version) is None:
                raise ValueError(
                    f"Unparseable {self.package.ecosystem} version "
                    f"{event.version!r} for {self.package.name!r}"
                )
        return self


class OsvSeverity(BaseModel):
    """A severity vector such as ``CVSS_V3``."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    type: str
    score: str


class OsvReference(BaseModel):
    """An advisory reference link."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    type: str
    url: str


class OsvDatabaseSpecific(BaseModel):
    """GHSA-style database metadata used for deterministic ranking."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    severity: str | None = None
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)


class OsvAdvisory(BaseModel):
    """A single OSV vulnerability record."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    id: str = Field(min_length=1)
    schema_version: str | None = None
    modified: str | None = None
    published: str | None = None
    withdrawn: str | None = None
    aliases: tuple[str, ...] = ()
    summary: str = ""
    details: str = ""
    severity: tuple[OsvSeverity, ...] = ()
    affected: tuple[OsvAffected, ...] = Field(min_length=1)
    references: tuple[OsvReference, ...] = ()
    database_specific: OsvDatabaseSpecific = Field(default_factory=OsvDatabaseSpecific)


class OsvCatalog(BaseModel):
    """Versioned offline collection of OSV advisories."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    catalog_version: str = Field(min_length=1)
    description: str = ""
    advisories: tuple[OsvAdvisory, ...] = Field(min_length=1)

    @field_validator("advisories")
    @classmethod
    def _unique_ids(cls, value: tuple[OsvAdvisory, ...]) -> tuple[OsvAdvisory, ...]:
        seen: set[str] = set()
        for advisory in value:
            if advisory.id in seen:
                raise ValueError(f"Duplicate OSV advisory id: {advisory.id}")
            seen.add(advisory.id)
        return value


def _ordered_events(ranges: Iterable[OsvRange]) -> Iterable[OsvEvent]:
    for osv_range in ranges:
        if osv_range.type in _ORDERED_RANGE_TYPES:
            yield from osv_range.events


def _is_zero(event: OsvEvent) -> bool:
    return event.introduced == "0"


# --------------------------------------------------------------------------- #
# Loading and compilation
# --------------------------------------------------------------------------- #


def canonical_ecosystem(ecosystem: str) -> str:
    """Map OSV ecosystem names (``PyPI``, ``Go``) onto graph keys (``pypi``)."""
    return _canonical_ecosystem(ecosystem)


def normalize_package(ecosystem: str, name: str) -> str:
    """Normalize a package name using its ecosystem identity rules."""
    if canonical_ecosystem(ecosystem) == "pypi":
        return normalize_name(name, "pep503")
    return normalize_name(name, "lowercase")


# ``None`` bound encodes ``introduced: "0"`` -- lower than every version.
CompiledEvent = tuple[EventKind, VersionKey | None, str]


@dataclass(frozen=True, slots=True)
class CompiledAffected:
    """An ``affected`` entry pre-parsed for fast, repeated matching."""

    advisory: OsvAdvisory
    ecosystem: str
    parser: VersionParser | None
    ranges: tuple[tuple[CompiledEvent, ...], ...]
    versions: frozenset[str]
    version_keys: frozenset[VersionKey]


@dataclass(frozen=True, slots=True)
class AdvisoryDatabase:
    """A validated catalog plus its ``(ecosystem, name)`` lookup index."""

    catalog: OsvCatalog
    index: Mapping[tuple[str, str], tuple[CompiledAffected, ...]]

    def lookup(self, ecosystem: str, name: str) -> tuple[CompiledAffected, ...]:
        """Return compiled advisories affecting ``name`` in ``ecosystem``."""
        key = (canonical_ecosystem(ecosystem), normalize_package(ecosystem, name))
        return self.index.get(key, ())


def _sort_bound(event: CompiledEvent) -> tuple[int, VersionKey]:
    _, bound, _ = event
    return (0, ()) if bound is None else (1, bound)


def _compile_range(
    events: Iterable[OsvEvent], parser: VersionParser
) -> tuple[CompiledEvent, ...]:
    compiled: list[CompiledEvent] = []
    for event in events:
        kind = event.kind
        if kind is not None:
            bound = None if _is_zero(event) else parser(event.version)
            compiled.append((kind, bound, event.version))
    return tuple(sorted(compiled, key=_sort_bound))


def compile_affected(advisory: OsvAdvisory, affected: OsvAffected) -> CompiledAffected:
    """Pre-parse an ``affected`` entry's ranges and explicit versions."""
    parser = version_parser(affected.package.ecosystem)
    ranges: tuple[tuple[CompiledEvent, ...], ...] = ()
    keys: frozenset[VersionKey] = frozenset()
    if parser is not None:
        ranges = tuple(
            _compile_range(osv_range.events, parser)
            for osv_range in affected.ranges
            if osv_range.type in _ORDERED_RANGE_TYPES
        )
        parsed = (parser(version) for version in affected.versions)
        keys = frozenset(key for key in parsed if key is not None)
    return CompiledAffected(
        advisory=advisory,
        ecosystem=canonical_ecosystem(affected.package.ecosystem),
        parser=parser,
        ranges=ranges,
        versions=frozenset(affected.versions),
        version_keys=keys,
    )


def build_database(catalog: OsvCatalog) -> AdvisoryDatabase:
    """Compile ``catalog`` into an immutable lookup index (withdrawn skipped)."""
    index: dict[tuple[str, str], list[CompiledAffected]] = {}
    for advisory in catalog.advisories:
        if advisory.withdrawn is not None:
            continue
        for affected in advisory.affected:
            package = affected.package
            key = (
                canonical_ecosystem(package.ecosystem),
                normalize_package(package.ecosystem, package.name),
            )
            index.setdefault(key, []).append(compile_affected(advisory, affected))
    frozen = {key: tuple(value) for key, value in index.items()}
    return AdvisoryDatabase(catalog=catalog, index=MappingProxyType(frozen))


def parse_osv_catalog(data: object) -> OsvCatalog:
    """Validate raw JSON data as an :class:`OsvCatalog`."""
    try:
        return OsvCatalog.model_validate(data)
    except ValidationError as exc:
        raise CatalogError(f"Invalid OSV advisory catalog: {exc}") from exc


def read_json(path: Path) -> object:
    """Read a JSON document from ``path`` (data only, never executed)."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise CatalogError(f"Cannot read catalog {path.name}: {exc}") from exc


@lru_cache(maxsize=8)
def advisory_database(path: Path | None = None) -> AdvisoryDatabase:
    """Load, validate, and compile an OSV catalog once per path.

    ``path`` defaults to the bundled ``supply_radar/catalogs/osv_advisories.json``; a
    custom path enables deterministic fixtures in tests or air-gapped mirrors.
    """
    source = path if path is not None else CATALOG_DIR / OSV_ADVISORIES_FILE
    return build_database(parse_osv_catalog(read_json(source)))


def osv_catalog(path: Path | None = None) -> OsvCatalog:
    """Return the validated OSV catalog for ``path`` (bundled by default)."""
    return advisory_database(path).catalog


# --------------------------------------------------------------------------- #
# Version matching
# --------------------------------------------------------------------------- #


def range_affects(events: Sequence[CompiledEvent], key: VersionKey) -> bool:
    """Evaluate sorted OSV range events against a parsed installed version."""
    affected = False
    for kind, bound, _ in events:
        if kind == "introduced":
            affected = affected or bound is None or key >= bound
        elif bound is not None and (
            (kind == "fixed" and key >= bound)
            or (kind == "last_affected" and key > bound)
        ):
            affected = False
    return affected


def _explicitly_listed(
    entry: CompiledAffected, version: str, key: VersionKey | None
) -> bool:
    return version in entry.versions or (key is not None and key in entry.version_keys)


def is_affected(entry: CompiledAffected, version: str | None) -> bool:
    """Return whether ``version`` is affected; unparseable input is never ranged."""
    if not version:
        return False
    key = entry.parser(version) if entry.parser is not None else None
    if _explicitly_listed(entry, version, key):
        return True
    if key is None:
        return False
    return any(range_affects(events, key) for events in entry.ranges)


def _fixed_candidates(entry: CompiledAffected) -> list[tuple[VersionKey, str]]:
    return [
        (bound, raw)
        for events in entry.ranges
        for kind, bound, raw in events
        if kind == "fixed" and bound is not None
    ]


def fixed_version(entry: CompiledAffected, version: str | None) -> str | None:
    """Return the lowest ``fixed`` release above ``version`` for this entry.

    When the installed version cannot be ordered, the highest published fix is
    returned instead, which is the safest deterministic choice.
    """
    candidates = _fixed_candidates(entry)
    if not candidates or entry.parser is None:
        return None
    key = entry.parser(version) if version else None
    if key is None:
        return max(candidates)[1]
    newer = [candidate for candidate in candidates if candidate[0] > key]
    return min(newer)[1] if newer else None


@dataclass(frozen=True, slots=True)
class AdvisoryMatch:
    """An advisory affecting a node, with the release that fixes it."""

    advisory: OsvAdvisory
    fixed_version: str | None


def match_node(node: DependencyNode, database: AdvisoryDatabase) -> list[AdvisoryMatch]:
    """Return every distinct advisory affecting ``node`` (one per advisory id)."""
    matches: dict[str, AdvisoryMatch] = {}
    for entry in database.lookup(node.ecosystem, node.name):
        advisory_id = entry.advisory.id
        if advisory_id not in matches and is_affected(entry, node.version):
            matches[advisory_id] = AdvisoryMatch(
                advisory=entry.advisory,
                fixed_version=fixed_version(entry, node.version),
            )
    return [matches[key] for key in sorted(matches)]


# --------------------------------------------------------------------------- #
# Severity, remediation, and findings
# --------------------------------------------------------------------------- #


def advisory_severity(advisory: OsvAdvisory) -> Severity:
    """Map OSV/GHSA severity metadata onto the SupplyRadar severity scale."""
    label = (advisory.database_specific.severity or "").strip().lower()
    if label in _SEVERITY_ALIASES:
        return _SEVERITY_ALIASES[label]
    score = advisory.database_specific.cvss_score
    if score is None:
        return "medium"
    for threshold, severity in _CVSS_BANDS:
        if score >= threshold:
            return severity
    return "info"


def format_pin(ecosystem: str, name: str, version: str) -> str:
    """Render an ecosystem-native exact pin (``a==1.0`` or ``a@1.0``)."""
    operator = "==" if canonical_ecosystem(ecosystem) == "pypi" else "@"
    return f"{name}{operator}{version}"


def safest_fix(ecosystem: str, fixes: Iterable[str]) -> str | None:
    """Return the highest fixed release, clearing every fixable advisory."""
    parser = version_parser(ecosystem)
    ranked = [
        (key, fix)
        for fix in sorted(set(fixes))
        if parser is not None and (key := parser(fix)) is not None
    ]
    return max(ranked)[1] if ranked else None


def remediation_advice(
    node: DependencyNode, match: AdvisoryMatch, pin: str | None
) -> str:
    """Explain the deterministic remediation for one advisory match."""
    advisory_id = match.advisory.id
    if match.fixed_version is None or pin is None:
        return (
            f"No fixed release of {node.name} is published for {advisory_id}; "
            "remove, replace, or isolate the dependency."
        )
    installed = node.version or "an unpinned version"
    return (
        f"Upgrade {node.name} from {installed} to {pin} "
        f"({advisory_id} is fixed in {match.fixed_version}); pin it via a "
        "lockfile override if it is pulled in transitively."
    )


def build_finding(
    node: DependencyNode,
    match: AdvisoryMatch,
    reach: Reachability,
    pin: str | None,
) -> VulnerabilityFinding:
    """Assemble the public vulnerability finding for one node/advisory pair."""
    advisory = match.advisory
    recommended = pin if match.fixed_version is not None else None
    depth = reach.shortest_depth if reach.shortest_depth is not None else node.depth
    return VulnerabilityFinding(
        advisory_id=advisory.id,
        aliases=tuple(sorted(advisory.aliases)),
        severity=advisory_severity(advisory),
        cvss_score=advisory.database_specific.cvss_score,
        node_id=node.id,
        package_name=node.name,
        ecosystem=node.ecosystem,
        installed_version=node.version,
        fixed_version=match.fixed_version,
        recommended_pin=recommended,
        direct=node.direct,
        reachability_paths=reach.paths,
        shortest_depth=depth,
        exposed_roots=reach.exposed_roots,
        summary=advisory.summary or advisory.details or advisory.id,
        remediation=remediation_advice(node, match, recommended),
        references=tuple(reference.url for reference in advisory.references),
    )


def sort_vulnerabilities(
    findings: Iterable[VulnerabilityFinding],
) -> tuple[VulnerabilityFinding, ...]:
    """Order by severity, then reachability depth, advisory id, and node id."""
    return tuple(sorted(findings, key=_vulnerability_sort_key))


def _vulnerability_sort_key(finding: VulnerabilityFinding) -> tuple[int, int, str, str]:
    depth = finding.shortest_depth
    return (
        _SEVERITY_RANK[finding.severity],
        _UNREACHABLE_DEPTH if depth is None else depth,
        finding.advisory_id,
        finding.node_id,
    )


def _node_findings(
    node: DependencyNode,
    matches: Sequence[AdvisoryMatch],
    graph: ReachabilityGraph,
    max_paths: int,
) -> list[VulnerabilityFinding]:
    reach = graph.trace(node.id, max_paths)
    fixes = (match.fixed_version for match in matches if match.fixed_version)
    best = safest_fix(node.ecosystem, fixes)
    pin = format_pin(node.ecosystem, node.name, best) if best else None
    return [build_finding(node, match, reach, pin) for match in matches]


def match_vulnerabilities(
    nodes: Sequence[DependencyNode],
    edges: Sequence[DependencyEdge],
    roots: Sequence[str],
    *,
    catalog_path: Path | None = None,
    database: AdvisoryDatabase | None = None,
    max_paths: int = DEFAULT_MAX_PATHS,
) -> tuple[VulnerabilityFinding, ...]:
    """Match every non-root node against the offline OSV catalog.

    ``database`` (for example a custom bundle from
    :func:`supply_radar.secops.osv_bundle.load_osv_bundle`) takes precedence
    over ``catalog_path``; both default to the bundled catalog.

    Each finding carries up to ``max_paths`` deterministic shortest
    reachability paths from the roots plus a remediation pin that clears every
    fixable advisory known for the package.
    """
    if database is None:
        database = advisory_database(catalog_path)
    root_ids = frozenset(roots)
    graph = ReachabilityGraph(root_ids, ((e.source, e.target) for e in edges))
    findings: list[VulnerabilityFinding] = []
    for node in nodes:
        if node.id in root_ids:
            continue
        matches = match_node(node, database)
        if matches:
            findings.extend(_node_findings(node, matches, graph, max_paths))
    return sort_vulnerabilities(findings)
