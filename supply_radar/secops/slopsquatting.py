"""Offline AI slopsquatting, typosquatting, and mutable reference detector.

Every signal is computed deterministically against the versioned trusted
package catalog (the bundled snapshot by default, or a custom catalog passed in
explicitly). No network calls are made and no package code is executed.
"""

from __future__ import annotations

import re
import unicodedata
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from types import MappingProxyType
from typing import Literal

from supply_radar.schemas import (
    DependencyNode,
    PackageVerdict,
    SecurityFinding,
    Severity,
    SlopsquattingCheckResponse,
)
from supply_radar.secops.catalog import Normalization, TrustedCatalog, trusted_catalog

NameCategory = Literal["typosquatting", "ai_slopsquatting"]

_SEPARATORS = re.compile(r"[-_.]+")
_VERSION_RANGE = re.compile(r"[\^~<>*|,]|(?:^|\.)[xX](?:\.|$)|\s-\s")
_DOCKER_REGISTRY_PREFIXES = ("docker.io/", "index.docker.io/", "registry-1.docker.io/")
_NAME_CACHE_SIZE = 8192
_MAX_DISTANCE = 2


# --------------------------------------------------------------------------- #
# Name normalization and string distance
# --------------------------------------------------------------------------- #


def normalize_name(name: str, normalization: Normalization) -> str:
    """Normalize a package name according to its ecosystem's identity rules.

    ``pep503`` collapses runs of ``-``, ``_`` and ``.`` to ``-`` (so
    ``typing_extensions`` and ``typing-extensions`` are the same project);
    ``lowercase`` only lowercases (npm names are separator-sensitive);
    ``docker`` also strips the default registry and ``library/`` namespace.
    """
    lowered = name.strip().lower()
    if normalization == "pep503":
        return _SEPARATORS.sub("-", lowered)
    if normalization == "docker":
        for prefix in _DOCKER_REGISTRY_PREFIXES:
            lowered = lowered.removeprefix(prefix)
        return lowered.removeprefix("library/")
    return lowered


def strip_separators(name: str) -> str:
    """Remove every ``-``, ``_`` and ``.`` separator from ``name``."""
    return _SEPARATORS.sub("", name)


def confusable_skeleton(name: str, homoglyphs: Mapping[str, str]) -> str:
    """Fold compatibility forms, case, separators, and visual lookalikes."""
    folded = strip_separators(unicodedata.normalize("NFKC", name).casefold())
    return "".join(homoglyphs.get(char, char) for char in folded)


def damerau_levenshtein(source: str, target: str) -> int:
    """Return the unrestricted (true) Damerau-Levenshtein distance.

    Implements the Lowrance-Wagner algorithm: insertions, deletions,
    substitutions, and adjacent transpositions each cost 1, and unlike the
    restricted "optimal string alignment" variant a transposed pair may be
    edited again (``"ca" -> "abc"`` is 2, not 3).
    """
    if source == target:
        return 0
    if not source or not target:
        return len(source) + len(target)
    infinity = len(source) + len(target)
    width = len(target) + 2
    matrix: list[list[int]] = [
        [infinity] * width,
        [infinity, *range(len(target) + 1)],
    ]
    matrix.extend(
        [infinity, row] + [0] * len(target) for row in range(1, len(source) + 1)
    )
    last_row: dict[str, int] = {}
    for row in range(1, len(source) + 1):
        _fill_row(source, target, matrix, row, last_row)
        last_row[source[row - 1]] = row
    return matrix[-1][-1]


def _fill_row(
    source: str,
    target: str,
    matrix: list[list[int]],
    row: int,
    last_row: dict[str, int],
) -> None:
    last_match_col = 0
    for col in range(1, len(target) + 1):
        prev_row = last_row.get(target[col - 1], 0)
        prev_col = last_match_col
        cost = 1
        if source[row - 1] == target[col - 1]:
            cost = 0
            last_match_col = col
        matrix[row + 1][col + 1] = min(
            matrix[row][col] + cost,
            matrix[row + 1][col] + 1,
            matrix[row][col + 1] + 1,
            matrix[prev_row][prev_col] + (row - prev_row) + (col - prev_col) - 1,
        )


def is_adjacent_transposition(source: str, target: str) -> bool:
    """Return ``True`` when ``source`` equals ``target`` with one adjacent swap."""
    if len(source) != len(target):
        return False
    diffs = [
        i
        for i, pair in enumerate(zip(source, target, strict=True))
        if pair[0] != pair[1]
    ]
    return (
        len(diffs) == 2
        and diffs[1] == diffs[0] + 1
        and source[diffs[0]] == target[diffs[1]]
        and source[diffs[1]] == target[diffs[0]]
    )


def max_distance_for(length: int) -> int:
    """Distance budget scaled to the trusted name length to limit noise."""
    if length < 4:
        return 0
    return 1 if length <= 5 else _MAX_DISTANCE


def deletion_variants(word: str, depth: int) -> frozenset[str]:
    """Return ``word`` plus every string reachable by up to ``depth`` deletions.

    Two strings within Damerau-Levenshtein distance ``k`` always share a
    variant reachable by at most ``k`` deletions from each side (an adjacent
    transposition costs one deletion per side), so this symmetric-delete index
    yields an exact candidate superset before the full distance is computed.
    """
    variants = {word}
    frontier = {word}
    for _ in range(depth):
        frontier = {w[:i] + w[i + 1 :] for w in frontier for i in range(len(w))}
        variants |= frontier
    return frozenset(variants)


# --------------------------------------------------------------------------- #
# Trusted ecosystem index
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class EcosystemIndex:
    """Precomputed lookup structures for one trusted ecosystem snapshot."""

    ecosystem: str
    normalization: Normalization
    trusted: frozenset[str]
    by_skeleton: Mapping[str, str]
    by_deletion: Mapping[str, tuple[str, ...]]
    longest: int
    anchors: tuple[str, ...]
    homoglyphs: Mapping[str, str]
    suffixes: tuple[str, ...]
    catalog_version: str


def resolve_catalog(catalog: TrustedCatalog | None) -> TrustedCatalog:
    """Return ``catalog`` or, when ``None``, the bundled trusted snapshot."""
    return trusted_catalog() if catalog is None else catalog


def ecosystem_index(
    ecosystem: str, catalog: TrustedCatalog | None = None
) -> EcosystemIndex | None:
    """Return the trusted index for ``ecosystem`` (or an alias), if any."""
    return _catalog_index(resolve_catalog(catalog), ecosystem)


@lru_cache(maxsize=64)
def _catalog_index(catalog: TrustedCatalog, ecosystem: str) -> EcosystemIndex | None:
    key = catalog.resolve_ecosystem(ecosystem)
    return None if key is None else build_index(catalog, key)


def build_index(catalog: TrustedCatalog, key: str) -> EcosystemIndex:
    """Build the normalized, skeleton, and length indexes for ``key``."""
    entry = catalog.ecosystems[key]
    trusted = sorted({normalize_name(p, entry.normalization) for p in entry.packages})
    by_skeleton: dict[str, str] = {}
    by_deletion: defaultdict[str, list[str]] = defaultdict(list)
    for name in trusted:
        by_skeleton.setdefault(confusable_skeleton(name, catalog.homoglyphs), name)
        for variant in deletion_variants(name, max_distance_for(len(name))):
            by_deletion[variant].append(name)
    anchors = catalog.hallucination.anchors.get(key, ())
    return EcosystemIndex(
        ecosystem=key,
        normalization=entry.normalization,
        trusted=frozenset(trusted),
        by_skeleton=MappingProxyType(by_skeleton),
        by_deletion=MappingProxyType({k: tuple(v) for k, v in by_deletion.items()}),
        longest=max(len(name) for name in trusted),
        anchors=tuple(sorted(normalize_name(a, entry.normalization) for a in anchors)),
        homoglyphs=MappingProxyType(dict(catalog.homoglyphs)),
        suffixes=catalog.hallucination.suffixes,
        catalog_version=catalog.version,
    )


# --------------------------------------------------------------------------- #
# Name assessment
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class NameSignal:
    """A suspicious-name signal raised against a trusted package or anchor."""

    category: NameCategory
    signal: str
    severity: Severity
    matched: str
    distance: int | None
    evidence: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class NameAssessment:
    """Outcome of checking a single package name against the catalog."""

    ecosystem: str | None
    normalized: str
    trusted: bool
    signal: NameSignal | None


def assess_name(
    ecosystem: str, name: str, catalog: TrustedCatalog | None = None
) -> NameAssessment:
    """Classify ``name`` as trusted, typosquatted, hallucinated, or unknown."""
    return _assess_name(resolve_catalog(catalog), ecosystem, name)


@lru_cache(maxsize=_NAME_CACHE_SIZE)
def _assess_name(catalog: TrustedCatalog, ecosystem: str, name: str) -> NameAssessment:
    index = _catalog_index(catalog, ecosystem)
    if index is None:
        return NameAssessment(None, name.strip().lower(), False, None)
    normalized = normalize_name(name, index.normalization)
    if normalized in index.trusted:
        return NameAssessment(index.ecosystem, normalized, True, None)
    signal = (
        confusable_signal(index, normalized)
        or distance_signal(index, normalized)
        or hallucination_signal(index, normalized)
    )
    return NameAssessment(index.ecosystem, normalized, False, signal)


def confusable_signal(index: EcosystemIndex, normalized: str) -> NameSignal | None:
    """Detect separator and homoglyph spoofing of a trusted package."""
    skeleton = confusable_skeleton(normalized, index.homoglyphs)
    match = index.by_skeleton.get(skeleton)
    if not normalized or match is None:
        return None
    distance = damerau_levenshtein(normalized, match)
    if strip_separators(normalized) == strip_separators(match):
        reason = f"'{normalized}' differs from trusted '{match}' only by separators."
        return NameSignal(
            "typosquatting",
            "separator_confusion",
            "critical",
            match,
            distance,
            (reason,),
        )
    reason = (
        f"'{normalized}' renders like trusted '{match}' once visual confusables "
        "(digits, Cyrillic, or Greek lookalikes) are folded."
    )
    evidence = (reason, f"Raw Damerau-Levenshtein distance is {distance}.")
    return NameSignal(
        "typosquatting", "homoglyph", "critical", match, distance, evidence
    )


def closest_trusted(index: EcosystemIndex, normalized: str) -> tuple[int, str] | None:
    """Return ``(distance, name)`` of the closest trusted name within budget."""
    if len(normalized) > index.longest + _MAX_DISTANCE:
        return None
    candidates: set[str] = set()
    for variant in deletion_variants(normalized, _MAX_DISTANCE):
        candidates.update(index.by_deletion.get(variant, ()))
    best: tuple[int, str] | None = None
    for candidate in sorted(candidates):
        distance = damerau_levenshtein(normalized, candidate)
        budget = max_distance_for(len(candidate))
        if distance <= budget and (best is None or (distance, candidate) < best):
            best = (distance, candidate)
    return best


def distance_signal(index: EcosystemIndex, normalized: str) -> NameSignal | None:
    """Detect near-miss spellings of trusted names (distance <= 2)."""
    closest = closest_trusted(index, normalized)
    if closest is None:
        return None
    distance, match = closest
    evidence = [f"Damerau-Levenshtein distance {distance} from trusted '{match}'."]
    signal = "edit_distance"
    if is_adjacent_transposition(normalized, match):
        signal = "transposition"
        evidence.append("Name is the trusted name with two adjacent letters swapped.")
    severity: Severity = "critical" if distance == 1 else "high"
    return NameSignal(
        "typosquatting", signal, severity, match, distance, tuple(evidence)
    )


def matching_suffix(remainder: str, suffixes: Sequence[str]) -> str | None:
    """Return the longest hallucination suffix that terminates ``remainder``."""
    for suffix in sorted(suffixes, key=lambda item: (-len(item), item)):
        if remainder == suffix or remainder.endswith(f"-{suffix}"):
            return suffix
    return None


def hallucination_signal(index: EcosystemIndex, normalized: str) -> NameSignal | None:
    """Detect untrusted ``<anchor>-<generic suffix>`` AI-hallucination names."""
    hyphenated = _SEPARATORS.sub("-", normalized)
    for anchor in index.anchors:
        if not hyphenated.startswith(f"{anchor}-"):
            continue
        suffix = matching_suffix(hyphenated[len(anchor) + 1 :], index.suffixes)
        if suffix is None:
            continue
        evidence = (
            f"'{normalized}' is absent from the curated {index.ecosystem} registry "
            f"snapshot (catalog {index.catalog_version}).",
            f"Name pairs trusted anchor '{anchor}' with generic suffix '-{suffix}', "
            "a common AI-hallucinated dependency pattern.",
        )
        return NameSignal(
            "ai_slopsquatting", "hallucination_pattern", "high", anchor, None, evidence
        )
    return None


def name_finding(
    assessment: NameAssessment, package: str, ecosystem: str, node_id: str | None
) -> SecurityFinding | None:
    """Convert a name assessment into a :class:`SecurityFinding`, if suspicious."""
    signal = assessment.signal
    if signal is None:
        return None
    subject = node_id or f"{ecosystem}:{assessment.normalized}"
    if signal.category == "typosquatting":
        title = f"Possible typosquat of '{signal.matched}': {package}"
        remediation = (
            f"Replace '{package}' with the trusted '{signal.matched}' package, verify "
            "the publisher, and rotate any credentials exposed to the installed code."
        )
    else:
        title = f"Possible AI-hallucinated package: {package}"
        remediation = (
            f"Confirm '{package}' exists with a reputable maintainer before "
            f"installing; prefer official '{signal.matched}' APIs or a vetted "
            "extension and block unverified names in CI."
        )
    return SecurityFinding(
        id=f"{signal.category}:{subject}",
        category=signal.category,
        severity=signal.severity,
        signal=signal.signal,
        package=package,
        ecosystem=ecosystem,
        node_id=node_id,
        title=title,
        evidence=signal.evidence,
        remediation=remediation,
        matched_package=signal.matched,
        distance=signal.distance,
    )


def node_name_finding(
    node: DependencyNode, catalog: TrustedCatalog | None = None
) -> SecurityFinding | None:
    """Evaluate a graph node's package name against the trusted snapshot."""
    assessment = assess_name(node.ecosystem, node.name, catalog)
    return name_finding(assessment, node.name, node.ecosystem, node.id)


def check_packages(
    ecosystem: str,
    packages: Sequence[str],
    catalog: TrustedCatalog | None = None,
) -> SlopsquattingCheckResponse:
    """Evaluate raw package names directly against the offline detector."""
    catalog = resolve_catalog(catalog)
    canonical = catalog.resolve_ecosystem(ecosystem)
    label = canonical or ecosystem.strip().lower()
    results: list[PackageVerdict] = []
    for package in dict.fromkeys(name.strip() for name in packages):
        assessment = _assess_name(catalog, label, package)
        finding = name_finding(assessment, package, label, None)
        results.append(
            PackageVerdict(
                package=package,
                normalized=assessment.normalized,
                trusted=assessment.trusted,
                findings=() if finding is None else (finding,),
            )
        )
    return SlopsquattingCheckResponse(
        ecosystem=label,
        catalog_version=catalog.version,
        supported=canonical is not None,
        results=tuple(results),
    )


# --------------------------------------------------------------------------- #
# Mutable / unpinned references
# --------------------------------------------------------------------------- #

_Reason = tuple[str, Severity, str]


def mutable_references(catalog: TrustedCatalog | None = None) -> frozenset[str]:
    """Mutable tag and branch names from the trusted catalog."""
    return _mutable_references(resolve_catalog(catalog))


@lru_cache(maxsize=8)
def _mutable_references(catalog: TrustedCatalog) -> frozenset[str]:
    return frozenset(ref.lower() for ref in catalog.mutable_references)


def has_digest(node: DependencyNode) -> bool:
    """Return ``True`` for pinned nodes addressed by a content digest."""
    fields = (node.id, node.version or "", node.purl or "", node.source or "")
    return node.pinned and any("sha256:" in value.lower() for value in fields)


def range_specifier(node: DependencyNode) -> str | None:
    """Return the version or constraint tag of ``node`` that denotes a range."""
    for value in (node.version, node.tag):
        if value and _VERSION_RANGE.search(value):
            return value
    return None


def mutable_reasons(
    node: DependencyNode, catalog: TrustedCatalog | None = None
) -> list[_Reason]:
    """Collect every reason why ``node`` resolves to a moving target."""
    mutable = mutable_references(catalog)
    tag = (node.tag or "").lower()
    version = (node.version or "").lower()
    reasons: list[_Reason] = []
    if tag in mutable:
        reasons.append(
            (
                "mutable_tag",
                "high",
                f"Tag ':{node.tag}' is mutable and can be re-pushed.",
            )
        )
    if version in mutable and version != tag:
        reasons.append(
            (
                "mutable_branch_ref",
                "high",
                f"Reference '@{node.version}' tracks a moving branch.",
            )
        )
    spec = range_specifier(node)
    if spec is not None:
        reasons.append(
            (
                "version_range",
                "medium",
                f"Specifier '{spec}' is a range, not a release.",
            )
        )
    if not reasons and not node.pinned:
        reasons.append(_unpinned_reason(node))
    return reasons


def _unpinned_reason(node: DependencyNode) -> _Reason:
    if node.tag:
        return (
            "tag_without_digest",
            "medium",
            f"Tag ':{node.tag}' is not pinned by digest.",
        )
    return (
        "unpinned",
        "medium",
        "No immutable version, lock hash, or digest is recorded.",
    )


def mutable_reference_finding(
    node: DependencyNode, catalog: TrustedCatalog | None = None
) -> SecurityFinding | None:
    """Flag unpinned nodes and mutable tags/refs (``:latest``, ``@main``, ranges)."""
    if has_digest(node):
        return None
    reasons = mutable_reasons(node, catalog)
    if not reasons:
        return None
    signal, severity, _ = reasons[0]
    reference = node.tag or node.version or "unversioned"
    return SecurityFinding(
        id=f"mutable_reference:{node.id}",
        category="mutable_reference",
        severity=severity,
        signal=signal,
        package=node.name,
        ecosystem=node.ecosystem,
        node_id=node.id,
        title=f"Mutable reference: {node.name}@{reference}",
        evidence=tuple(reason[2] for reason in reasons),
        remediation=(
            f"Pin '{node.name}' to an exact released version or content digest "
            "(for example 'image@sha256:...') and update it via reviewed automation."
        ),
    )
