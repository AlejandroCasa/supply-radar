"""Offline parser for SPDX 2.x JSON SBOMs (``spdxVersion: SPDX-2.2 / 2.3``).

Packages become nodes keyed by ``SPDXID``; their ecosystem is derived from the
``purl`` external reference. ``DESCRIBES`` (or ``documentDescribes``) marks the
graph roots, and dependency relationships become edges -- forward for
``DEPENDS_ON`` / ``CONTAINS`` / ``HAS_PREREQUISITE`` and reversed for the
``*_DEPENDENCY_OF`` / ``CONTAINED_BY`` / ``PREREQUISITE_FOR`` family.
"""

from __future__ import annotations

from typing import Any

from supply_radar.engine.models import (
    InputFormat,
    PackageRecord,
    ParsedGraph,
    SupplyParseError,
)
from supply_radar.engine.parsers._common import (
    link_orphans_to_root,
    load_json_object,
    optional_str,
    table_list,
)
from supply_radar.engine.parsers.cyclonedx import (
    ecosystem_from_purl,
    is_pinned_version,
)
from supply_radar.engine.purl import canonical_purl

_DOCUMENT = "SPDXRef-DOCUMENT"
_UNKNOWN = frozenset({"NOASSERTION", "NONE"})
_CONTAINER_ECOSYSTEMS = frozenset({"docker", "oci"})
_FORWARD = frozenset({"DEPENDS_ON", "CONTAINS", "HAS_PREREQUISITE"})
_REVERSE_SCOPES: dict[str, str | None] = {
    "DEPENDENCY_OF": None,
    "RUNTIME_DEPENDENCY_OF": None,
    "PROVIDED_DEPENDENCY_OF": None,
    "CONTAINED_BY": None,
    "PREREQUISITE_FOR": None,
    "DEV_DEPENDENCY_OF": "dev",
    "TEST_DEPENDENCY_OF": "dev",
    "BUILD_DEPENDENCY_OF": "build",
    "OPTIONAL_DEPENDENCY_OF": "optional",
}

Relationship = tuple[str, str, str]


def parse_spdx(content: str) -> ParsedGraph:
    """Parse an SPDX 2.x JSON SBOM into a directed dependency graph."""
    document = load_json_object(content, "SPDX")
    _validate_header(document)
    relationships = _relationships(document.get("relationships"))
    scopes = _scopes(relationships)
    graph = ParsedGraph(InputFormat.SPDX_JSON)
    for package in table_list(document.get("packages")):
        record = package_record(package, scopes)
        if record is not None:
            graph.add_package(record)
    for root in _described(document, relationships):
        _add_root(graph, root)
    for relationship in relationships:
        _link(graph, relationship)
    if len(graph.roots) == 1:
        link_orphans_to_root(graph, graph.roots[0])
    return graph


def _validate_header(document: dict[str, Any]) -> None:
    version = optional_str(document.get("spdxVersion"))
    if version is None or not version.startswith("SPDX-2."):
        raise SupplyParseError(f"Unsupported SPDX spdxVersion: {version!r}.")


def _known(value: object) -> str | None:
    text = optional_str(value)
    return None if text is None or text.upper() in _UNKNOWN else text


def _relationships(raw: object) -> list[Relationship]:
    result: list[Relationship] = []
    for item in table_list(raw):
        source = optional_str(item.get("spdxElementId"))
        kind = optional_str(item.get("relationshipType"))
        target = _known(item.get("relatedSpdxElement"))
        if source and kind and target:
            result.append((source, kind.upper(), target))
    return result


def _scopes(relationships: list[Relationship]) -> dict[str, str]:
    scopes: dict[str, str] = {}
    for source, kind, _ in relationships:
        scope = _REVERSE_SCOPES.get(kind)
        if scope is not None:
            scopes.setdefault(source, scope)
    return scopes


def package_purl(package: dict[str, Any]) -> str | None:
    """Return the first ``purl`` package-manager external reference."""
    for ref in table_list(package.get("externalRefs")):
        if str(ref.get("referenceType", "")).lower() == "purl":
            locator = optional_str(ref.get("referenceLocator"))
            if locator is not None:
                return locator
    return None


def _license(package: dict[str, Any]) -> str | None:
    return _known(package.get("licenseConcluded")) or _known(
        package.get("licenseDeclared")
    )


def package_record(
    package: dict[str, Any], scopes: dict[str, str]
) -> PackageRecord | None:
    """Convert an SPDX package object into a ``PackageRecord``."""
    spdx_id = optional_str(package.get("SPDXID"))
    name = optional_str(package.get("name"))
    if spdx_id is None or name is None:
        return None
    version = _known(package.get("versionInfo"))
    purl = package_purl(package)
    ecosystem = ecosystem_from_purl(purl)
    return PackageRecord(
        id=spdx_id,
        name=name,
        version=version,
        ecosystem=ecosystem,
        license=_license(package),
        pinned=is_pinned_version(version, purl),
        tag=version if ecosystem in _CONTAINER_ECOSYSTEMS else None,
        source=_known(package.get("downloadLocation")),
        purl=canonical_purl(ecosystem, name, version, purl),
        scope=scopes.get(spdx_id),
    )


def _described(
    document: dict[str, Any], relationships: list[Relationship]
) -> list[str]:
    raw = document.get("documentDescribes")
    described = [str(item) for item in raw] if isinstance(raw, list) else []
    for source, kind, target in relationships:
        if kind == "DESCRIBES" and source == _DOCUMENT:
            described.append(target)
        elif kind == "DESCRIBED_BY" and target == _DOCUMENT:
            described.append(source)
    return list(dict.fromkeys(described))


def _add_root(graph: ParsedGraph, node_id: str) -> None:
    if node_id in graph.packages:
        graph.add_root(node_id)
    else:
        graph.warn(f"SPDX document describes unknown element '{node_id}'.")


def _link(graph: ParsedGraph, relationship: Relationship) -> None:
    source, kind, target = relationship
    if kind in _FORWARD:
        edge = (source, target)
    elif kind in _REVERSE_SCOPES:
        edge = (target, source)
    else:
        return
    if edge[0] in graph.packages and edge[1] in graph.packages:
        graph.add_edge(*edge)
        return
    graph.warn(f"Ignored SPDX relationship '{source}' {kind} '{target}'.")
