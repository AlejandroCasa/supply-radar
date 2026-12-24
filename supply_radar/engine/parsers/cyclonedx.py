"""Offline parser for CycloneDX 1.5 / 1.6 JSON SBOMs."""

from __future__ import annotations

from collections import deque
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
)
from supply_radar.engine.purl import canonical_purl, try_parse_purl

_SUPPORTED_SPECS = frozenset({"1.5", "1.6"})
_CONTAINER_ECOSYSTEMS = frozenset({"docker", "oci"})
_MUTABLE_VERSIONS = frozenset({"latest", "main", "master", "stable", "edge", "*"})
_RANGE_PREFIXES = ("^", "~", ">", "<", "=")
_DEV_PROPERTIES = frozenset({"cdx:npm:package:development", "cdx:dev", "dev"})


def parse_cyclonedx(content: str) -> ParsedGraph:
    """Parse a CycloneDX JSON SBOM into a directed dependency graph."""
    document = load_json_object(content, "CycloneDX")
    _validate_header(document)
    graph = ParsedGraph(InputFormat.CYCLONEDX_JSON)
    root_id = _register_root(graph, document.get("metadata"))
    for component in _iter_components(document.get("components")):
        record = component_record(component)
        if record is not None:
            graph.add_package(record)
    _link_dependencies(graph, document.get("dependencies"))
    if root_id is not None:
        link_orphans_to_root(graph, root_id)
    return graph


def _validate_header(document: dict[str, Any]) -> None:
    if document.get("bomFormat") != "CycloneDX":
        raise SupplyParseError("CycloneDX document must declare bomFormat 'CycloneDX'.")
    spec = document.get("specVersion")
    if spec not in _SUPPORTED_SPECS:
        raise SupplyParseError(f"Unsupported CycloneDX specVersion: {spec!r}.")


def _register_root(graph: ParsedGraph, metadata: object) -> str | None:
    if not isinstance(metadata, dict):
        return None
    component = metadata.get("component")
    record = component_record(component) if isinstance(component, dict) else None
    if record is None:
        return None
    graph.add_package(record)
    graph.add_root(record.id)
    return record.id


def _iter_components(raw: object) -> list[dict[str, Any]]:
    """Flatten top-level and nested ``components`` breadth-first."""
    pending: deque[object] = deque(raw if isinstance(raw, list) else [])
    found: list[dict[str, Any]] = []
    while pending:
        item = pending.popleft()
        if not isinstance(item, dict):
            continue
        found.append(item)
        nested = item.get("components")
        if isinstance(nested, list):
            pending.extend(nested)
    return found


def ecosystem_from_purl(purl: str | None) -> str:
    """Map a valid package URL onto its canonical graph ecosystem.

    ``pkg:golang`` becomes ``go``, ``pkg:docker`` / ``pkg:oci`` become ``oci``,
    and ``pkg:github`` becomes ``github-actions`` so SBOM nodes meet lockfile
    nodes and OSV advisories on the same key; invalid input is ``generic``.
    """
    parsed = try_parse_purl(purl)
    return "generic" if parsed is None else parsed.ecosystem


def is_pinned_version(version: str | None, purl: str | None) -> bool:
    """Return ``True`` when a component references an immutable version."""
    if purl is not None and "sha256:" in purl:
        return True
    if version is None:
        return False
    lowered = version.lower()
    return lowered not in _MUTABLE_VERSIONS and not lowered.startswith(_RANGE_PREFIXES)


def _license_value(item: object) -> str | None:
    if not isinstance(item, dict):
        return None
    expression = optional_str(item.get("expression"))
    if expression is not None:
        return expression
    license_info = item.get("license")
    if not isinstance(license_info, dict):
        return None
    return optional_str(license_info.get("id")) or optional_str(
        license_info.get("name")
    )


def licenses_expression(raw: object) -> str | None:
    """Combine CycloneDX ``licenses`` entries into a single SPDX-like string."""
    if not isinstance(raw, list):
        return None
    values = [value for value in map(_license_value, raw) if value is not None]
    return " AND ".join(dict.fromkeys(values)) or None


def _qualified_name(component: dict[str, Any], name: str) -> str:
    group = optional_str(component.get("group"))
    return f"{group}/{name}" if group else name


def _is_development(component: dict[str, Any]) -> bool:
    properties = component.get("properties")
    return isinstance(properties, list) and any(
        isinstance(item, dict)
        and item.get("name") in _DEV_PROPERTIES
        and str(item.get("value")).lower() == "true"
        for item in properties
    )


def component_scope(component: dict[str, Any]) -> str | None:
    """Map CycloneDX ``scope`` / dev properties onto a raw scope marker.

    ``excluded`` components (not part of the shipped runtime) and components
    flagged by a development property are ``dev``; ``optional`` stays
    ``optional``; ``required`` or an absent scope (the spec default) is prod.
    """
    scope = component.get("scope")
    if scope == "excluded" or _is_development(component):
        return "dev"
    return "optional" if scope == "optional" else None


def component_record(component: dict[str, Any]) -> PackageRecord | None:
    """Convert a CycloneDX component object into a ``PackageRecord``."""
    name = optional_str(component.get("name"))
    if name is None:
        return None
    version = optional_str(component.get("version"))
    purl = optional_str(component.get("purl"))
    fallback = f"{name}@{version}" if version else name
    ecosystem = ecosystem_from_purl(purl)
    qualified = _qualified_name(component, name)
    return PackageRecord(
        id=optional_str(component.get("bom-ref")) or purl or fallback,
        name=qualified,
        version=version,
        ecosystem=ecosystem,
        license=licenses_expression(component.get("licenses")),
        pinned=is_pinned_version(version, purl),
        tag=version if ecosystem in _CONTAINER_ECOSYSTEMS else None,
        source=optional_str(component.get("type")),
        purl=canonical_purl(ecosystem, qualified, version, purl),
        scope=component_scope(component),
    )


def _link_dependencies(graph: ParsedGraph, raw: object) -> None:
    entries = raw if isinstance(raw, list) else []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        ref = entry.get("ref")
        targets = entry.get("dependsOn")
        if isinstance(ref, str) and isinstance(targets, list):
            for target in targets:
                _add_known_edge(graph, ref, target)


def _add_known_edge(graph: ParsedGraph, source: str, target: object) -> None:
    if (
        isinstance(target, str)
        and source in graph.packages
        and target in graph.packages
    ):
        graph.add_edge(source, target)
        return
    graph.warn(f"Ignored CycloneDX dependency '{source}' -> '{target}' (unknown ref).")
