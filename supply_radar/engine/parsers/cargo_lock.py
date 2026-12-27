"""Offline parser for Rust ``Cargo.lock`` TOML lockfiles (v1 through v4).

Each ``[[package]]`` becomes a ``cargo`` node. Packages without a ``source``
are local workspace members and become graph roots. Dependency strings use
``"name"``, ``"name version"`` or ``"name version (source)"`` and resolve to
the exact locked package.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from supply_radar.engine.models import (
    InputFormat,
    PackageRecord,
    ParsedGraph,
    SupplyParseError,
)
from supply_radar.engine.parsers._common import (
    add_synthetic_root,
    direct_source_url,
    link_orphans_to_root,
    load_toml_document,
    mapping,
    optional_str,
    table_list,
)
from supply_radar.engine.purl import purl_for

_LABEL = "Cargo.lock"
_REGISTRY_PREFIXES = ("registry+", "sparse+")


def parse_cargo_lock(content: str) -> ParsedGraph:
    """Parse a ``Cargo.lock`` document into a directed dependency graph."""
    document = load_toml_document(content, _LABEL)
    entries = [
        entry
        for entry in table_list(document.get("package"))
        if optional_str(entry.get("name")) is not None
    ]
    if not entries:
        raise SupplyParseError("Cargo.lock contains no [[package]] entries.")
    graph = ParsedGraph(InputFormat.CARGO_LOCK)
    legacy = mapping(document.get("metadata"))
    index: dict[str, list[tuple[str | None, str]]] = {}
    for entry in entries:
        record = _with_signals(_record(entry), entry, legacy)
        if record.id not in graph.packages:
            index.setdefault(record.name, []).append((record.version, record.id))
        graph.add_package(record)
        if record.source is None:
            graph.add_root(record.id)
    for entry in entries:
        _link(graph, index, entry)
    if not graph.roots:
        link_orphans_to_root(
            graph, add_synthetic_root(graph, "cargo-lockfile:root", _LABEL)
        )
    return graph


def _record(entry: dict[str, Any]) -> PackageRecord:
    name = str(entry["name"]).strip()
    version = optional_str(entry.get("version"))
    return PackageRecord(
        id=f"cargo:{name}@{version}" if version else f"cargo:{name}",
        name=name,
        version=version,
        ecosystem="cargo",
        pinned=version is not None,
        source=optional_str(entry.get("source")),
        purl=purl_for("cargo", name, version),
    )


def cargo_has_checksum(entry: dict[str, Any], legacy: dict[str, Any]) -> bool:
    """Inline ``checksum`` (v2+) or a v1 ``[metadata]`` ``checksum ...`` key."""
    if optional_str(entry.get("checksum")) is not None:
        return True
    key = f"checksum {entry['name']} {entry.get('version')} ({entry.get('source')})"
    return optional_str(legacy.get(key)) is not None


def _with_signals(
    record: PackageRecord, entry: dict[str, Any], legacy: dict[str, Any]
) -> PackageRecord:
    """Registry crates must carry a checksum; git crates are direct sources."""
    source = record.source or ""
    if source.startswith(_REGISTRY_PREFIXES):
        return replace(record, has_integrity=cargo_has_checksum(entry, legacy))
    return replace(record, direct_url=direct_source_url(source))


def parse_dependency(spec: str) -> tuple[str, str | None]:
    """Split ``"name [version] [(source)]"`` into ``(name, version)``."""
    parts = spec.split()
    version = parts[1] if len(parts) > 1 and not parts[1].startswith("(") else None
    return (parts[0] if parts else ""), version


def _resolve(
    index: dict[str, list[tuple[str | None, str]]], name: str, version: str | None
) -> str | None:
    candidates = index.get(name, [])
    for candidate_version, node_id in candidates:
        if version is not None and candidate_version == version:
            return node_id
    return candidates[0][1] if candidates else None


def _link(
    graph: ParsedGraph,
    index: dict[str, list[tuple[str | None, str]]],
    entry: dict[str, Any],
) -> None:
    source = _record(entry).id
    raw = entry.get("dependencies")
    for spec in raw if isinstance(raw, list) else []:
        name, version = parse_dependency(str(spec))
        target = _resolve(index, name, version)
        if target is None:
            graph.warn(f"Unresolved Cargo dependency '{spec}' of '{entry['name']}'.")
            continue
        graph.add_edge(source, target)
