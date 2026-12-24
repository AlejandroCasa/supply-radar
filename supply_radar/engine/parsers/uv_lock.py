"""Offline parser for ``uv.lock`` TOML lockfiles."""

from __future__ import annotations

import re
import tomllib
from dataclasses import replace
from typing import Any

from supply_radar.engine.models import (
    InputFormat,
    PackageRecord,
    ParsedGraph,
    SupplyParseError,
)
from supply_radar.engine.parsers._common import direct_source_url, optional_str
from supply_radar.engine.purl import purl_for

_ECOSYSTEM = "pypi"
_ROOT_SOURCE_KEYS = ("editable", "virtual")
_DEV_TABLE = "dev-dependencies"
_GROUP_TABLES = ("optional-dependencies", _DEV_TABLE)
_NAME_SEPARATORS = re.compile(r"[-_.]+")
# Source kinds that download a distribution whose hashes uv records.
_HASHED_SOURCES = frozenset({"registry", "url"})


def parse_uv_lock(content: str) -> ParsedGraph:
    """Parse a ``uv.lock`` document into a directed dependency graph."""
    entries = _package_entries(_load_toml(content))
    graph = ParsedGraph(InputFormat.UV_LOCK)
    index = _register_packages(graph, entries)
    prod_edges: set[tuple[str, str]] = set()
    for entry in entries:
        prod_edges |= _link_dependencies(graph, index, entry)
    _mark_dev_only(graph, prod_edges)
    return graph


def normalize_name(name: str) -> str:
    """Return the PEP 503 normalized form of a Python distribution name."""
    return _NAME_SEPARATORS.sub("-", name).lower()


def _load_toml(content: str) -> dict[str, Any]:
    try:
        return tomllib.loads(content)
    except tomllib.TOMLDecodeError as exc:
        raise SupplyParseError(f"Invalid uv.lock TOML: {exc}.") from exc


def _package_entries(document: dict[str, Any]) -> list[dict[str, Any]]:
    entries = _named_tables(document.get("package"))
    if not entries:
        raise SupplyParseError("uv.lock contains no [[package]] entries.")
    return entries


def _named_tables(value: object) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [
        item
        for item in value
        if isinstance(item, dict) and optional_str(item.get("name")) is not None
    ]


def _node_id(entry: dict[str, Any]) -> str:
    name = str(entry["name"])
    version = optional_str(entry.get("version"))
    return f"pypi:{name}@{version}" if version else f"pypi:{name}"


def _source_label(source: object) -> str | None:
    if not isinstance(source, dict) or not source:
        return None
    key, value = next(iter(source.items()))
    return f"{key}:{value}"


def _is_root(entry: dict[str, Any]) -> bool:
    source = entry.get("source")
    return isinstance(source, dict) and any(key in source for key in _ROOT_SOURCE_KEYS)


def _distributions(entry: dict[str, Any]) -> tuple[dict[str, Any] | None, list[Any]]:
    sdist = entry.get("sdist")
    wheels = entry.get("wheels")
    return (
        sdist if isinstance(sdist, dict) else None,
        [w for w in wheels if isinstance(w, dict)] if isinstance(wheels, list) else [],
    )


def uv_direct_url(source: object) -> str | None:
    """Return the git repository or remote archive of a ``uv.lock`` source table."""
    table = source if isinstance(source, dict) else {}
    git = optional_str(table.get("git"))
    if git is not None:
        return git if git.startswith("git") else f"git+{git}"
    return direct_source_url(table.get("url"))


def _with_signals(record: PackageRecord, entry: dict[str, Any]) -> PackageRecord:
    """Hash / sdist-only metadata for registry and URL-sourced distributions."""
    source = entry.get("source")
    kinds = set(source) if isinstance(source, dict) else set()
    if not kinds & _HASHED_SOURCES:
        return replace(record, direct_url=uv_direct_url(source))
    sdist, wheels = _distributions(entry)
    files = [*wheels, sdist] if sdist is not None else wheels
    return replace(
        record,
        has_integrity=any(optional_str(item.get("hash")) for item in files),
        direct_url=uv_direct_url(source),
        sdist_only=sdist is not None and not wheels,
    )


def _to_record(entry: dict[str, Any]) -> PackageRecord:
    name = str(entry["name"])
    version = optional_str(entry.get("version"))
    purl = purl_for(_ECOSYSTEM, name, version)
    return _with_signals(_base_record(entry, name, version, purl), entry)


def _base_record(
    entry: dict[str, Any], name: str, version: str | None, purl: str | None
) -> PackageRecord:
    return PackageRecord(
        id=_node_id(entry),
        name=name,
        version=version,
        ecosystem=_ECOSYSTEM,
        pinned=version is not None,
        source=_source_label(entry.get("source")),
        purl=purl,
    )


def _register_packages(
    graph: ParsedGraph, entries: list[dict[str, Any]]
) -> dict[str, list[str]]:
    index: dict[str, list[str]] = {}
    for entry in entries:
        record = _to_record(entry)
        if record.id not in graph.packages:
            index.setdefault(normalize_name(record.name), []).append(record.id)
        graph.add_package(record)
        if _is_root(entry):
            graph.add_root(record.id)
    return index


def _dependency_specs(entry: dict[str, Any]) -> list[tuple[dict[str, Any], bool]]:
    """Return ``(spec, is_dev)`` pairs; only ``dev-dependencies`` are dev."""
    specs = [(spec, False) for spec in _named_tables(entry.get("dependencies"))]
    for table in _GROUP_TABLES:
        groups = entry.get(table)
        if isinstance(groups, dict):
            is_dev = table == _DEV_TABLE
            for group in groups.values():
                specs.extend((spec, is_dev) for spec in _named_tables(group))
    return specs


def _resolve(index: dict[str, list[str]], spec: dict[str, Any]) -> str | None:
    candidates = index.get(normalize_name(str(spec["name"])), [])
    version = optional_str(spec.get("version"))
    for candidate in candidates:
        if version is not None and candidate.endswith(f"@{version}"):
            return candidate
    return candidates[0] if candidates else None


def _link_dependencies(
    graph: ParsedGraph, index: dict[str, list[str]], entry: dict[str, Any]
) -> set[tuple[str, str]]:
    """Add every dependency edge of ``entry``; return the production edges."""
    source_id = _node_id(entry)
    prod_edges: set[tuple[str, str]] = set()
    for spec, is_dev in _dependency_specs(entry):
        target = _resolve(index, spec)
        if target is None:
            graph.warn(
                f"Unresolved uv.lock dependency '{spec['name']}' of '{entry['name']}'."
            )
            continue
        graph.add_edge(source_id, target)
        if not is_dev:
            prod_edges.add((source_id, target))
    return prod_edges


def reachable_from(roots: list[str], edges: set[tuple[str, str]]) -> set[str]:
    """Return ``roots`` plus every node reachable over ``edges`` (cycle-safe)."""
    children: dict[str, list[str]] = {}
    for source, target in edges:
        children.setdefault(source, []).append(target)
    seen = set(roots)
    stack = list(roots)
    while stack:
        for child in children.get(stack.pop(), ()):
            if child not in seen:
                seen.add(child)
                stack.append(child)
    return seen


def _mark_dev_only(graph: ParsedGraph, prod_edges: set[tuple[str, str]]) -> None:
    """Mark packages reachable from the roots only via dev groups as ``dev``."""
    if not graph.roots:
        return
    production = reachable_from(graph.roots, prod_edges)
    for node_id in sorted(reachable_from(graph.roots, graph.edges) - production):
        graph.packages[node_id] = replace(graph.packages[node_id], scope="dev")
