"""Offline parser for ``uv.lock`` TOML lockfiles."""

from __future__ import annotations

import re
import tomllib
from typing import Any

from supply_radar.engine.models import (
    InputFormat,
    PackageRecord,
    ParsedGraph,
    SupplyParseError,
)
from supply_radar.engine.parsers._common import optional_str

_ECOSYSTEM = "pypi"
_ROOT_SOURCE_KEYS = ("editable", "virtual")
_GROUP_TABLES = ("optional-dependencies", "dev-dependencies")
_NAME_SEPARATORS = re.compile(r"[-_.]+")


def parse_uv_lock(content: str) -> ParsedGraph:
    """Parse a ``uv.lock`` document into a directed dependency graph."""
    entries = _package_entries(_load_toml(content))
    graph = ParsedGraph(InputFormat.UV_LOCK)
    index = _register_packages(graph, entries)
    for entry in entries:
        _link_dependencies(graph, index, entry)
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


def _to_record(entry: dict[str, Any]) -> PackageRecord:
    name = str(entry["name"])
    version = optional_str(entry.get("version"))
    purl = f"pkg:pypi/{normalize_name(name)}@{version}" if version else None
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


def _dependency_specs(entry: dict[str, Any]) -> list[dict[str, Any]]:
    specs = _named_tables(entry.get("dependencies"))
    for table in _GROUP_TABLES:
        groups = entry.get(table)
        if isinstance(groups, dict):
            for group in groups.values():
                specs.extend(_named_tables(group))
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
) -> None:
    source_id = _node_id(entry)
    for spec in _dependency_specs(entry):
        target = _resolve(index, spec)
        if target is None:
            graph.warn(
                f"Unresolved uv.lock dependency '{spec['name']}' of '{entry['name']}'."
            )
            continue
        graph.add_edge(source_id, target)
