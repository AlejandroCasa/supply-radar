"""Offline parser for Poetry ``poetry.lock`` TOML lockfiles.

Every ``[[package]]`` table becomes a ``pypi`` node linked to the packages
named in its ``[package.dependencies]`` table. ``category = "dev"`` (Poetry
1.x) or a ``groups`` list without ``main`` (Poetry 2.x) marks dev-only
packages. Poetry records no project root, so a synthetic ``poetry.lock`` root
adopts every package that no other package depends on.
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
    add_synthetic_root,
    link_orphans_to_root,
    load_toml_document,
    mapping,
    optional_str,
    table_list,
)
from supply_radar.engine.parsers.uv_lock import normalize_name

_LABEL = "poetry.lock"


def parse_poetry_lock(content: str) -> ParsedGraph:
    """Parse a ``poetry.lock`` document into a directed dependency graph."""
    document = load_toml_document(content, _LABEL)
    entries = [
        entry
        for entry in table_list(document.get("package"))
        if optional_str(entry.get("name")) is not None
    ]
    if not entries:
        raise SupplyParseError("poetry.lock contains no [[package]] entries.")
    graph = ParsedGraph(InputFormat.POETRY_LOCK)
    index: dict[str, str] = {}
    for entry in entries:
        record = _record(entry)
        index.setdefault(normalize_name(record.name), graph.add_package(record))
    for entry in entries:
        _link(graph, index, entry)
    root = add_synthetic_root(graph, "poetry-lockfile:root", _LABEL)
    link_orphans_to_root(graph, root)
    return graph


def poetry_scope(entry: dict[str, Any]) -> str | None:
    """Return ``dev`` / ``optional`` for non-production Poetry packages."""
    groups = entry.get("groups")
    if entry.get("category") == "dev":
        return "dev"
    if isinstance(groups, list) and groups and "main" not in groups:
        return "dev"
    return "optional" if entry.get("optional") is True else None


def _source(entry: dict[str, Any]) -> str | None:
    source = mapping(entry.get("source"))
    url = optional_str(source.get("url"))
    kind = optional_str(source.get("type"))
    if url and kind:
        return f"{kind}+{url}"
    return url or kind


def _record(entry: dict[str, Any]) -> PackageRecord:
    name = str(entry["name"]).strip()
    version = optional_str(entry.get("version"))
    normalized = normalize_name(name)
    return PackageRecord(
        id=f"pypi:{normalized}@{version}" if version else f"pypi:{normalized}",
        name=name,
        version=version,
        ecosystem="pypi",
        pinned=version is not None,
        source=_source(entry),
        purl=f"pkg:pypi/{normalized}@{version}" if version else None,
        scope=poetry_scope(entry),
    )


def _is_optional(spec: object) -> bool:
    if isinstance(spec, list):
        return all(_is_optional(item) for item in spec)
    return isinstance(spec, dict) and spec.get("optional") is True


def _link(graph: ParsedGraph, index: dict[str, str], entry: dict[str, Any]) -> None:
    source = index[normalize_name(str(entry["name"]).strip())]
    for name, spec in sorted(mapping(entry.get("dependencies")).items()):
        target = index.get(normalize_name(str(name)))
        if target is not None:
            graph.add_edge(source, target)
        elif not _is_optional(spec):
            graph.warn(f"Unresolved poetry dependency '{name}' of '{entry['name']}'.")
