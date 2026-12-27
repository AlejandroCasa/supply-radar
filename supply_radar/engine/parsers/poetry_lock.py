"""Offline parser for Poetry ``poetry.lock`` TOML lockfiles.

Every ``[[package]]`` table becomes a ``pypi`` node linked to the packages
named in its ``[package.dependencies]`` table. ``category = "dev"`` (Poetry
1.x) or a ``groups`` list without ``main`` (Poetry 2.x) marks dev-only
packages. Poetry records no project root, so a synthetic ``poetry.lock`` root
adopts every package that no other package depends on.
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
from supply_radar.engine.parsers.uv_lock import normalize_name
from supply_radar.engine.purl import purl_for

_LABEL = "poetry.lock"
# Sources pinned by commit or local path: no distribution hashes apply.
_UNHASHED_SOURCES = frozenset({"git", "directory", "file"})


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
    legacy_files = mapping(mapping(document.get("metadata")).get("files"))
    index: dict[str, str] = {}
    for entry in entries:
        record = _with_signals(_record(entry), entry, legacy_files)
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
        purl=purl_for("pypi", normalized, version),
        scope=poetry_scope(entry),
    )


def poetry_files(
    entry: dict[str, Any], legacy_files: dict[str, Any]
) -> list[dict[str, Any]]:
    """Distribution files: inline ``files`` (Poetry 1.5+) or ``[metadata.files]``."""
    files = table_list(entry.get("files"))
    return files or table_list(legacy_files.get(str(entry["name"]).strip()))


def poetry_direct_url(entry: dict[str, Any]) -> str | None:
    """Return the git repository or remote archive a Poetry package installs from."""
    source = mapping(entry.get("source"))
    url = optional_str(source.get("url"))
    if url is None:
        return None
    if source.get("type") == "git":
        reference = optional_str(source.get("resolved_reference"))
        git_url = url if url.startswith("git") else f"git+{url}"
        return f"{git_url}#{reference}" if reference else git_url
    return direct_source_url(url) if source.get("type") == "url" else None


def _with_signals(
    record: PackageRecord, entry: dict[str, Any], legacy_files: dict[str, Any]
) -> PackageRecord:
    if mapping(entry.get("source")).get("type") in _UNHASHED_SOURCES:
        return replace(record, direct_url=poetry_direct_url(entry))
    files = poetry_files(entry, legacy_files)
    names = [str(item.get("file", "")) for item in files]
    return replace(
        record,
        has_integrity=any(optional_str(item.get("hash")) for item in files),
        direct_url=poetry_direct_url(entry),
        sdist_only=bool(names) and not any(n.endswith(".whl") for n in names),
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
