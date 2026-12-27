"""Offline parser for ``pnpm-lock.yaml`` lockfiles (v5.x, v6.x, and v9.x).

Each workspace importer becomes a root node that depends on its direct
``dependencies`` / ``devDependencies`` / ``optionalDependencies``; every
``packages`` (v5/v6) or ``snapshots`` (v9) entry becomes an npm node linked to
its own transitive dependencies. Peer-dependency suffixes such as
``1.0.0(react@18.2.0)`` or ``1.0.0_react@18.2.0`` collapse onto one node.
"""

from __future__ import annotations

import posixpath
import re
from typing import Any

from supply_radar.engine.models import (
    InputFormat,
    PackageRecord,
    ParsedGraph,
    SupplyParseError,
)
from supply_radar.engine.parsers._common import (
    direct_source_url,
    load_yaml_mapping,
    mapping,
    npm_purl,
    optional_str,
    split_npm_spec,
)

_LABEL = "pnpm-lock.yaml"
_IMPORTER_SECTIONS: tuple[tuple[str, str | None], ...] = (
    ("dependencies", None),
    ("optionalDependencies", "optional"),
    ("devDependencies", "dev"),
)
_PACKAGE_SECTIONS = ("dependencies", "optionalDependencies")
_LEGACY_KEY = re.compile(r"^(?P<name>(?:@[^/@]+/)?[^/@]+)/(?P<version>[^/]+)$")
_LOCAL_PROTOCOLS = ("link:", "workspace:")
_UNHASHED_TYPES = frozenset({"git", "directory"})


def parse_pnpm_lock(content: str) -> ParsedGraph:
    """Parse a ``pnpm-lock.yaml`` document into a directed dependency graph."""
    document = load_yaml_mapping(content, _LABEL)
    if optional_str(str(document.get("lockfileVersion") or "")) is None:
        raise SupplyParseError("pnpm-lock.yaml is missing 'lockfileVersion'.")
    importers = _importers(document)
    snapshots = _snapshots(document)
    graph = ParsedGraph(InputFormat.PNPM_LOCK)
    scopes = _direct_scopes(importers)
    for key, entry in sorted(snapshots.items()):
        graph.add_package(_record(key, entry, scopes))
    for key, entry in sorted(snapshots.items()):
        _link_package(graph, key, entry)
    for path, importer in sorted(importers.items()):
        _link_importer(graph, path, importer)
    return graph


def package_key(raw: str) -> tuple[str, str]:
    """Split a pnpm package key into ``(name, version)`` without peer suffixes."""
    stripped = raw.strip().lstrip("/")
    legacy = _LEGACY_KEY.match(stripped)
    if legacy is not None:
        return legacy["name"], strip_peer_suffix(legacy["version"])
    name, version = split_npm_spec(stripped)
    return name, strip_peer_suffix(version)


def strip_peer_suffix(version: str) -> str:
    """Remove a v6+/v9 ``(peer@x)`` or v5 ``_peer@x`` suffix from a version."""
    return version.split("(", 1)[0].split("_", 1)[0].strip()


def _importers(document: dict[str, Any]) -> dict[str, dict[str, Any]]:
    importers = mapping(document.get("importers"))
    if importers:
        return {str(path): mapping(entry) for path, entry in importers.items()}
    return {".": document}


def _snapshots(document: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Merge v9 ``snapshots`` (edges) with ``packages`` (metadata)."""
    packages = mapping(document.get("packages"))
    snapshots = mapping(document.get("snapshots")) or packages
    merged: dict[str, dict[str, Any]] = {}
    for key, entry in snapshots.items():
        name, version = package_key(str(key))
        meta = mapping(packages.get(f"{name}@{version}")) or mapping(packages.get(key))
        merged[str(key)] = {**meta, **mapping(entry)}
    return merged


def _reference(value: object) -> str | None:
    if isinstance(value, dict):
        return optional_str(value.get("version"))
    return optional_str(None if value is None else str(value))


def dependency_key(name: str, reference: str) -> str | None:
    """Return the ``name@version`` node key a dependency reference resolves to."""
    if reference.startswith(_LOCAL_PROTOCOLS):
        return None
    if reference.startswith("/") or (not reference[0].isdigit() and "@" in reference):
        alias_name, alias_version = package_key(reference)
        return f"{alias_name}@{alias_version}"
    return f"{name}@{strip_peer_suffix(reference)}"


def _direct_scopes(importers: dict[str, dict[str, Any]]) -> dict[str, str | None]:
    """Scope of each direct dependency; production wins over optional/dev."""
    scopes: dict[str, str | None] = {}
    for importer in importers.values():
        for section, scope in reversed(_IMPORTER_SECTIONS):
            for name, value in mapping(importer.get(section)).items():
                reference = _reference(value)
                key = dependency_key(str(name), reference) if reference else None
                if key is not None:
                    scopes[key] = scope
    return scopes


def _entry_scope(entry: dict[str, Any], fallback: str | None) -> str | None:
    if entry.get("dev") is True:
        return "dev"
    if entry.get("optional") is True:
        return "optional"
    return None if entry.get("dev") is False else fallback


def _node_id(name: str, version: str) -> str:
    return f"npm:{name}@{version}" if version else f"npm:{name}"


def pnpm_integrity(resolution: dict[str, Any]) -> bool | None:
    """``None`` for git/directory/local resolutions, else integrity presence."""
    if optional_str(resolution.get("integrity")) is not None:
        return True
    tarball = optional_str(resolution.get("tarball")) or ""
    if not resolution or resolution.get("type") in _UNHASHED_TYPES:
        return None
    return None if tarball.startswith("file:") else False


def pnpm_direct_url(resolution: dict[str, Any]) -> str | None:
    """Return the git repo or non-registry tarball a resolution points at."""
    repo = optional_str(resolution.get("repo"))
    if resolution.get("type") == "git" and repo is not None:
        commit = optional_str(resolution.get("commit"))
        url = repo if repo.startswith("git") else f"git+{repo}"
        return f"{url}#{commit}" if commit else url
    return direct_source_url(resolution.get("tarball"))


def _record(
    key: str, entry: dict[str, Any], scopes: dict[str, str | None]
) -> PackageRecord:
    name, version = package_key(key)
    resolution = mapping(entry.get("resolution"))
    return PackageRecord(
        has_integrity=pnpm_integrity(resolution),
        direct_url=pnpm_direct_url(resolution),
        install_scripts=("requiresBuild",) if entry.get("requiresBuild") else (),
        id=_node_id(name, version),
        name=name,
        version=version or None,
        ecosystem="npm",
        pinned=bool(version),
        source=optional_str(resolution.get("tarball"))
        or optional_str(resolution.get("integrity")),
        purl=npm_purl(name, version or None),
        scope=_entry_scope(entry, scopes.get(f"{name}@{version}")),
    )


def _link_package(graph: ParsedGraph, key: str, entry: dict[str, Any]) -> None:
    name, version = package_key(key)
    source = _node_id(name, version)
    for section in _PACKAGE_SECTIONS:
        for dep_name, value in mapping(entry.get(section)).items():
            _add_dependency(graph, source, str(dep_name), _reference(value))


def _add_dependency(
    graph: ParsedGraph, source: str, name: str, reference: str | None
) -> None:
    key = dependency_key(name, reference) if reference else None
    if key is None:
        return
    target = f"npm:{key}"
    if target in graph.packages:
        graph.add_edge(source, target)
        return
    graph.warn(f"Unresolved pnpm dependency '{key}' of '{source}'.")


def _importer_id(graph: ParsedGraph, path: str) -> str:
    normalized = posixpath.normpath(path or ".")
    record = PackageRecord(
        id=f"pnpm-importer:{normalized}",
        name="root" if normalized == "." else normalized,
        version=None,
        ecosystem="workspace",
        source=normalized,
    )
    node_id = graph.add_package(record)
    graph.add_root(node_id)
    return node_id


def _link_importer(graph: ParsedGraph, path: str, importer: dict[str, Any]) -> None:
    source = _importer_id(graph, path)
    for section, _ in _IMPORTER_SECTIONS:
        for name, value in mapping(importer.get(section)).items():
            reference = _reference(value)
            if reference is not None and reference.startswith("link:"):
                target = posixpath.join(path, reference.removeprefix("link:"))
                graph.add_edge(source, _importer_id(graph, target))
                continue
            _add_dependency(graph, source, str(name), reference)
