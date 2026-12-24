"""Offline parser for npm ``package-lock.json`` lockfiles (v1, v2, and v3)."""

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
    direct_source_url,
    load_json_object,
    mapping,
    optional_str,
)

_ECOSYSTEM = "npm"
_MODULES = "node_modules/"
_SUPPORTED_VERSIONS = frozenset({1, 2, 3})
_DEPENDENCY_FIELDS = ("dependencies", "optionalDependencies", "peerDependencies")
_ROOT_FIELDS = (*_DEPENDENCY_FIELDS, "devDependencies")
_LIFECYCLE_SCRIPTS = ("preinstall", "install", "postinstall")
_REMOTE = ("http://", "https://")


def parse_package_lock(content: str) -> ParsedGraph:
    """Parse a ``package-lock.json`` document into a directed dependency graph."""
    document = load_json_object(content, "package-lock.json")
    _validate_version(document)
    packages = _packages_map(document)
    graph = ParsedGraph(InputFormat.PACKAGE_LOCK)
    path_ids = _register(graph, packages, document)
    for path, entry in packages.items():
        if path in path_ids and entry.get("link") is not True:
            _link(graph, packages, path_ids, path)
    return graph


def _validate_version(document: dict[str, Any]) -> None:
    version = document.get("lockfileVersion")
    if version not in _SUPPORTED_VERSIONS:
        raise SupplyParseError(
            f"Unsupported package-lock.json lockfileVersion: {version!r}."
        )


def _packages_map(document: dict[str, Any]) -> dict[str, dict[str, Any]]:
    packages = document.get("packages")
    if isinstance(packages, dict) and packages:
        return {
            str(path): entry
            for path, entry in packages.items()
            if isinstance(entry, dict)
        }
    legacy = document.get("dependencies")
    if isinstance(legacy, dict) and legacy:
        return _from_legacy(document, legacy)
    raise SupplyParseError("package-lock.json has no 'packages' or 'dependencies'.")


def _string_map(value: object) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(key): str(spec) for key, spec in value.items()}


def _from_legacy(
    document: dict[str, Any], legacy: dict[str, Any]
) -> dict[str, dict[str, Any]]:
    """Convert a v1 nested ``dependencies`` tree into the v2+ path map."""
    result: dict[str, dict[str, Any]] = {}
    stack: list[tuple[str, dict[str, Any]]] = [("", legacy)]
    while stack:
        prefix, dependencies = stack.pop()
        for name, entry in dependencies.items():
            if not isinstance(entry, dict):
                continue
            path = f"{prefix}/{_MODULES}{name}" if prefix else f"{_MODULES}{name}"
            result[path] = {
                "version": entry.get("version"),
                "resolved": entry.get("resolved"),
                "integrity": entry.get("integrity"),
                "dependencies": _string_map(entry.get("requires")),
                "dev": entry.get("dev"),
                "optional": entry.get("optional"),
            }
            nested = entry.get("dependencies")
            if isinstance(nested, dict):
                stack.append((path, nested))
    result[""] = {
        "name": document.get("name"),
        "version": document.get("version"),
        "dependencies": _legacy_root_dependencies(result),
    }
    return result


def _legacy_root_dependencies(result: dict[str, dict[str, Any]]) -> dict[str, str]:
    """Treat hoisted v1 packages that nobody else requires as direct deps."""
    required = {name for entry in result.values() for name in entry["dependencies"]}
    top_level = (path[len(_MODULES) :] for path in result if path.count(_MODULES) == 1)
    return {name: "*" for name in sorted(top_level) if name not in required}


def package_name(path: str, entry: dict[str, Any]) -> str:
    """Derive a package name from its ``node_modules`` install path."""
    index = path.rfind(_MODULES)
    if index >= 0:
        return path[index + len(_MODULES) :]
    return optional_str(entry.get("name")) or path


def _license(value: object) -> str | None:
    if isinstance(value, dict):
        return optional_str(value.get("type"))
    return optional_str(value)


def npm_scope(entry: dict[str, Any]) -> str | None:
    """Return ``dev`` / ``optional`` from npm's ``dev`` / ``optional`` flags.

    ``devOptional`` packages are optional dependencies of a production package
    (npm sets ``dev`` only when strictly dev-only), so they stay ``optional``.
    """
    if entry.get("dev") is True:
        return "dev"
    if entry.get("optional") is True or entry.get("devOptional") is True:
        return "optional"
    return None


def _record(name: str, entry: dict[str, Any]) -> PackageRecord:
    version = optional_str(entry.get("version"))
    return PackageRecord(
        id=f"npm:{name}@{version}" if version else f"npm:{name}",
        name=name,
        version=version,
        ecosystem=_ECOSYSTEM,
        license=_license(entry.get("license")),
        pinned=version is not None,
        source=optional_str(entry.get("resolved")),
        purl=f"pkg:npm/{name}@{version}" if version else None,
        scope=npm_scope(entry),
    )


def npm_integrity(entry: dict[str, Any]) -> bool | None:
    """``True``/``False`` for remote tarballs; ``None`` for VCS/local/bundled."""
    if optional_str(entry.get("integrity")) is not None:
        return True
    resolved = (optional_str(entry.get("resolved")) or "").lower()
    if entry.get("inBundle") is True or not resolved.startswith(_REMOTE):
        return None
    return False


def npm_install_scripts(entry: dict[str, Any]) -> tuple[str, ...]:
    """Return the lifecycle install hooks an npm lockfile entry declares."""
    scripts = mapping(entry.get("scripts"))
    names = tuple(name for name in _LIFECYCLE_SCRIPTS if name in scripts)
    if names:
        return names
    return ("hasInstallScript",) if entry.get("hasInstallScript") is True else ()


def _with_signals(record: PackageRecord, entry: dict[str, Any]) -> PackageRecord:
    return replace(
        record,
        has_integrity=npm_integrity(entry),
        direct_url=direct_source_url(entry.get("resolved")),
        install_scripts=npm_install_scripts(entry),
    )


def _root_name(entry: dict[str, Any], document: dict[str, Any]) -> str:
    return (
        optional_str(entry.get("name")) or optional_str(document.get("name")) or "root"
    )


def _register(
    graph: ParsedGraph,
    packages: dict[str, dict[str, Any]],
    document: dict[str, Any],
) -> dict[str, str]:
    path_ids: dict[str, str] = {}
    for path in sorted(packages):
        entry = packages[path]
        if entry.get("link") is True:
            continue
        if path == "":
            record = _record(_root_name(entry, document), entry)
        else:
            record = _with_signals(_record(package_name(path, entry), entry), entry)
        path_ids[path] = graph.add_package(record)
    if "" in path_ids:
        graph.add_root(path_ids[""])
    _alias_links(packages, path_ids)
    return path_ids


def _alias_links(packages: dict[str, dict[str, Any]], path_ids: dict[str, str]) -> None:
    """Map workspace ``link`` entries onto the node of their resolved target."""
    for path, entry in packages.items():
        target = entry.get("resolved")
        if entry.get("link") is True and isinstance(target, str) and target in path_ids:
            path_ids[path] = path_ids[target]


def _dependency_names(entry: dict[str, Any], fields: tuple[str, ...]) -> list[str]:
    names: dict[str, None] = {}
    for field_name in fields:
        names.update(dict.fromkeys(_string_map(entry.get(field_name))))
    return list(names)


def resolve_module_path(
    packages: dict[str, dict[str, Any]], base: str, name: str
) -> str | None:
    """Resolve ``name`` from ``base`` using Node's nested ``node_modules`` lookup."""
    current = base
    while True:
        candidate = f"{current}/{_MODULES}{name}" if current else f"{_MODULES}{name}"
        if candidate in packages:
            return candidate
        if not current:
            return None
        index = current.rfind(f"/{_MODULES}")
        current = current[:index] if index >= 0 else ""


def _link(
    graph: ParsedGraph,
    packages: dict[str, dict[str, Any]],
    path_ids: dict[str, str],
    path: str,
) -> None:
    fields = _ROOT_FIELDS if path == "" else _DEPENDENCY_FIELDS
    for name in _dependency_names(packages[path], fields):
        target = resolve_module_path(packages, path, name)
        if target is None or target not in path_ids:
            graph.warn(f"Unresolved npm dependency '{name}' of '{path or 'root'}'.")
            continue
        graph.add_edge(path_ids[path], path_ids[target])
