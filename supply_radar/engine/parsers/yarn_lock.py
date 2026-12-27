"""Offline parser for ``yarn.lock`` lockfiles (classic v1 text and Berry v2+ YAML).

Both formats map one or more ``name@range`` descriptors onto a resolved
version with its own ``dependencies``. Descriptors are indexed so every
dependency range resolves to exactly the entry Yarn would install. Classic
lockfiles carry no workspace information, so a synthetic ``yarn.lock`` root
adopts every package that no other package depends on.
"""

from __future__ import annotations

from dataclasses import dataclass, field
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
    load_yaml_mapping,
    mapping,
    npm_purl,
    optional_str,
    split_npm_spec,
)

_LABEL = "yarn.lock"
_DEPENDENCY_SECTIONS = ("dependencies", "optionalDependencies")
_BERRY_MARKER = "__metadata:"
_WORKSPACE = "@workspace:"
_FETCHED = ("http://", "https://", "npm:")


@dataclass(slots=True)
class YarnEntry:
    """A resolved ``yarn.lock`` entry and the descriptors that point at it."""

    descriptors: list[str]
    fields: dict[str, str] = field(default_factory=dict)
    dependencies: dict[str, str] = field(default_factory=dict)
    optional: set[str] = field(default_factory=set)


def parse_yarn_lock(content: str) -> ParsedGraph:
    """Parse a classic or Berry ``yarn.lock`` into a directed dependency graph."""
    entries = berry_entries(content) if is_berry(content) else classic_entries(content)
    entries = [entry for entry in entries if entry.descriptors and _entry_name(entry)]
    if not entries:
        raise SupplyParseError("yarn.lock contains no package entries.")
    graph = ParsedGraph(InputFormat.YARN_LOCK)
    index = _register(graph, entries)
    for entry in entries:
        _link(graph, index, entry)
    if not graph.roots:
        root = add_synthetic_root(graph, "yarn-lockfile:root", _LABEL)
        link_orphans_to_root(graph, root)
    return graph


def is_berry(content: str) -> bool:
    """Return ``True`` for Yarn Berry (v2+) YAML lockfiles."""
    return any(line.startswith(_BERRY_MARKER) for line in content.splitlines())


# ------------------------------------------------------------- classic (v1)


def _unquote(value: str) -> str:
    return value.strip().strip('"').strip("'")


def split_pair(line: str) -> tuple[str, str]:
    """Split a classic ``key value`` line, honouring a quoted key."""
    if line.startswith('"'):
        end = line.find('"', 1)
        if end > 0:
            return line[1:end], _unquote(line[end + 1 :])
    key, _, value = line.partition(" ")
    return _unquote(key.rstrip(":")), _unquote(value)


def _descriptors(header: str) -> list[str]:
    return [_unquote(part) for part in header.rstrip(":").split(",") if part.strip()]


@dataclass(slots=True)
class _ClassicReader:
    entries: list[YarnEntry] = field(default_factory=list)
    section: str | None = None

    def header(self, line: str) -> None:
        self.entries.append(YarnEntry(descriptors=_descriptors(line)))
        self.section = None

    def field_line(self, line: str) -> None:
        if not self.entries:
            return
        if line.endswith(":"):
            self.section = line[:-1].strip()
            return
        key, value = split_pair(line)
        self.entries[-1].fields[key] = value
        self.section = None

    def dependency_line(self, line: str) -> None:
        if not self.entries or self.section not in _DEPENDENCY_SECTIONS:
            return
        name, spec = split_pair(line)
        entry = self.entries[-1]
        entry.dependencies[name] = spec
        if self.section == "optionalDependencies":
            entry.optional.add(name)


def classic_entries(content: str) -> list[YarnEntry]:
    """Parse the indentation-based classic (v1) ``yarn.lock`` syntax."""
    reader = _ClassicReader()
    for raw in content.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0:
            reader.header(line)
        elif indent <= 2:
            reader.field_line(line)
        else:
            reader.dependency_line(line)
    return reader.entries


# ------------------------------------------------------------ berry (v2+)


def _string_map(value: object) -> dict[str, str]:
    return {str(key): str(spec) for key, spec in mapping(value).items()}


def _berry_entry(key: str, value: dict[str, Any]) -> YarnEntry:
    entry = YarnEntry(descriptors=_descriptors(key))
    for name in ("version", "resolution", "checksum", "linkType"):
        text = optional_str(None if value.get(name) is None else str(value[name]))
        if text is not None:
            entry.fields[name] = text
    entry.dependencies.update(_string_map(value.get("dependencies")))
    entry.dependencies.update(_string_map(value.get("optionalDependencies")))
    for name, meta in mapping(value.get("dependenciesMeta")).items():
        if mapping(meta).get("optional") is True:
            entry.optional.add(str(name))
    return entry


def berry_entries(content: str) -> list[YarnEntry]:
    """Parse a Berry (v2+) ``yarn.lock`` YAML document."""
    document = load_yaml_mapping(content, _LABEL)
    return [
        _berry_entry(str(key), value)
        for key, value in document.items()
        if key != "__metadata" and isinstance(value, dict)
    ]


# ----------------------------------------------------------------- graph


def normalize_descriptor(descriptor: str) -> str:
    """Drop the default ``npm:`` protocol so ranges index uniformly."""
    name, spec = split_npm_spec(descriptor)
    return f"{name}@{spec.removeprefix('npm:')}"


def _entry_name(entry: YarnEntry) -> str | None:
    resolution = entry.fields.get("resolution")
    source = resolution or (entry.descriptors[0] if entry.descriptors else "")
    return optional_str(split_npm_spec(source)[0])


def _is_workspace(entry: YarnEntry) -> bool:
    return _WORKSPACE in entry.fields.get("resolution", "")


def yarn_source(entry: YarnEntry) -> str:
    """Classic ``resolved`` URL, or the protocol part of a Berry ``resolution``."""
    resolved = entry.fields.get("resolved")
    if resolved:
        return resolved
    return split_npm_spec(entry.fields.get("resolution", ""))[1]


def yarn_integrity(entry: YarnEntry) -> bool | None:
    """``integrity`` (classic) / ``checksum`` (Berry) presence for fetched packages."""
    if entry.fields.get("integrity") or entry.fields.get("checksum"):
        return True
    source = yarn_source(entry).lower()
    if entry.fields.get("linkType") == "soft" or not source.startswith(_FETCHED):
        return None
    return False


def _record(entry: YarnEntry, name: str) -> PackageRecord:
    if _is_workspace(entry):
        return PackageRecord(
            id=f"yarn-workspace:{name}",
            name=name,
            version=None,
            ecosystem="workspace",
            source=entry.fields["resolution"],
        )
    version = optional_str(entry.fields.get("version"))
    return PackageRecord(
        id=f"npm:{name}@{version}" if version else f"npm:{name}",
        name=name,
        version=version,
        ecosystem="npm",
        pinned=version is not None,
        source=entry.fields.get("resolved") or entry.fields.get("resolution"),
        purl=npm_purl(name, version),
        has_integrity=yarn_integrity(entry),
        direct_url=direct_source_url(yarn_source(entry)),
    )


def _register(graph: ParsedGraph, entries: list[YarnEntry]) -> dict[str, str]:
    index: dict[str, str] = {}
    for entry in entries:
        name = str(_entry_name(entry))
        node_id = graph.add_package(_record(entry, name))
        index.setdefault(f"name:{name}", node_id)
        for descriptor in entry.descriptors:
            index[normalize_descriptor(descriptor)] = node_id
        if _is_workspace(entry):
            graph.add_root(node_id)
    return index


def _resolve(index: dict[str, str], name: str, spec: str) -> str | None:
    found = index.get(normalize_descriptor(f"{name}@{spec}"))
    return found or index.get(f"name:{name}")


def _link(graph: ParsedGraph, index: dict[str, str], entry: YarnEntry) -> None:
    source = index[normalize_descriptor(entry.descriptors[0])]
    for name, spec in sorted(entry.dependencies.items()):
        target = _resolve(index, name, spec)
        if target is not None:
            graph.add_edge(source, target)
        elif name not in entry.optional:
            graph.warn(f"Unresolved yarn dependency '{name}@{spec}' of '{source}'.")
