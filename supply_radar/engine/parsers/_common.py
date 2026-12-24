"""Shared helpers for the offline supply-chain parsers."""

from __future__ import annotations

import json
import tomllib
from typing import Any
from urllib.parse import urlsplit

import yaml

from supply_radar.engine.models import PackageRecord, ParsedGraph, SupplyParseError

_VCS_PREFIXES = (
    "git+",
    "git://",
    "git@",
    "ssh://",
    "github:",
    "gitlab:",
    "bitbucket:",
    "hg+",
    "svn+",
    "bzr+",
)
# Canonical public registry / CDN hosts whose HTTPS URLs are registry downloads.
REGISTRY_HOSTS = frozenset(
    {
        "registry.npmjs.org",
        "registry.yarnpkg.com",
        "registry.npmmirror.com",
        "pypi.org",
        "files.pythonhosted.org",
        "crates.io",
        "static.crates.io",
        "index.crates.io",
    }
)


def optional_str(value: object) -> str | None:
    """Return ``value`` when it is a non-empty string, otherwise ``None``."""
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _is_registry_download(url: str) -> bool:
    """HTTPS registry host, or the npm ``/<name>/-/<file>.tgz`` registry layout."""
    parts = urlsplit(url)
    return (parts.hostname or "") in REGISTRY_HOSTS or "/-/" in parts.path


def direct_source_url(raw: object) -> str | None:
    """Return ``raw`` when it is a direct VCS / tarball / URL source.

    Registry downloads over HTTPS (canonical registry hosts or the npm tarball
    layout of private mirrors) and local paths are not direct sources; plain
    ``http://`` URLs always are, since they lack transport integrity.
    """
    text = optional_str(raw)
    if text is None:
        return None
    lowered = text.lower()
    if lowered.startswith(_VCS_PREFIXES) or lowered.startswith("http://"):
        return text
    if lowered.startswith("https://") and not _is_registry_download(lowered):
        return text
    return None


def load_json_object(content: str, label: str) -> dict[str, Any]:
    """Decode ``content`` as a JSON object or raise ``SupplyParseError``."""
    try:
        document = json.loads(content)
    except json.JSONDecodeError as exc:
        raise SupplyParseError(f"Invalid {label} JSON: {exc.msg}.") from exc
    except RecursionError as exc:
        raise SupplyParseError(f"{label} JSON is nested too deeply.") from exc
    if not isinstance(document, dict):
        raise SupplyParseError(f"{label} JSON must be an object at the top level.")
    return document


def load_yaml_mapping(content: str, label: str) -> dict[str, Any]:
    """Decode ``content`` with ``yaml.safe_load`` as a mapping or raise."""
    try:
        document = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        raise SupplyParseError(f"Invalid {label} YAML: {exc}.") from exc
    except RecursionError as exc:
        raise SupplyParseError(f"{label} YAML is nested too deeply.") from exc
    if not isinstance(document, dict):
        raise SupplyParseError(f"{label} YAML must be a mapping at the top level.")
    return document


def load_toml_document(content: str, label: str) -> dict[str, Any]:
    """Decode ``content`` as TOML or raise ``SupplyParseError``."""
    try:
        return tomllib.loads(content)
    except tomllib.TOMLDecodeError as exc:
        raise SupplyParseError(f"Invalid {label} TOML: {exc}.") from exc


def mapping(value: object) -> dict[str, Any]:
    """Return ``value`` when it is a dict, otherwise an empty dict."""
    return value if isinstance(value, dict) else {}


def table_list(value: object) -> list[dict[str, Any]]:
    """Return the dict items of a TOML array-of-tables / YAML sequence."""
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def split_npm_spec(spec: str) -> tuple[str, str]:
    """Split ``name@range`` (scoped names keep their leading ``@``)."""
    index = spec.find("@", 1)
    if index <= 0:
        return spec, ""
    return spec[:index], spec[index + 1 :]


def npm_purl(name: str, version: str | None) -> str | None:
    """Return the ``pkg:npm`` purl of a pinned npm package."""
    if version is None:
        return None
    encoded = name.replace("@", "%40", 1) if name.startswith("@") else name
    return f"pkg:npm/{encoded}@{version}"


def add_synthetic_root(graph: ParsedGraph, node_id: str, label: str) -> str:
    """Register a local ``workspace`` root node for inputs without one."""
    record = PackageRecord(
        id=node_id, name="root", version=None, ecosystem="workspace", source=label
    )
    graph.add_package(record)
    graph.add_root(node_id)
    return node_id


def link_orphans_to_root(graph: ParsedGraph, root_id: str) -> None:
    """Attach orphan nodes to ``root_id`` when the input omits root edges."""
    if any(source == root_id for source, _ in graph.edges):
        return
    targets = {target for _, target in graph.edges}
    for node_id in sorted(graph.packages):
        if node_id != root_id and node_id not in targets:
            graph.add_edge(root_id, node_id)
