"""Deterministic multi-artifact repository discovery and unified graph merge.

``supply-radar check <directory>`` walks a repository offline, resolves every
recognized supply-chain artifact through the declarative parser registry, and
merges them into one :class:`ParsedGraph`:

* Registry packages keep their canonical, ecosystem-prefixed node ids, so the
  same package declared by several artifacts collapses into a single node
  (canonical purl identity) whose ``artifacts`` lists every declaring file.
* Artifact-local nodes without a canonical purl (synthetic roots, Dockerfile
  stages, workflow jobs) are namespaced as ``<artifact path>#<node id>`` so
  two workflows or two ``requirements.txt`` files never collide.
* Each artifact keeps its own roots (the artifact sub-roots), so depths,
  ``direct`` flags, and blast-radius metrics match a single-file scan.

Discovery never follows directory symlinks, skips noisy tool/dependency
directories, and rejects file symlinks that resolve outside the root.
"""

from __future__ import annotations

import os
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path

from supply_radar.engine.models import (
    MAX_INPUT_BYTES,
    DependencyScope,
    InputFormat,
    PackageRecord,
    ParsedGraph,
    SupplyParseError,
)
from supply_radar.engine.parsers import enforce_size_limit
from supply_radar.engine.parsers.registry import (
    PRIORITY,
    ParserSpec,
    parser_for_discovery,
)
from supply_radar.engine.purl import canonical_purl
from supply_radar.schemas import ScannedArtifact

__all__ = [
    "IGNORED_DIRECTORIES",
    "DiscoveredArtifact",
    "Discovery",
    "ParsedArtifact",
    "RepositoryGraph",
    "RepositoryScanError",
    "discover_artifacts",
    "merge_artifacts",
    "parse_repository",
]

IGNORED_DIRECTORIES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        ".tox",
        ".nox",
        "node_modules",
        "bower_components",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".hypothesis",
        "mutants",
        "dist",
        "build",
        "target",
        "vendor",
        "site-packages",
    }
)
MAX_ARTIFACTS = 256
MAX_WALK_ENTRIES = 100_000
MAX_DEPTH = 24
MAX_REPOSITORY_BYTES = 16 * MAX_INPUT_BYTES
LOCAL_SEPARATOR = "#"

_SCOPE_RANK: dict[DependencyScope, int] = {"dev": 0, "unknown": 1, "prod": 2}


class RepositoryScanError(SupplyParseError):
    """Raised when a directory cannot be scanned (CLI exit code ``2``)."""


@dataclass(frozen=True, slots=True)
class DiscoveredArtifact:
    """A recognized artifact file inside the scanned repository."""

    path: Path
    relpath: str
    parser: ParserSpec


@dataclass(frozen=True, slots=True)
class Discovery:
    """Deterministically ordered discovery result plus skip warnings."""

    root: Path
    artifacts: tuple[DiscoveredArtifact, ...]
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ParsedArtifact:
    """One artifact's raw graph, keyed by its repository-relative path."""

    relpath: str
    input_format: InputFormat
    graph: ParsedGraph


@dataclass(frozen=True, slots=True)
class RepositoryGraph:
    """The unified graph of a repository scan and its artifact manifest."""

    root: Path
    graph: ParsedGraph
    artifacts: tuple[ScannedArtifact, ...]


# --------------------------------------------------------------------------- #
# Discovery
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class _Walk:
    root: Path
    artifacts: list[DiscoveredArtifact] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    seen: set[Path] = field(default_factory=set)
    entries: int = 0

    def visit_dir(self, current: Path, dirnames: list[str]) -> None:
        depth = len(current.relative_to(self.root).parts)
        kept = [name for name in sorted(dirnames) if self.keep_dir(current, name)]
        dirnames[:] = kept if depth < MAX_DEPTH else []

    def keep_dir(self, current: Path, name: str) -> bool:
        self.count()
        if name in IGNORED_DIRECTORIES:
            return False
        candidate = current / name
        if candidate.is_symlink():
            self.warn_if_escaping(candidate, "directory")
            return False
        return True

    def visit_file(self, current: Path, name: str) -> None:
        self.count()
        path = current / name
        relpath = path.relative_to(self.root).as_posix()
        parser = parser_for_discovery(relpath)
        if parser is None:
            return
        resolved = self.contained(path)
        if resolved is None or resolved in self.seen or not resolved.is_file():
            return
        if len(self.artifacts) >= MAX_ARTIFACTS:
            raise RepositoryScanError(
                f"more than {MAX_ARTIFACTS} supply-chain artifacts found; "
                "scan a narrower directory"
            )
        self.seen.add(resolved)
        self.artifacts.append(DiscoveredArtifact(resolved, relpath, parser))

    def contained(self, path: Path) -> Path | None:
        resolved = path.resolve()
        if path.is_symlink() and not resolved.is_relative_to(self.root):
            self.warn_if_escaping(path, "file")
            return None
        return resolved

    def warn_if_escaping(self, path: Path, kind: str) -> None:
        if not path.resolve().is_relative_to(self.root):
            relpath = path.relative_to(self.root).as_posix()
            self.warnings.append(
                f"Skipped {kind} symlink '{relpath}' escaping the repository root."
            )

    def count(self) -> None:
        self.entries += 1
        if self.entries > MAX_WALK_ENTRIES:
            raise RepositoryScanError(
                f"directory walk exceeded {MAX_WALK_ENTRIES} entries; "
                "scan a narrower directory"
            )


def resolve_root(root: Path) -> Path:
    """Resolve ``root`` to an existing directory or raise."""
    try:
        resolved = root.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise RepositoryScanError(f"directory not found: {root}") from exc
    if not resolved.is_dir():
        raise RepositoryScanError(f"not a directory: {root}")
    return resolved


def discover_artifacts(root: Path) -> Discovery:
    """Find every registered artifact under ``root`` in sorted path order."""
    walk = _Walk(resolve_root(root))
    for dirpath, dirnames, filenames in os.walk(walk.root, followlinks=False):
        current = Path(dirpath)
        walk.visit_dir(current, dirnames)
        for name in sorted(filenames):
            walk.visit_file(current, name)
    ordered = tuple(sorted(walk.artifacts, key=lambda item: item.relpath))
    return Discovery(walk.root, ordered, tuple(walk.warnings))


# --------------------------------------------------------------------------- #
# Reading and parsing
# --------------------------------------------------------------------------- #


def read_artifact(artifact: DiscoveredArtifact) -> str:
    """Read one artifact as UTF-8 within the per-input size guardrail."""
    try:
        size = artifact.path.stat().st_size
        if size > MAX_INPUT_BYTES:
            raise RepositoryScanError(
                f"{artifact.relpath}: input of {size} bytes exceeds the "
                f"{MAX_INPUT_BYTES}-byte limit"
            )
        return artifact.path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise RepositoryScanError(f"cannot read {artifact.relpath}: {exc}") from exc


def parse_artifact(artifact: DiscoveredArtifact, content: str) -> ParsedGraph | None:
    """Parse ``content``; ``None`` for blank or package-free artifacts."""
    if not content.strip():
        return None
    try:
        enforce_size_limit(content)
        graph = artifact.parser.parse(content)
    except SupplyParseError as exc:
        raise RepositoryScanError(f"{artifact.relpath}: {exc}") from exc
    return graph if graph.packages else None


def parse_discovered(discovery: Discovery) -> tuple[list[ParsedArtifact], list[str]]:
    """Read and parse every discovered artifact (within the total byte cap)."""
    parsed: list[ParsedArtifact] = []
    warnings = list(discovery.warnings)
    total = 0
    for artifact in discovery.artifacts:
        content = read_artifact(artifact)
        total += len(content)
        if total > MAX_REPOSITORY_BYTES:
            raise RepositoryScanError(
                f"repository artifacts exceed the {MAX_REPOSITORY_BYTES}-byte limit"
            )
        graph = parse_artifact(artifact, content)
        if graph is None:
            warnings.append(f"Skipped '{artifact.relpath}': no packages found.")
            continue
        parsed.append(
            ParsedArtifact(artifact.relpath, artifact.parser.input_format, graph)
        )
    return parsed, warnings


# --------------------------------------------------------------------------- #
# Merge
# --------------------------------------------------------------------------- #


def is_local_node(record: PackageRecord) -> bool:
    """Artifact-local nodes are those without a canonical registry purl."""
    purl = canonical_purl(record.ecosystem, record.name, record.version, record.purl)
    return purl is None


def stronger_scope(left: DependencyScope, right: DependencyScope) -> DependencyScope:
    """Most production-relevant scope (``prod`` > ``unknown`` > ``dev``)."""
    return left if _SCOPE_RANK[left] >= _SCOPE_RANK[right] else right


@dataclass(frozen=True, slots=True)
class _Namespace:
    relpath: str
    local: frozenset[str]

    def rename(self, node_id: str) -> str:
        if node_id in self.local:
            return f"{self.relpath}{LOCAL_SEPARATOR}{node_id}"
        return node_id


class _Merger:
    def __init__(self, input_format: InputFormat) -> None:
        self.graph = ParsedGraph(input_format=input_format)

    def add(self, artifact: ParsedArtifact) -> ScannedArtifact:
        source = artifact.graph
        namespace = _Namespace(
            artifact.relpath,
            frozenset(n for n, rec in source.packages.items() if is_local_node(rec)),
        )
        self.add_records(artifact, namespace)
        self.add_edges(source, namespace)
        roots = tuple(namespace.rename(root) for root in source.roots)
        for root in roots:
            self.graph.add_root(root)
        for warning in source.warnings:
            self.graph.warn(f"{artifact.relpath}: {warning}")
        return ScannedArtifact(
            path=artifact.relpath,
            input_format=artifact.input_format,
            package_count=len(source.packages),
            roots=roots,
        )

    def add_records(self, artifact: ParsedArtifact, namespace: _Namespace) -> None:
        for node_id, record in sorted(artifact.graph.packages.items()):
            self.add_record(
                replace(
                    record,
                    id=namespace.rename(node_id),
                    dependency_scope=record.classified_scope(artifact.input_format),
                    artifacts=(artifact.relpath,),
                )
            )

    def add_edges(self, source: ParsedGraph, namespace: _Namespace) -> None:
        known = source.packages
        for parent, child in sorted(source.edges):
            if parent in known and child in known:
                self.graph.add_edge(namespace.rename(parent), namespace.rename(child))

    def add_record(self, record: PackageRecord) -> None:
        existing = self.graph.packages.get(record.id)
        if existing is None:
            self.graph.add_package(record)
            return
        self.graph.packages[record.id] = replace(
            existing,
            artifacts=tuple(sorted({*existing.artifacts, *record.artifacts})),
            dependency_scope=stronger_scope(
                existing.dependency_scope or "unknown",
                record.dependency_scope or "unknown",
            ),
        )


def primary_format(artifacts: Sequence[ParsedArtifact]) -> InputFormat:
    """Highest-priority format (resolved lockfiles first, then by path)."""
    best = min(artifacts, key=lambda item: (PRIORITY[item.input_format], item.relpath))
    return best.input_format


def merge_artifacts(
    artifacts: Sequence[ParsedArtifact], warnings: Iterable[str] = ()
) -> tuple[ParsedGraph, tuple[ScannedArtifact, ...]]:
    """Merge per-artifact graphs into one unified, deterministic graph."""
    if not artifacts:
        raise RepositoryScanError("no parsed artifacts to merge")
    merger = _Merger(primary_format(artifacts))
    manifest = tuple(merger.add(item) for item in artifacts)
    for warning in warnings:
        merger.graph.warn(warning)
    return merger.graph, manifest


def parse_repository(root: Path) -> RepositoryGraph:
    """Discover, parse, and merge every supply-chain artifact under ``root``."""
    discovery = discover_artifacts(root)
    parsed, warnings = parse_discovered(discovery)
    if not parsed:
        raise RepositoryScanError(
            f"no supported supply-chain artifacts found in {root} (looked for "
            "uv.lock, package-lock.json, pnpm-lock.yaml, yarn.lock, poetry.lock, "
            "requirements*.txt, go.mod, Cargo.lock, Dockerfile, CycloneDX/SPDX "
            "JSON, and .github/workflows/*.yml)"
        )
    graph, manifest = merge_artifacts(parsed, warnings)
    return RepositoryGraph(discovery.root, graph, manifest)
