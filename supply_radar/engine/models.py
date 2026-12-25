"""Framework-agnostic data structures shared by parsers and the graph engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Literal

MAX_INPUT_BYTES = 2 * 1024 * 1024
MAX_NODES = 10_000
MAX_WARNINGS = 50


class InputFormat(StrEnum):
    """Supported supply-chain input formats."""

    UV_LOCK = "uv.lock"
    PACKAGE_LOCK = "package-lock.json"
    CYCLONEDX_JSON = "cyclonedx-json"
    DOCKERFILE = "Dockerfile"
    PNPM_LOCK = "pnpm-lock.yaml"
    YARN_LOCK = "yarn.lock"
    POETRY_LOCK = "poetry.lock"
    REQUIREMENTS_TXT = "requirements.txt"
    GO_MOD = "go.mod"
    CARGO_LOCK = "Cargo.lock"
    SPDX_JSON = "spdx-json"
    GITHUB_ACTIONS = "github-actions"


DependencyScope = Literal["prod", "dev", "unknown"]

# Raw parser scope markers that mean "not shipped to production".
_DEV_MARKERS = frozenset({"dev", "test", "build"})

# Formats whose lockfile/SBOM explicitly declares dev vs production membership;
# an unmarked package in one of these is therefore a production dependency.
SCOPE_AWARE_FORMATS = frozenset(
    {
        InputFormat.UV_LOCK,
        InputFormat.PACKAGE_LOCK,
        InputFormat.PNPM_LOCK,
        InputFormat.POETRY_LOCK,
        InputFormat.CYCLONEDX_JSON,
        InputFormat.SPDX_JSON,
    }
)


def classify_scope(raw_scope: str | None, input_format: InputFormat) -> DependencyScope:
    """Collapse a raw parser scope marker into ``prod`` / ``dev`` / ``unknown``.

    ``dev``/``test``/``build`` markers are ``dev``. Otherwise (including
    ``optional`` and ``indirect``) the package is ``prod`` when the format
    declares scopes, and ``unknown`` when it does not (e.g. bare
    ``requirements.txt``, ``yarn.lock``, ``go.mod``, ``Cargo.lock``).
    """
    if raw_scope in _DEV_MARKERS:
        return "dev"
    return "prod" if input_format in SCOPE_AWARE_FORMATS else "unknown"


class SupplyParseError(ValueError):
    """Raised when a supply-chain input cannot be parsed deterministically."""


class SupplyInputTooLargeError(SupplyParseError):
    """Raised when a supply-chain input exceeds the configured size guardrail."""

    def __init__(self, size: int, limit: int = MAX_INPUT_BYTES) -> None:
        super().__init__(f"Input of {size} bytes exceeds the {limit}-byte limit.")
        self.size = size
        self.limit = limit


@dataclass(frozen=True, slots=True)
class PackageRecord:
    """A single package, image, or build stage extracted from an input."""

    id: str
    name: str
    version: str | None
    ecosystem: str
    license: str | None = None
    pinned: bool = True
    tag: str | None = None
    source: str | None = None
    purl: str | None = None
    scope: str | None = None
    dependency_scope: DependencyScope | None = None
    # Hard lockfile risk metadata (``None`` / empty when not applicable).
    has_integrity: bool | None = None
    direct_url: str | None = None
    sdist_only: bool = False
    install_scripts: tuple[str, ...] = ()
    # Repository-relative artifacts declaring this node (directory scans only).
    artifacts: tuple[str, ...] = ()

    def classified_scope(self, input_format: InputFormat) -> DependencyScope:
        """Explicit ``dependency_scope`` or one derived from the raw ``scope``."""
        if self.dependency_scope is not None:
            return self.dependency_scope
        return classify_scope(self.scope, input_format)


@dataclass(slots=True)
class ParsedGraph:
    """Raw directed dependency graph produced by a parser."""

    input_format: InputFormat
    packages: dict[str, PackageRecord] = field(default_factory=dict)
    edges: set[tuple[str, str]] = field(default_factory=set)
    roots: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def add_package(self, record: PackageRecord) -> str:
        """Register a package once and return its node id."""
        if record.id not in self.packages:
            if len(self.packages) >= MAX_NODES:
                raise SupplyParseError(f"Input exceeds the {MAX_NODES}-node limit.")
            self.packages[record.id] = record
        return record.id

    def add_edge(self, source: str, target: str) -> None:
        """Register a directed ``source -> target`` edge, ignoring self-loops."""
        if source != target:
            self.edges.add((source, target))

    def add_root(self, node_id: str) -> None:
        """Mark a node as an explicit graph root."""
        if node_id not in self.roots:
            self.roots.append(node_id)

    def warn(self, message: str) -> None:
        """Record a non-fatal parser warning (bounded to ``MAX_WARNINGS``)."""
        if len(self.warnings) < MAX_WARNINGS:
            self.warnings.append(message)
