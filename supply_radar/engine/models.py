"""Framework-agnostic data structures shared by parsers and the graph engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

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
