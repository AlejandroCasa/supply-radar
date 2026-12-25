"""Declarative ``LockfileParser`` protocol and the unified parser registry.

Every supported supply-chain artifact is described once, as data: its
:class:`~supply_radar.engine.models.InputFormat`, the parse callable, and the
filename/path rules used both for single-file auto-detection and for
repository discovery (``supply-radar check <directory>``).

Filename resolution runs in four ordered passes over the whole registry
(exact basename, basename prefix, basename suffix, then path rule) so that the
most specific rule always wins regardless of registration order.
"""

from __future__ import annotations

import posixpath
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from supply_radar.engine.models import InputFormat, ParsedGraph
from supply_radar.engine.parsers.cargo_lock import parse_cargo_lock
from supply_radar.engine.parsers.cyclonedx import parse_cyclonedx
from supply_radar.engine.parsers.dockerfile import parse_dockerfile
from supply_radar.engine.parsers.github_actions import parse_github_actions
from supply_radar.engine.parsers.go_mod import parse_go_mod
from supply_radar.engine.parsers.package_lock import parse_package_lock
from supply_radar.engine.parsers.pnpm_lock import parse_pnpm_lock
from supply_radar.engine.parsers.poetry_lock import parse_poetry_lock
from supply_radar.engine.parsers.requirements_txt import parse_requirements_txt
from supply_radar.engine.parsers.spdx import parse_spdx
from supply_radar.engine.parsers.uv_lock import parse_uv_lock
from supply_radar.engine.parsers.yarn_lock import parse_yarn_lock

__all__ = [
    "PARSER_REGISTRY",
    "PRIORITY",
    "LockfileParser",
    "ParserSpec",
    "normalize_path",
    "parser_for",
    "parser_for_discovery",
    "parser_for_path",
    "registered_formats",
]

PathRule = Callable[[str, str], bool]

_WORKFLOW_DIR = "/.github/workflows/"
_YAML_SUFFIXES = (".yml", ".yaml")
_REQUIREMENTS_SUFFIXES = (".txt", ".in")
# Source/doc/data extensions that are never container build files.
_SOURCE_SUFFIXES = (
    ".py",
    ".pyi",
    ".pyc",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".jsx",
    ".go",
    ".rs",
    ".rb",
    ".java",
    ".kt",
    ".sh",
    ".md",
    ".rst",
    ".txt",
    ".json",
    ".yml",
    ".yaml",
    ".toml",
    ".lock",
    ".html",
    ".css",
)


@runtime_checkable
class LockfileParser(Protocol):
    """Structural contract every registered artifact parser satisfies."""

    @property
    def input_format(self) -> InputFormat:
        """The :class:`InputFormat` this parser produces."""
        ...

    def matches(self, path: str) -> bool:
        """Whether ``path`` (any separator/case) names this artifact type."""
        ...

    def parse(self, content: str) -> ParsedGraph:
        """Parse ``content`` deterministically and offline into a raw graph."""
        ...


def _is_workflow_path(path: str, base: str) -> bool:
    return _WORKFLOW_DIR in f"/{path}" and base.endswith(_YAML_SUFFIXES)


def _is_requirements_path(path: str, base: str) -> bool:
    named = base.startswith("requirements") or "/requirements/" in f"/{path}"
    return named and base.endswith(_REQUIREMENTS_SUFFIXES)


def normalize_path(path: str) -> tuple[str, str]:
    """Return the lowercased POSIX ``(path, basename)`` pair used by the rules."""
    normalized = path.replace("\\", "/").lower()
    return normalized, posixpath.basename(normalized)


@dataclass(frozen=True, slots=True)
class ParserSpec:
    """Declarative registry entry implementing :class:`LockfileParser`."""

    input_format: InputFormat
    parse_fn: Callable[[str], ParsedGraph]
    filenames: frozenset[str] = frozenset()
    prefixes: tuple[str, ...] = ()
    suffixes: tuple[str, ...] = ()
    path_rule: PathRule | None = None
    # Basename suffixes never treated as this artifact during directory
    # discovery (e.g. ``dockerfile.py`` source modules); explicit single-file
    # detection is unaffected for backwards compatibility.
    discovery_excludes: tuple[str, ...] = ()

    def discoverable(self, path: str) -> bool:
        """Whether repository discovery should treat ``path`` as this artifact."""
        _, base = normalize_path(path)
        excluded = bool(self.discovery_excludes) and base.endswith(
            self.discovery_excludes
        )
        return self.matches(path) and not excluded

    def parse(self, content: str) -> ParsedGraph:
        """Delegate to the registered parse callable."""
        return self.parse_fn(content)

    def matches(self, path: str) -> bool:
        """Whether any of this entry's rules accepts ``path``."""
        normalized, base = normalize_path(path)
        return any(rule(self, normalized, base) for rule in _PASSES)

    def match_exact(self, _: str, base: str) -> bool:
        """Exact (case-insensitive) basename match."""
        return base in self.filenames

    def match_prefix(self, _: str, base: str) -> bool:
        """Basename prefix match (``Dockerfile.prod``)."""
        return bool(self.prefixes) and base.startswith(self.prefixes)

    def match_suffix(self, _: str, base: str) -> bool:
        """Basename suffix match (``app.cdx.json``)."""
        return bool(self.suffixes) and base.endswith(self.suffixes)

    def match_path(self, path: str, base: str) -> bool:
        """Directory-aware rule (``.github/workflows/*.yml``)."""
        return self.path_rule is not None and self.path_rule(path, base)


_PASSES: tuple[Callable[[ParserSpec, str, str], bool], ...] = (
    ParserSpec.match_exact,
    ParserSpec.match_prefix,
    ParserSpec.match_suffix,
    ParserSpec.match_path,
)

# Registration order doubles as the "primary artifact" priority of a
# repository scan: resolved lockfiles first, then manifests/SBOMs, then images
# and CI workflows.
PARSER_REGISTRY: tuple[ParserSpec, ...] = (
    ParserSpec(InputFormat.UV_LOCK, parse_uv_lock, frozenset({"uv.lock"})),
    ParserSpec(
        InputFormat.PACKAGE_LOCK,
        parse_package_lock,
        frozenset({"package-lock.json", "npm-shrinkwrap.json"}),
    ),
    ParserSpec(InputFormat.PNPM_LOCK, parse_pnpm_lock, frozenset({"pnpm-lock.yaml"})),
    ParserSpec(InputFormat.YARN_LOCK, parse_yarn_lock, frozenset({"yarn.lock"})),
    ParserSpec(InputFormat.POETRY_LOCK, parse_poetry_lock, frozenset({"poetry.lock"})),
    ParserSpec(InputFormat.CARGO_LOCK, parse_cargo_lock, frozenset({"cargo.lock"})),
    ParserSpec(InputFormat.GO_MOD, parse_go_mod, frozenset({"go.mod"})),
    ParserSpec(
        InputFormat.REQUIREMENTS_TXT,
        parse_requirements_txt,
        frozenset({"requirements.txt"}),
        path_rule=_is_requirements_path,
    ),
    ParserSpec(
        InputFormat.CYCLONEDX_JSON,
        parse_cyclonedx,
        frozenset({"bom.json", "sbom.json"}),
        suffixes=(".cdx.json",),
    ),
    ParserSpec(
        InputFormat.SPDX_JSON,
        parse_spdx,
        frozenset({"spdx.json"}),
        suffixes=(".spdx.json",),
    ),
    ParserSpec(
        InputFormat.DOCKERFILE,
        parse_dockerfile,
        frozenset({"dockerfile", "containerfile"}),
        prefixes=("dockerfile.",),
        suffixes=(".dockerfile",),
        discovery_excludes=_SOURCE_SUFFIXES,
    ),
    ParserSpec(
        InputFormat.GITHUB_ACTIONS,
        parse_github_actions,
        frozenset({"action.yml", "action.yaml"}),
        path_rule=_is_workflow_path,
    ),
)

_BY_FORMAT: dict[InputFormat, ParserSpec] = {
    spec.input_format: spec for spec in PARSER_REGISTRY
}
PRIORITY: dict[InputFormat, int] = {
    spec.input_format: rank for rank, spec in enumerate(PARSER_REGISTRY)
}


def registered_formats() -> tuple[InputFormat, ...]:
    """Every registered input format, in priority order."""
    return tuple(spec.input_format for spec in PARSER_REGISTRY)


def parser_for(input_format: InputFormat) -> ParserSpec:
    """Return the registered parser for ``input_format``."""
    return _BY_FORMAT[input_format]


def parser_for_path(path: str) -> ParserSpec | None:
    """Resolve ``path`` to a parser using the ordered match passes."""
    normalized, base = normalize_path(path)
    for match in _PASSES:
        for spec in PARSER_REGISTRY:
            if match(spec, normalized, base):
                return spec
    return None


def parser_for_discovery(path: str) -> ParserSpec | None:
    """Like :func:`parser_for_path`, minus each spec's discovery exclusions."""
    spec = parser_for_path(path)
    return spec if spec is not None and spec.discoverable(path) else None
