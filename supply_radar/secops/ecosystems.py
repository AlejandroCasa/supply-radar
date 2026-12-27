"""Canonical ecosystem keys shared by parsers, OSV matching, and version ordering.

OSV, package-URL, and lockfile tooling spell the same ecosystem differently
(``PyPI`` / ``pypi``, ``Go`` / ``golang``, ``crates.io`` / ``cargo``,
``GitHub Actions`` / ``githubactions``). Every lookup funnels through
:func:`canonical_ecosystem` so graph nodes and advisories always meet on the
same deterministic key.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

_ALIASES: Mapping[str, str] = MappingProxyType(
    {
        "crates.io": "cargo",
        "crates": "cargo",
        "golang": "go",
        "github actions": "github-actions",
        "githubactions": "github-actions",
        "github_actions": "github-actions",
    }
)


def canonical_ecosystem(ecosystem: str) -> str:
    """Map OSV / purl / lockfile ecosystem names onto graph ecosystem keys."""
    lowered = ecosystem.strip().lower()
    return _ALIASES.get(lowered, lowered)
