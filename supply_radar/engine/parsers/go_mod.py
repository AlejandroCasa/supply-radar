"""Offline parser for Go ``go.mod`` module files.

The ``module`` directive becomes the graph root. Every ``require`` (single
line or block) becomes a dependency of the root; ``// indirect`` requirements
carry ``scope="indirect"`` so direct and transitive needs stay distinct.
``replace`` directives redirect a module to another module version (kept
pinned) or to a local path (recorded as unpinned).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from supply_radar.engine.models import (
    InputFormat,
    PackageRecord,
    ParsedGraph,
    SupplyParseError,
)
from supply_radar.engine.purl import purl_for

_LOCAL_PREFIXES = ("./", "../", "/")


@dataclass(frozen=True, slots=True)
class GoRequire:
    """A ``require`` line of a ``go.mod`` file."""

    path: str
    version: str
    indirect: bool


@dataclass(frozen=True, slots=True)
class GoReplace:
    """A ``replace old [v] => new [v]`` directive."""

    old_version: str | None
    new_path: str
    new_version: str | None


@dataclass(slots=True)
class GoModule:
    """The directives of a ``go.mod`` file relevant to dependency analysis."""

    module: str | None = None
    requires: list[GoRequire] = field(default_factory=list)
    replaces: dict[str, list[GoReplace]] = field(default_factory=dict)
    invalid: list[str] = field(default_factory=list)


def parse_go_mod(content: str) -> ParsedGraph:
    """Parse a ``go.mod`` file into a module-root dependency graph."""
    module = read_go_mod(content)
    if module.module is None:
        raise SupplyParseError("go.mod has no 'module' directive.")
    graph = ParsedGraph(InputFormat.GO_MOD)
    root = graph.add_package(
        PackageRecord(
            id=f"go:{module.module}",
            name=module.module,
            version=None,
            ecosystem="go",
            source="go.mod",
        )
    )
    graph.add_root(root)
    for line in module.invalid:
        graph.warn(f"Ignored malformed go.mod directive '{line}'.")
    for require in module.requires:
        graph.add_edge(root, graph.add_package(_record(module, require)))
    return graph


def _strip_comment(raw: str) -> tuple[str, bool]:
    text, _, comment = raw.partition("//")
    return text.strip(), comment.strip().startswith("indirect")


def read_go_mod(content: str) -> GoModule:
    """Tokenize ``go.mod`` directives, expanding ``( ... )`` blocks."""
    module = GoModule()
    block: str | None = None
    for raw in content.splitlines():
        text, indirect = _strip_comment(raw)
        if block is not None:
            block = None if text == ")" else block
            if block is not None and text:
                _apply(module, block, text, indirect)
            continue
        verb, _, rest = text.partition(" ")
        rest = rest.strip()
        if rest == "(":
            block = verb
        elif rest:
            _apply(module, verb, rest, indirect)
    return module


def _unquote(token: str) -> str:
    return token.strip().strip('"').strip("`")


def _module(module: GoModule, rest: str, _indirect: bool) -> None:
    module.module = _unquote(rest.split()[0])


def _require(module: GoModule, rest: str, indirect: bool) -> None:
    tokens = rest.split()
    if len(tokens) < 2:
        module.invalid.append(f"require {rest}")
        return
    module.requires.append(GoRequire(_unquote(tokens[0]), tokens[1], indirect))


def _replace(module: GoModule, rest: str, _indirect: bool) -> None:
    old, arrow, new = rest.partition("=>")
    old_tokens, new_tokens = old.split(), new.split()
    if not arrow or not old_tokens or not new_tokens:
        module.invalid.append(f"replace {rest}")
        return
    replacement = GoReplace(
        old_version=old_tokens[1] if len(old_tokens) > 1 else None,
        new_path=_unquote(new_tokens[0]),
        new_version=new_tokens[1] if len(new_tokens) > 1 else None,
    )
    module.replaces.setdefault(_unquote(old_tokens[0]), []).append(replacement)


_DIRECTIVES: dict[str, Callable[[GoModule, str, bool], None]] = {
    "module": _module,
    "require": _require,
    "replace": _replace,
}


def _apply(module: GoModule, verb: str, rest: str, indirect: bool) -> None:
    handler = _DIRECTIVES.get(verb)
    if handler is not None:
        handler(module, rest, indirect)


def find_replace(module: GoModule, require: GoRequire) -> GoReplace | None:
    """Return the replacement for ``require`` (version-specific wins)."""
    candidates = module.replaces.get(require.path, [])
    for candidate in candidates:
        if candidate.old_version == require.version:
            return candidate
    unversioned = [item for item in candidates if item.old_version is None]
    return unversioned[-1] if unversioned else None


def _record(module: GoModule, require: GoRequire) -> PackageRecord:
    scope = "indirect" if require.indirect else None
    replacement = find_replace(module, require)
    if replacement is not None and replacement.new_path.startswith(_LOCAL_PREFIXES):
        return PackageRecord(
            id=f"go:{require.path}",
            name=require.path,
            version=None,
            ecosystem="go",
            pinned=False,
            source=f"replace:{replacement.new_path}",
            scope=scope,
        )
    name, version, source = require.path, require.version, "go.mod"
    if replacement is not None:
        name = replacement.new_path
        version = replacement.new_version or require.version
        source = f"replace:{require.path}"
    return PackageRecord(
        id=f"go:{name}@{version}",
        name=name,
        version=version,
        ecosystem="go",
        source=source,
        purl=purl_for("go", name, version),
        scope=scope,
    )
