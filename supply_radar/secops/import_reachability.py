"""Offline, deterministic import-level reachability for dependency findings.

A local source tree is scanned without executing anything: ``.py`` files are
parsed with the stdlib :mod:`ast` module and JavaScript/TypeScript files with a
token-level regex scanner covering ES ``import ... from``, side-effect
``import 'x'``, ``export ... from``, CommonJS ``require('x')``, and dynamic
``import('x')``. Imports under test paths (``tests/``, ``test/``,
``__tests__/``, ``spec/``, ``test_*.py``, ``*.test.ts`` ...) are tracked
separately and never count as production usage.

Findings are then tagged with an ``import_status``:

* ``DEV_ONLY`` -- the package is dev-scoped in the lockfile/SBOM (always set,
  even without a source scan).
* ``IMPORTED_IN_PROD`` -- production code imports the package, or imports a
  package that (transitively) depends on it.
* ``LOCKFILE_ONLY`` -- a source scan ran, yet no production import reaches it.

Packages of ecosystems the scanner cannot see (Go, Cargo, containers, ...)
keep ``import_status = None`` unless they are dev-scoped.
"""

from __future__ import annotations

import ast
import os
import re
from collections import deque
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from supply_radar.engine.parsers.uv_lock import normalize_name
from supply_radar.schemas import (
    AnalyzeResponse,
    DependencyEdge,
    DependencyNode,
    ImportStatus,
    SecurityFinding,
    VulnerabilityFinding,
)

PYPI = "pypi"
NPM = "npm"
SCANNABLE_ECOSYSTEMS = frozenset({PYPI, NPM})
MAX_SOURCE_FILES = 20_000
MAX_SOURCE_FILE_BYTES = 1024 * 1024

_PY_SUFFIXES = frozenset({".py"})
_JS_SUFFIXES = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"})
_SKIP_DIRS = frozenset(
    {
        "node_modules",
        "site-packages",
        "__pycache__",
        "venv",
        "env",
        "dist",
        "build",
        "coverage",
        "bower_components",
    }
)
_TEST_DIRS = frozenset({"tests", "test", "__tests__", "__mocks__", "spec", "specs"})
_TEST_FILE = re.compile(
    r"^(?:test_.+\.py|.+_test\.py|conftest\.py|.+\.(?:test|spec)\.[cm]?[jt]sx?)$"
)

# --------------------------------------------------------------------------- #
# JavaScript / TypeScript token scanner
# --------------------------------------------------------------------------- #

_JS_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_JS_LINE_COMMENT = re.compile(r"^\s*//.*$", re.MULTILINE)
_SPECIFIER = r"""(['"`])([^'"`\s]+)\1"""
# ``import x from 'y'`` / ``export { a } from 'y'`` / ``import 'y'``. The
# lookbehind rejects member calls such as ``Array.from('abc')``.
_JS_STATIC = re.compile(r"(?<![.\w$])(?:from|import)\s*" + _SPECIFIER)
# ``require('y')`` / dynamic ``import('y')``.
_JS_CALL = re.compile(r"(?<![.\w$])(?:require|import)\s*\(\s*" + _SPECIFIER + r"\s*\)")


def js_package_name(specifier: str) -> str | None:
    """Map a JS module specifier to its npm package name (``None`` if local).

    ``lodash/fp`` -> ``lodash``; ``@scope/pkg/sub`` -> ``@scope/pkg``; relative,
    absolute, ``#internal``, and protocol (``node:fs``) specifiers are ignored.
    """
    if not specifier or specifier.startswith((".", "/", "#", "~")):
        return None
    parts = specifier.split("/")
    if ":" in parts[0]:
        return None
    if specifier.startswith("@"):
        if len(parts) < 2 or parts[0] == "@" or not parts[1]:
            return None
        return f"{parts[0]}/{parts[1]}".lower()
    return parts[0].lower()


def scan_js_source(source: str) -> frozenset[str]:
    """Return the npm package names imported/required by a JS/TS source."""
    stripped = _JS_LINE_COMMENT.sub("", _JS_BLOCK_COMMENT.sub("", source))
    names = (
        js_package_name(match.group(2))
        for pattern in (_JS_STATIC, _JS_CALL)
        for match in pattern.finditer(stripped)
    )
    return frozenset(name for name in names if name is not None)


# --------------------------------------------------------------------------- #
# Python AST scanner
# --------------------------------------------------------------------------- #

_DYNAMIC_IMPORTERS = frozenset({"__import__", "import_module"})


def _top_level(module: str) -> str:
    return module.split(".", 1)[0].casefold()


def _call_target(node: ast.Call) -> str | None:
    func = node.func
    name = func.id if isinstance(func, ast.Name) else None
    if isinstance(func, ast.Attribute):
        name = func.attr
    if name not in _DYNAMIC_IMPORTERS or not node.args:
        return None
    first = node.args[0]
    if isinstance(first, ast.Constant) and isinstance(first.value, str):
        return first.value
    return None


def _node_modules(node: ast.AST) -> Iterator[str]:
    if isinstance(node, ast.Import):
        yield from (alias.name for alias in node.names)
    elif isinstance(node, ast.ImportFrom):
        if node.level == 0 and node.module:
            yield node.module
    elif isinstance(node, ast.Call):
        target = _call_target(node)
        if target and not target.startswith("."):
            yield target


def scan_python_source(source: str, filename: str = "<source>") -> frozenset[str]:
    """Return top-level modules imported by Python ``source`` (casefolded).

    Absolute ``import`` / ``from ... import`` statements and literal
    ``__import__('x')`` / ``importlib.import_module('x')`` calls are
    collected; relative imports are local and ignored. Unparseable sources
    yield an empty set (the code is never executed).
    """
    try:
        tree = ast.parse(source, filename=filename)
    except (SyntaxError, ValueError):
        return frozenset()
    return frozenset(
        _top_level(module)
        for node in ast.walk(tree)
        for module in _node_modules(node)
        if module
    )


# --------------------------------------------------------------------------- #
# Source tree walker
# --------------------------------------------------------------------------- #


class SourceScanError(ValueError):
    """Raised when a source directory cannot be scanned."""


@dataclass(slots=True)
class _ImportSets:
    prod: dict[str, set[str]] = field(default_factory=dict)
    test: dict[str, set[str]] = field(default_factory=dict)

    def add(self, ecosystem: str, names: Iterable[str], is_test: bool) -> None:
        bucket = self.test if is_test else self.prod
        bucket.setdefault(ecosystem, set()).update(names)


@dataclass(frozen=True, slots=True)
class SourceImports:
    """Package/module names imported by a scanned source tree, per ecosystem."""

    prod: Mapping[str, frozenset[str]]
    test: Mapping[str, frozenset[str]]
    files_scanned: int = 0
    files_skipped: int = 0
    truncated: bool = False

    def prod_imports(self, ecosystem: str) -> frozenset[str]:
        """Names imported from production (non-test) source paths."""
        return self.prod.get(ecosystem, frozenset())


def is_test_path(relative: Path) -> bool:
    """Return ``True`` for files under test directories or named like tests."""
    directories = {part.casefold() for part in relative.parts[:-1]}
    return bool(directories & _TEST_DIRS) or bool(_TEST_FILE.match(relative.name))


def _source_ecosystem(path: Path) -> str | None:
    suffix = path.suffix.lower()
    if suffix in _PY_SUFFIXES:
        return PYPI
    return NPM if suffix in _JS_SUFFIXES else None


def _keep_dir(name: str) -> bool:
    return not name.startswith(".") and name not in _SKIP_DIRS


def iter_source_files(root: Path) -> Iterator[Path]:
    """Yield scannable source files under ``root`` in deterministic order.

    Symlinks are never followed; VCS, virtualenv, ``node_modules``, build, and
    hidden directories are pruned.
    """
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(name for name in dirnames if _keep_dir(name))
        for filename in sorted(filenames):
            path = Path(current) / filename
            if _source_ecosystem(path) is not None and not path.is_symlink():
                yield path


def _read_source(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_SOURCE_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _scan_file(path: Path, ecosystem: str, source: str) -> frozenset[str]:
    if ecosystem == PYPI:
        return scan_python_source(source, path.name)
    return scan_js_source(source)


def scan_source_dir(root: Path, max_files: int = MAX_SOURCE_FILES) -> SourceImports:
    """Scan ``root`` offline and collect prod vs test imports per ecosystem."""
    if not root.is_dir():
        raise SourceScanError(f"source directory not found: {root}")
    sets = _ImportSets()
    scanned = skipped = 0
    truncated = False
    for path in iter_source_files(root):
        if scanned + skipped >= max_files:
            truncated = True
            break
        source = _read_source(path)
        if source is None:
            skipped += 1
            continue
        ecosystem = _source_ecosystem(path) or NPM
        is_test = is_test_path(path.relative_to(root))
        sets.add(ecosystem, _scan_file(path, ecosystem, source), is_test)
        scanned += 1
    return SourceImports(
        prod=_freeze(sets.prod),
        test=_freeze(sets.test),
        files_scanned=scanned,
        files_skipped=skipped,
        truncated=truncated,
    )


def _freeze(buckets: dict[str, set[str]]) -> dict[str, frozenset[str]]:
    return {key: frozenset(value) for key, value in sorted(buckets.items())}


# --------------------------------------------------------------------------- #
# Distribution name -> import name mapping
# --------------------------------------------------------------------------- #

# PEP 503-normalized distribution names whose import name differs.
_PYPI_ALIASES: dict[str, tuple[str, ...]] = {
    "attrs": ("attr", "attrs"),
    "beautifulsoup4": ("bs4",),
    "dnspython": ("dns",),
    "faiss-cpu": ("faiss",),
    "faiss-gpu": ("faiss",),
    "grpcio": ("grpc",),
    "msgpack-python": ("msgpack",),
    "mysqlclient": ("mysqldb",),
    "opencv-contrib-python": ("cv2",),
    "opencv-python": ("cv2",),
    "opencv-python-headless": ("cv2",),
    "pillow": ("pil",),
    "protobuf": ("google",),
    "psycopg2-binary": ("psycopg2",),
    "pycryptodome": ("crypto",),
    "pycryptodomex": ("cryptodome",),
    "pyjwt": ("jwt",),
    "pymongo": ("pymongo", "bson", "gridfs"),
    "pyopenssl": ("openssl",),
    "pyserial": ("serial",),
    "pyyaml": ("yaml",),
    "pyzmq": ("zmq",),
    "ruamel-yaml": ("ruamel",),
    "scikit-image": ("skimage",),
    "scikit-learn": ("sklearn",),
    "setuptools": ("setuptools", "pkg_resources"),
}
_PYPI_NAMESPACES = ("google-", "azure-", "zope-", "backports-", "jaraco-")
_PYTHON_PREFIX = "python-"


def python_import_names(distribution: str) -> frozenset[str]:
    """Candidate top-level import names (casefolded) for a PyPI distribution.

    Combines the alias table (``pyyaml`` -> ``yaml``, ``pillow`` -> ``PIL``,
    ``scikit-learn`` -> ``sklearn`` ...), hyphen-to-underscore normalization,
    the ``python-`` prefix convention (``python-jose`` -> ``jose``), and
    namespace roots (``google-cloud-storage`` -> ``google``).
    """
    normalized = normalize_name(distribution)
    names = {normalized.replace("-", "_"), *_PYPI_ALIASES.get(normalized, ())}
    if normalized.startswith(_PYTHON_PREFIX):
        names.add(normalized.removeprefix(_PYTHON_PREFIX).replace("-", "_"))
    names.update(
        prefix.rstrip("-")
        for prefix in _PYPI_NAMESPACES
        if normalized.startswith(prefix)
    )
    return frozenset(name.casefold() for name in names)


def import_names(name: str, ecosystem: str) -> frozenset[str]:
    """Import names under which a package appears in scanned source code."""
    if ecosystem == PYPI:
        return python_import_names(name)
    if ecosystem == NPM:
        return frozenset({name.lower()})
    return frozenset()


# --------------------------------------------------------------------------- #
# Finding tagging
# --------------------------------------------------------------------------- #


def _children(edges: Sequence[DependencyEdge]) -> dict[str, list[str]]:
    children: dict[str, list[str]] = {}
    for edge in edges:
        children.setdefault(edge.source, []).append(edge.target)
    return children


def _directly_imported(node: DependencyNode, imports: SourceImports) -> bool:
    candidates = import_names(node.name, node.ecosystem)
    return not candidates.isdisjoint(imports.prod_imports(node.ecosystem))


def _is_seed(node: DependencyNode, imports: SourceImports) -> bool:
    return (
        node.depth > 0
        and node.dependency_scope != "dev"
        and _directly_imported(node, imports)
    )


def _descendants(
    seeds: list[str], children: Mapping[str, list[str]], excluded: set[str]
) -> set[str]:
    seen = set(seeds)
    queue = deque(seeds)
    while queue:
        fresh = [c for c in children.get(queue.popleft(), ()) if c not in seen]
        for child in fresh:
            if child not in excluded:
                seen.add(child)
                queue.append(child)
    return seen


def imported_closure(response: AnalyzeResponse, imports: SourceImports) -> set[str]:
    """Node ids imported by prod code, plus their non-dev transitive deps."""
    dev = {node.id for node in response.nodes if node.dependency_scope == "dev"}
    seeds = [node.id for node in response.nodes if _is_seed(node, imports)]
    return _descendants(seeds, _children(response.edges), dev)


def _scanned_status(node: DependencyNode, imported: set[str]) -> ImportStatus | None:
    if node.depth == 0 or node.ecosystem not in SCANNABLE_ECOSYSTEMS:
        return None
    return "IMPORTED_IN_PROD" if node.id in imported else "LOCKFILE_ONLY"


def import_statuses(
    response: AnalyzeResponse, imports: SourceImports | None
) -> dict[str, ImportStatus]:
    """Per-node import status (nodes with an undetermined status are omitted)."""
    statuses: dict[str, ImportStatus] = {
        node.id: "DEV_ONLY" for node in response.nodes if node.dependency_scope == "dev"
    }
    if imports is None:
        return statuses
    imported = imported_closure(response, imports)
    for node in response.nodes:
        status = _scanned_status(node, imported)
        if status is not None:
            statuses.setdefault(node.id, status)
    return statuses


def _tag[F: (SecurityFinding, VulnerabilityFinding)](
    items: Sequence[F], statuses: Mapping[str, ImportStatus]
) -> tuple[F, ...]:
    return tuple(
        item.model_copy(update={"import_status": statuses.get(item.node_id or "")})
        for item in items
    )


def apply_import_status(
    response: AnalyzeResponse, imports: SourceImports | None = None
) -> AnalyzeResponse:
    """Return ``response`` with ``import_status`` set on findings and CVEs.

    Without ``imports`` only dev-scoped packages are tagged (``DEV_ONLY``),
    so callers that never scan source keep their previous output otherwise.
    """
    statuses = import_statuses(response, imports)
    return response.model_copy(
        update={
            "findings": _tag(response.findings, statuses),
            "vulnerabilities": _tag(response.vulnerabilities, statuses),
        }
    )
