"""Offline parser for pip ``requirements.txt`` files.

Each requirement becomes a direct dependency of a synthetic ``requirements``
root. ``==`` / ``===`` pins are immutable; ranges (``>=``, ``~=``, ``<``),
bare names, and VCS branch/tag refs stay unpinned so the mutable-reference
detector flags them. ``--hash`` values are recorded as the node source,
``-r`` / ``-c`` includes are reported (never followed), and every other
global option is ignored.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass

from supply_radar.engine.models import (
    InputFormat,
    PackageRecord,
    ParsedGraph,
    SupplyParseError,
)
from supply_radar.engine.parsers._common import add_synthetic_root, direct_source_url
from supply_radar.engine.parsers.uv_lock import normalize_name
from supply_radar.engine.purl import purl_for

_LABEL = "requirements.txt"
_COMMENT = re.compile(r"(?:^|\s)#.*$")
_HASH_OPTION = re.compile(r"--hash[=\s]+(\S+)")
_REQUIREMENT = re.compile(
    r"^(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*"
    r"(?:\[[^\]]*\])?\s*(?P<rest>.*)$"
)
_EXACT_PIN = re.compile(r"^===?\s*(?P<version>[^\s,;*]+)$")
_EGG = re.compile(r"[#&]egg=(?P<name>[A-Za-z0-9._-]+)")
_WHEEL = re.compile(r"^(?P<name>[A-Za-z0-9._]+)-(?P<version>[0-9][^-]*)-.*\.whl$")
_COMMIT_SHA = re.compile(r"^[0-9a-f]{40}$")
_VCS_PREFIXES = ("git+", "hg+", "svn+", "bzr+")
_URL_PREFIXES = (*_VCS_PREFIXES, "http://", "https://", "file:")
_DETECT_LINE = re.compile(
    r"^(?:-\S+(?:[ =]\S+)?"
    r"|[A-Za-z0-9][A-Za-z0-9._-]*[ \t]*(?:\[[^\]]*\][ \t]*)?"
    r"(?:(?:===?|~=|!=|[<>]=?|@|;).*)?)$"
)
_OPERATOR = re.compile(r"===?|~=|!=|[<>]=?")
_INCLUDE_OPTIONS = ("-r", "--requirement", "-c", "--constraint")
_EDITABLE_OPTIONS = ("-e", "--editable")


@dataclass(frozen=True, slots=True)
class Requirement:
    """A single parsed requirement line."""

    name: str
    version: str | None
    specifier: str | None
    source: str | None
    pinned: bool
    hashed: bool = False


def parse_requirements_txt(content: str) -> ParsedGraph:
    """Parse a ``requirements.txt`` file into a root-plus-direct-deps graph.

    Once any requirement carries a ``--hash`` (pip hash-checking mode), every
    requirement must; those without one are recorded as missing integrity.
    """
    graph = ParsedGraph(InputFormat.REQUIREMENTS_TXT)
    root = add_synthetic_root(graph, "requirements:root", _LABEL)
    requirements = [
        requirement
        for requirement in (_parse_line(graph, line) for line in logical_lines(content))
        if requirement is not None
    ]
    hash_mode = any(requirement.hashed for requirement in requirements)
    for requirement in requirements:
        graph.add_edge(root, graph.add_package(_record(requirement, hash_mode)))
    if len(graph.packages) == 1:
        raise SupplyParseError("requirements.txt contains no requirements.")
    return graph


def logical_lines(content: str) -> list[str]:
    """Join ``\\`` continuations and strip comments and blank lines."""
    lines: list[str] = []
    buffer = ""
    for raw in content.splitlines():
        text = _COMMENT.sub("", raw).rstrip()
        if text.endswith("\\"):
            buffer += text[:-1] + " "
            continue
        joined = (buffer + text).strip()
        buffer = ""
        if joined:
            lines.append(joined)
    if buffer.strip():
        lines.append(buffer.strip())
    return lines


def looks_like_requirements(content: str) -> bool:
    """Conservative content heuristic: every line is a requirement or option.

    At least one line must carry a version operator or a pip option, so a
    single bare word (or arbitrary prose) is never misdetected.
    """
    lines = logical_lines(content)
    if not lines or not all(_DETECT_LINE.match(line) for line in lines):
        return False
    return any(line.startswith("-") or _OPERATOR.search(line) for line in lines)


def _option_value(line: str, options: tuple[str, ...]) -> str | None:
    for option in options:
        for separator in (" ", "="):
            if line.startswith(option + separator):
                return line[len(option) + 1 :].strip()
    return None


def _parse_line(graph: ParsedGraph, line: str) -> Requirement | None:
    if line.startswith("-"):
        return _parse_option(graph, line)
    if line.startswith(_URL_PREFIXES) or line.startswith((".", "/")):
        return url_requirement(line)
    return parse_requirement(line)


def _parse_option(graph: ParsedGraph, line: str) -> Requirement | None:
    included = _option_value(line, _INCLUDE_OPTIONS)
    if included is not None:
        graph.warn(f"Nested requirements file '{included}' is not followed offline.")
        return None
    editable = _option_value(line, _EDITABLE_OPTIONS)
    if editable is None:
        return None
    requirement = url_requirement(editable)
    if requirement is None:
        graph.warn(f"Ignored editable requirement '{editable}' (no package name).")
    return requirement


def parse_requirement(line: str) -> Requirement | None:
    """Parse a PEP 508 ``name[extras] spec ; markers --hash=...`` line."""
    hashes = _HASH_OPTION.findall(line)
    text = _HASH_OPTION.sub("", line).strip()
    match = _REQUIREMENT.match(text)
    if match is None:
        return None
    rest = match["rest"].split(";", 1)[0].strip()
    if rest.startswith("@"):
        direct = url_requirement(rest[1:].strip(), match["name"])
        return direct
    specifier = rest.replace(" ", "") or None
    pin = _EXACT_PIN.match(specifier or "")
    return Requirement(
        name=match["name"],
        version=pin["version"] if pin else None,
        specifier=None if pin else specifier,
        source=hashes[0] if hashes else None,
        pinned=pin is not None,
        hashed=bool(hashes),
    )


def _vcs_reference(url: str) -> str | None:
    if not url.startswith(_VCS_PREFIXES):
        return None
    path = url.split("#", 1)[0]
    tail = path.rsplit("/", 1)[-1]
    return tail.rsplit("@", 1)[1] if "@" in tail else None


def _url_name(url: str) -> tuple[str | None, str | None]:
    egg = _EGG.search(url)
    if egg is not None:
        return egg["name"], None
    filename = posixpath.basename(url.split("#", 1)[0].split("?", 1)[0])
    wheel = _WHEEL.match(filename)
    if wheel is not None:
        return wheel["name"], wheel["version"]
    stem = filename.split("@", 1)[0].removesuffix(".git")
    return (stem or None), None


def url_requirement(url: str, name: str | None = None) -> Requirement | None:
    """Build a requirement from a VCS, archive, or local-path reference."""
    derived, version = _url_name(url)
    resolved = name or derived
    if resolved is None or not _REQUIREMENT.match(resolved):
        return None
    reference = _vcs_reference(url)
    pinned_ref = reference is not None and _COMMIT_SHA.match(reference) is not None
    hashed = "sha256=" in url
    return Requirement(
        name=resolved,
        version=reference if pinned_ref else version,
        specifier=None if pinned_ref else reference,
        source=url,
        pinned=pinned_ref or hashed or version is not None,
        hashed=hashed,
    )


def _integrity(requirement: Requirement, hash_mode: bool) -> bool | None:
    if requirement.hashed:
        return True
    return False if hash_mode else None


def _record(requirement: Requirement, hash_mode: bool = False) -> PackageRecord:
    normalized = normalize_name(requirement.name)
    version = requirement.version
    return PackageRecord(
        id=f"pypi:{normalized}@{version}" if version else f"pypi:{normalized}",
        name=requirement.name,
        version=version,
        ecosystem="pypi",
        pinned=requirement.pinned,
        tag=requirement.specifier,
        source=requirement.source,
        purl=purl_for("pypi", normalized, version),
        has_integrity=_integrity(requirement, hash_mode),
        direct_url=direct_source_url(requirement.source),
    )
