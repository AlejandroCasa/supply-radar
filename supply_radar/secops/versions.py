"""Deterministic, dependency-free version parsing for OSV range matching.

Two orderings are supported, both pure functions of the version string:

* ``PyPI`` -- a PEP 440 subset (epoch, release, ``a``/``b``/``rc`` pre-release,
  ``post`` and ``dev`` segments, local labels ignored).
* ``npm`` -- SemVer 2.0.0 (leading ``v``/``=`` stripped, build metadata ignored,
  pre-release identifiers compared field by field).

Unparseable input yields ``None`` instead of raising so that malformed or
unpinned lockfile entries never crash an analysis.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from supply_radar.secops.ecosystems import canonical_ecosystem

VersionKey = tuple[object, ...]

_PEP440 = re.compile(
    r"""
    ^v?
    (?:(?P<epoch>\d+)!)?
    (?P<release>\d+(?:\.\d+)*)
    (?:[-_.]?(?P<pre_label>alpha|beta|preview|pre|rc|a|b|c)[-_.]?(?P<pre_n>\d*))?
    (?:(?:-(?P<post_implicit>\d+))|(?:[-_.]?(?:post|rev|r)[-_.]?(?P<post_n>\d*)))?
    (?:[-_.]?dev[-_.]?(?P<dev_n>\d*))?
    (?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?
    $
    """,
    re.VERBOSE,
)
_PRE_RANK = {
    "a": 0,
    "alpha": 0,
    "b": 1,
    "beta": 1,
    "c": 2,
    "rc": 2,
    "pre": 2,
    "preview": 2,
}
_FINAL_RANK = 3
_DEV_ONLY_RANK = -1
_NO_DEV = 1 << 62

_SEMVER = re.compile(
    r"""
    ^(?P<major>0|[1-9]\d*)
    (?:\.(?P<minor>0|[1-9]\d*))?
    (?:\.(?P<patch>0|[1-9]\d*))?
    (?:-(?P<pre>[0-9a-z-]+(?:\.[0-9a-z-]+)*))?
    $
    """,
    re.VERBOSE | re.IGNORECASE,
)


def _optional_int(raw: str | None) -> int:
    return int(raw) if raw else 0


def _pep440_pre(label: str | None, number: str | None, dev_only: bool) -> VersionKey:
    if label:
        return (_PRE_RANK[label], _optional_int(number))
    return (_DEV_ONLY_RANK, 0) if dev_only else (_FINAL_RANK, 0)


def pep440_key(version: str) -> VersionKey | None:
    """Return a totally ordered sort key for a PEP 440 version, or ``None``."""
    match = _PEP440.match(version.strip().lower())
    if match is None:
        return None
    release = [int(part) for part in match["release"].split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    post_raw = match["post_implicit"] or match["post_n"]
    has_post = match["post_implicit"] is not None or match["post_n"] is not None
    has_dev = match["dev_n"] is not None
    pre = _pep440_pre(match["pre_label"], match["pre_n"], has_dev and not has_post)
    post = _optional_int(post_raw) if has_post else -1
    dev = _optional_int(match["dev_n"]) if has_dev else _NO_DEV
    return (_optional_int(match["epoch"]), tuple(release), pre, post, dev)


def _prerelease_key(raw: str | None) -> VersionKey:
    if raw is None:
        return (1,)
    fields = tuple(
        (0, int(part), "") if part.isdigit() else (1, 0, part.lower())
        for part in raw.split(".")
    )
    return (0, fields)


def semver_key(version: str) -> VersionKey | None:
    """Return a SemVer 2.0.0 precedence key, or ``None`` when unparseable."""
    cleaned = version.strip().lstrip("=vV").split("+", 1)[0]
    match = _SEMVER.match(cleaned)
    if match is None:
        return None
    return (
        int(match["major"]),
        _optional_int(match["minor"]),
        _optional_int(match["patch"]),
        _prerelease_key(match["pre"]),
    )


VersionParser = Callable[[str], VersionKey | None]

_PARSERS: dict[str, VersionParser] = {
    "pypi": pep440_key,
    "npm": semver_key,
    "go": semver_key,
    "cargo": semver_key,
    "github-actions": semver_key,
}


def version_parser(ecosystem: str) -> VersionParser | None:
    """Return the version-key parser for an OSV/graph ecosystem, if supported."""
    return _PARSERS.get(canonical_ecosystem(ecosystem))


def parse_version(ecosystem: str, version: str | None) -> VersionKey | None:
    """Parse ``version`` with the ecosystem's ordering; ``None`` if impossible."""
    parser = version_parser(ecosystem)
    if parser is None or not version:
        return None
    return parser(version)
