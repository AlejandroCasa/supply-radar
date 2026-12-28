"""Deterministic, dependency-free version parsing for OSV ranges and PR diffs.

Three orderings are supported, all pure functions of the version string:

* ``PyPI`` -- PEP 440 (epoch ``1!``, release with trailing zeros insignificant
  so ``1.0 == 1.0.0``, ``a``/``b``/``rc`` pre-releases, ``.postN`` and
  ``.devN`` segments; ``+local`` labels are ignored for range comparisons).
  The resulting order is ``dev < a < b < rc < final < post``.
* ``npm`` / ``cargo`` / GitHub Actions -- SemVer 2.0.0 (one leading
  ``v``/``=`` stripped, build metadata validated then ignored, numeric
  pre-release identifiers ordered numerically and below alphanumeric ones,
  and a pre-release always lower than its release). Missing ``minor`` /
  ``patch`` default to ``0`` so OSV bounds such as ``introduced: "0"`` work.
* ``Go`` -- module versions are SemVer with a ``v`` prefix. Pseudo-versions
  (``v0.0.0-20240102030405-abcdef123456``,
  ``v1.2.4-0.20240102030405-abcdef123456``) are SemVer pre-releases ordered
  by their UTC timestamp, and ``+incompatible`` is build metadata.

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
_FINAL_PRE: VersionKey = (_FINAL_RANK, 0)
_DEV_ONLY_PRE: VersionKey = (_DEV_ONLY_RANK, 0)
_NO_POST = -1
_NO_DEV = 1 << 62

_SEMVER = re.compile(
    r"""
    ^(?:=\s*)?v?
    (?P<major>0|[1-9]\d*)
    (?:\.(?P<minor>0|[1-9]\d*))?
    (?:\.(?P<patch>0|[1-9]\d*))?
    (?:-(?P<pre>[0-9a-z-]+(?:\.[0-9a-z-]+)*))?
    (?:\+[0-9a-z-]+(?:\.[0-9a-z-]+)*)?
    $
    """,
    re.VERBOSE | re.IGNORECASE,
)
_LEADING_ZERO = re.compile(r"^0\d+$")
# SemVer precedence: a release outranks any pre-release; numeric identifiers
# sort below alphanumeric ones.
_RELEASE_PRE: VersionKey = (1,)
_NUMERIC_ID = 0
_ALPHANUMERIC_ID = 1


def _optional_int(raw: str | None) -> int:
    return int(raw) if raw else 0


def _pep440_pre(label: str | None, number: str | None, dev_only: bool) -> VersionKey:
    if label:
        return (_PRE_RANK[label], _optional_int(number))
    return _DEV_ONLY_PRE if dev_only else _FINAL_PRE


def pep440_key(version: str) -> VersionKey | None:
    """Return a totally ordered sort key for a PEP 440 version, or ``None``."""
    match = _PEP440.match(version.strip().lower())
    if match is None:
        return None
    release = [int(part) for part in match["release"].split(".")]
    while release[-1] == 0 and len(release) > 1:
        release.pop()
    post_raw = match["post_implicit"] or match["post_n"]
    has_post = match["post_implicit"] is not None or match["post_n"] is not None
    has_dev = match["dev_n"] is not None
    pre = _pep440_pre(match["pre_label"], match["pre_n"], has_dev and not has_post)
    post = _optional_int(post_raw) if has_post else _NO_POST
    dev = _optional_int(match["dev_n"]) if has_dev else _NO_DEV
    return (_optional_int(match["epoch"]), tuple(release), pre, post, dev)


def _prerelease_key(raw: str | None) -> VersionKey | None:
    if raw is None:
        return _RELEASE_PRE
    parts = raw.split(".")
    if any(_LEADING_ZERO.match(part) for part in parts):
        return None
    # The kind tag differs first, so an int is never compared with a str.
    fields = tuple(
        (_NUMERIC_ID, int(part))
        if part.isdigit()
        else (_ALPHANUMERIC_ID, part.casefold())
        for part in parts
    )
    return (0, fields)


def semver_key(version: str) -> VersionKey | None:
    """Return a SemVer 2.0.0 precedence key, or ``None`` when unparseable.

    Build metadata (``+build.5``, Go's ``+incompatible``) is validated but
    ignored for precedence; numeric pre-release identifiers with leading
    zeros are rejected as the specification requires.
    """
    match = _SEMVER.match(version.strip())
    if match is None:
        return None
    pre = _prerelease_key(match["pre"])
    if pre is None:
        return None
    return (
        int(match["major"]),
        _optional_int(match["minor"]),
        _optional_int(match["patch"]),
        pre,
    )


def go_key(version: str) -> VersionKey | None:
    """Return a Go module version key (SemVer plus pseudo-version ordering).

    ``vX.0.0-yyyymmddhhmmss-hash`` precedes ``vX.0.0``, and
    ``vX.Y.(Z+1)-0.yyyymmddhhmmss-hash`` sits strictly between ``vX.Y.Z`` and
    ``vX.Y.(Z+1)``; the fixed-width UTC timestamp orders pseudo-versions of
    the same base chronologically. ``+incompatible`` never affects order.
    """
    return semver_key(version)


VersionParser = Callable[[str], VersionKey | None]

_PARSERS: dict[str, VersionParser] = {
    "pypi": pep440_key,
    "npm": semver_key,
    "go": go_key,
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


def compare_versions(ecosystem: str, left: str, right: str) -> int | None:
    """Return ``-1``/``0``/``1`` comparing two versions, or ``None`` if unordered."""
    left_key = parse_version(ecosystem, left)
    right_key = parse_version(ecosystem, right)
    if left_key is None or right_key is None:
        return None
    return (left_key > right_key) - (left_key < right_key)


def versions_equal(ecosystem: str, left: str | None, right: str | None) -> bool:
    """Ecosystem-aware equality (``1.0 == 1.0.0`` in PyPI), else exact text."""
    if left is None or right is None:
        return left == right
    order = compare_versions(ecosystem, left, right)
    return left.strip() == right.strip() if order is None else order == 0
