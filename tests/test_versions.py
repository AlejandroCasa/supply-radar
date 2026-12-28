"""Offline ordering tests for PEP 440, SemVer 2.0.0, and Go module versions.

PEP 440 ordering is cross-checked against ``packaging`` (a test-only oracle
already present via ``pytest``); the runtime parser stays dependency-free.
"""

from __future__ import annotations

import itertools
from collections.abc import Callable

import pytest
from packaging.version import Version

from supply_radar.secops.versions import (
    VersionKey,
    compare_versions,
    go_key,
    parse_version,
    pep440_key,
    semver_key,
    version_parser,
    versions_equal,
)


def _assert_strictly_ascending(
    parser: Callable[[str], VersionKey | None], versions: list[str]
) -> None:
    for left, right in itertools.pairwise(versions):
        low, high = parser(left), parser(right)
        assert low is not None and high is not None, (left, right)
        assert low < high, f"{left} should sort before {right}"


# --------------------------------------------------------------------------- #
# PEP 440
# --------------------------------------------------------------------------- #

PEP440_ORDER = [
    "0.9",
    "1.0.dev0",
    "1.0.dev1",
    "1.0a1.dev1",
    "1.0a1",
    "1.0a1.post1.dev1",
    "1.0a1.post1",
    "1.0a2",
    "1.0b1",
    "1.0b2.post345.dev456",
    "1.0b2.post345",
    "1.0rc1.dev1",
    "1.0rc1",
    "1.0",
    "1.0.post1.dev1",
    "1.0.post1",
    "1.0.1",
    "1.1.dev1",
    "1.10",
    "2.0",
    "1!0.1",
    "1!1.0",
    "2!0.0.1",
]


def test_pep440_total_order() -> None:
    _assert_strictly_ascending(pep440_key, PEP440_ORDER)


def test_pep440_matches_packaging_oracle() -> None:
    shuffled = list(reversed(PEP440_ORDER))
    assert sorted(shuffled, key=Version) == PEP440_ORDER
    for left, right in itertools.combinations(PEP440_ORDER, 2):
        expected = (Version(left) > Version(right)) - (Version(left) < Version(right))
        assert compare_versions("PyPI", left, right) == expected


@pytest.mark.parametrize(
    ("left", "right"),
    [
        ("1.0", "1.0.0"),
        ("1.0.0.0", "1"),
        ("1.0-1", "1.0.post1"),
        ("1.0.post", "1.0.post0"),
        ("1.0a", "1.0a0"),
        ("1.0-dev", "1.0.dev0"),
        ("1.0+local.7", "1.0"),
        ("1.0+ubuntu-1", "1.0.0"),
        ("0!1.0", "1.0"),
        ("1.0.RC1", "1.0rc1"),
    ],
)
def test_pep440_equivalence(left: str, right: str) -> None:
    assert pep440_key(left) == pep440_key(right)
    assert versions_equal("pypi", left, right)
    # The oracle agrees once local labels are dropped for range comparison.
    assert Version(Version(left).public) == Version(Version(right).public)


# --------------------------------------------------------------------------- #
# SemVer 2.0.0
# --------------------------------------------------------------------------- #

SEMVER_ORDER = [
    "0.0.1",
    "1.0.0-0",
    "1.0.0-0.3.7",
    "1.0.0-alpha",
    "1.0.0-alpha.1",
    "1.0.0-alpha.2",
    "1.0.0-alpha.10",
    "1.0.0-alpha.beta",
    "1.0.0-beta",
    "1.0.0-beta.2",
    "1.0.0-beta.11",
    "1.0.0-rc.1",
    "1.0.0",
    "1.0.1",
    "1.1.0",
    "2.0.0",
    "10.0.0",
]


def test_semver_precedence() -> None:
    _assert_strictly_ascending(semver_key, SEMVER_ORDER)


@pytest.mark.parametrize(
    ("left", "right"),
    [
        ("1.0.0+build.1", "1.0.0"),
        ("1.0.0-rc.1+build.5", "1.0.0-rc.1"),
        ("v1.2.3", "1.2.3"),
        ("=1.2.3", "1.2.3"),
        ("= v1.2.3", "1.2.3"),
        ("1", "1.0.0"),
        ("1.2", "1.2.0"),
    ],
)
def test_semver_equivalence(left: str, right: str) -> None:
    assert semver_key(left) == semver_key(right)
    assert compare_versions("npm", left, right) == 0


@pytest.mark.parametrize(
    "raw",
    [
        "01.0.0",
        "1.02.0",
        "1.0.0-01",
        "1.0.0-alpha..1",
        "1.0.0+",
        "1.0.0+build..1",
        "vv1.0.0",
        "latest",
        "^1.2.3",
        "1.0.0-beta_1",
    ],
)
def test_semver_rejects_invalid(raw: str) -> None:
    assert semver_key(raw) is None


def test_cargo_and_actions_use_semver() -> None:
    assert compare_versions("crates.io", "1.0.0-beta", "1.0.0") == -1
    assert compare_versions("GitHub Actions", "v4.1.0", "v4.0.9") == 1


# --------------------------------------------------------------------------- #
# Go modules and pseudo-versions
# --------------------------------------------------------------------------- #

GO_ORDER = [
    "v0.0.0-20230101000000-aaaaaaaaaaaa",
    "v0.0.0-20240101000000-000000000000",
    "v0.1.0",
    "v1.2.3",
    "v1.2.4-0.20240102030405-abcdef123456",
    "v1.2.4-0.20240203030405-000000000000",
    "v1.2.4-rc.1",
    "v1.2.4",
    "v2.0.0-20240101000000-abcdefabcdef",
    "v2.0.0+incompatible",
    "v2.1.0+incompatible",
]


def test_go_pseudo_version_order() -> None:
    _assert_strictly_ascending(go_key, GO_ORDER)


def test_go_normalization() -> None:
    assert go_key("v1.2.4+incompatible") == go_key("1.2.4")
    assert compare_versions("golang", "v1.2.3", "1.2.3") == 0
    assert compare_versions("Go", "v0.0.0-20230101000000-abc", "v0.0.1") == -1
    assert version_parser("Go") is go_key


# --------------------------------------------------------------------------- #
# Dispatch helpers
# --------------------------------------------------------------------------- #


def test_compare_and_equality_helpers() -> None:
    assert compare_versions("pypi", "2.0", "10.0") == -1
    assert compare_versions("pypi", "latest", "1.0") is None
    assert compare_versions("deb", "1.0", "1.0") is None
    assert parse_version("maven", "1.0") is None
    assert versions_equal("deb", "1.0", " 1.0 ")
    assert not versions_equal("deb", "1.0", "1.0.0")
    assert not versions_equal("pypi", "1.0", None)
    assert versions_equal("pypi", None, None)
    assert not versions_equal("npm", "1.0.0", "1.0.1")


# --------------------------------------------------------------------------- #
# Mutation-hardening edge cases (`make mutation`)
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("0", "0.0.0", 0),
        ("0", "0.0.1", -1),
        ("1", "1.0", 0),
        ("1.0", "1.0.post0", -1),
        ("1.0.post1", "1.0.post2", -1),
        ("1.0-1", "1.0-2", -1),
        ("1.0-2", "1.0.post2", 0),
        ("1.0.dev1", "1.0a1", -1),
        ("1.0.dev1", "1.0", -1),
    ],
)
def test_pep440_zero_release_and_post_ordering(
    left: str, right: str, expected: int
) -> None:
    assert compare_versions("pypi", left, right) == expected
    assert compare_versions("pypi", right, left) == -expected


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("1.0.0-1", "1.0.0-alpha", -1),
        ("1.0.0-Alpha", "1.0.0-alpha", 0),
        ("1.0.0-alpha.1", "1.0.0-alpha.beta", -1),
        ("1.0.0-rc.1", "1.0.0", -1),
    ],
)
def test_semver_identifier_kinds_and_case(left: str, right: str, expected: int) -> None:
    assert compare_versions("npm", left, right) == expected
    assert compare_versions("npm", right, left) == -expected
