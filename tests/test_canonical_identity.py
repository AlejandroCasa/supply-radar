"""Cross-format canonical identity: lockfiles, SBOMs, OSV, OpenVEX, and PR diff.

The same package described by ``uv.lock``, ``requirements.txt``, CycloneDX,
SPDX, ``package-lock.json``, or ``go.mod`` must resolve to one canonical purl
and therefore match the same advisories, suppressions, and diff identities.
"""

from __future__ import annotations

import json
from datetime import date
from typing import Any

import pytest

from supply_radar.engine.diff import (
    diff_analyses,
    node_key,
    package_key,
    same_versions,
    version_direction,
)
from supply_radar.engine.models import InputFormat
from supply_radar.engine.service import analyze_content
from supply_radar.schemas import AnalyzeResponse
from supply_radar.secops.audit import AuditCatalogs
from supply_radar.secops.openvex import parse_openvex
from supply_radar.secops.osv import build_database, parse_osv_catalog
from supply_radar.secops.suppressions import apply_suppressions

AS_OF = date(2027, 1, 15)

UV_LOCK = """\
version = 1
requires-python = ">=3.12"

[[package]]
name = "app"
version = "1.0.0"
source = { editable = "." }
dependencies = [{ name = "MarkupSafe" }, { name = "typing_extensions" }]

[[package]]
name = "markupsafe"
version = "2.1.5"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "typing-extensions"
version = "4.12.0"
source = { registry = "https://pypi.org/simple" }
"""

REQUIREMENTS = "MarkupSafe==2.1.5\ntyping_extensions==4.12.0\n"

PYPI_PURLS = {
    ("pypi", "markupsafe"): "pkg:pypi/markupsafe@2.1.5",
    ("pypi", "typing-extensions"): "pkg:pypi/typing-extensions@4.12.0",
}


def _cyclonedx(components: list[dict[str, Any]]) -> str:
    refs = [component["bom-ref"] for component in components]
    return json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "component": {"bom-ref": "app", "name": "app", "type": "application"}
            },
            "components": components,
            "dependencies": [{"ref": "app", "dependsOn": refs}],
        }
    )


def _cdx_component(
    ref: str, name: str, version: str, purl: str, group: str | None = None
) -> dict[str, Any]:
    component = {"bom-ref": ref, "name": name, "version": version, "purl": purl}
    if group is not None:
        component["group"] = group
    return component


def _pypi_cyclonedx(markupsafe: str = "2.1.5", typing_ext: str = "4.12.0") -> str:
    return _cyclonedx(
        [
            _cdx_component(
                "c1", "MarkupSafe", markupsafe, f"pkg:pypi/MarkupSafe@{markupsafe}"
            ),
            _cdx_component(
                "c2",
                "typing_extensions",
                typing_ext,
                f"pkg:pypi/typing_extensions@{typing_ext}",
            ),
        ]
    )


def _spdx(packages: list[tuple[str, str, str, str]]) -> str:
    """Build an SPDX 2.3 document from ``(spdx_id, name, version, purl)``."""
    entries: list[dict[str, Any]] = [
        {"SPDXID": "SPDXRef-app", "name": "app", "versionInfo": "1.0.0"}
    ]
    relationships = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "SPDXRef-app",
        }
    ]
    for spdx_id, name, version, purl in packages:
        entries.append(
            {
                "SPDXID": spdx_id,
                "name": name,
                "versionInfo": version,
                "externalRefs": [{"referenceType": "purl", "referenceLocator": purl}],
            }
        )
        relationships.append(
            {
                "spdxElementId": "SPDXRef-app",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": spdx_id,
            }
        )
    return json.dumps(
        {
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "app",
            "packages": entries,
            "relationships": relationships,
        }
    )


PYPI_SPDX = _spdx(
    [
        ("SPDXRef-ms", "MarkupSafe", "2.1.5", "pkg:pypi/markupsafe@2.1.5"),
        (
            "SPDXRef-te",
            "typing-extensions",
            "4.12.0",
            "pkg:pypi/Typing.Extensions@4.12.0",
        ),
    ]
)


def _identities(analysis: AnalyzeResponse) -> dict[tuple[str, str], str | None]:
    return {node_key(n): n.purl for n in analysis.nodes if n.depth > 0}


def _analyze(
    content: str, filename: str | None = None, fmt: InputFormat | None = None
) -> AnalyzeResponse:
    return analyze_content(content, input_format=fmt, filename=filename)


# --------------------------------------------------------------------------- #
# Identical canonical purls across formats
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("content", "filename", "fmt"),
    [
        (UV_LOCK, "uv.lock", None),
        (REQUIREMENTS, "requirements.txt", None),
        (_pypi_cyclonedx(), "bom.json", None),
        (PYPI_SPDX, None, InputFormat.SPDX_JSON),
    ],
    ids=["uv.lock", "requirements.txt", "cyclonedx", "spdx"],
)
def test_pypi_identity_is_format_independent(
    content: str, filename: str | None, fmt: InputFormat | None
) -> None:
    assert _identities(_analyze(content, filename, fmt)) == PYPI_PURLS


def test_npm_scoped_identity_is_format_independent() -> None:
    lock = json.dumps(
        {
            "name": "app",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": {
                    "name": "app",
                    "version": "1.0.0",
                    "dependencies": {"@types/node": "^20"},
                },
                "node_modules/@types/node": {
                    "version": "20.11.0",
                    "resolved": "https://registry.npmjs.org/@types/node/-/node-20.11.0.tgz",
                    "integrity": "sha512-abc",
                },
            },
        }
    )
    cdx = _cyclonedx(
        [
            _cdx_component(
                "n", "node", "20.11.0", "pkg:npm/%40types/node@20.11.0", "@types"
            )
        ]
    )
    spdx = _spdx(
        [("SPDXRef-n", "@types/node", "20.11.0", "pkg:npm/@types/node@20.11.0")]
    )
    expected = {("npm", "@types/node"): "pkg:npm/%40types/node@20.11.0"}
    assert _identities(_analyze(lock, "package-lock.json")) == expected
    assert _identities(_analyze(cdx, "bom.json")) == expected
    assert _identities(_analyze(spdx, fmt=InputFormat.SPDX_JSON)) == expected


GO_MOD = "module example.com/app\n\ngo 1.22\n\nrequire golang.org/x/text v0.14.0\n"
GO_SPDX = _spdx(
    [("SPDXRef-text", "text", "v0.14.0", "pkg:golang/golang.org/x/text@v0.14.0")]
)


def test_go_identity_is_format_independent() -> None:
    expected = {("go", "golang.org/x/text"): "pkg:golang/golang.org/x/text@v0.14.0"}
    assert _identities(_analyze(GO_MOD, "go.mod")) == expected
    spdx = _analyze(GO_SPDX, fmt=InputFormat.SPDX_JSON)
    assert _identities(spdx) == expected
    (text,) = [n for n in spdx.nodes if n.depth > 0]
    assert text.ecosystem == "go"  # 'pkg:golang' maps onto the graph key


# --------------------------------------------------------------------------- #
# PR diff across formats and ecosystem-aware version moves
# --------------------------------------------------------------------------- #


def test_diff_across_formats_is_empty() -> None:
    base = _analyze(UV_LOCK, "uv.lock")
    for head in (
        _analyze(_pypi_cyclonedx(), "bom.json"),
        _analyze(PYPI_SPDX, fmt=InputFormat.SPDX_JSON),
        _analyze(REQUIREMENTS, "requirements.txt"),
    ):
        diff = diff_analyses(base, head)
        assert diff.added_packages == ()
        assert diff.removed_packages == ()
        assert diff.version_changes == ()


def test_semantically_equal_versions_are_not_changes() -> None:
    base = _analyze(UV_LOCK, "uv.lock")
    head = _analyze(_pypi_cyclonedx("2.1.5.0", "v4.12"), "bom.json")
    assert diff_analyses(base, head).version_changes == ()


def test_diff_reports_upgrade_and_downgrade_direction() -> None:
    base = _analyze(UV_LOCK, "uv.lock")
    head = _analyze(_pypi_cyclonedx("3.0.0rc1", "4.12.0rc1"), "bom.json")
    changes = {c.name.lower(): c for c in diff_analyses(base, head).version_changes}
    assert changes["markupsafe"].direction == "upgrade"
    assert changes["markupsafe"].head_versions == ("3.0.0rc1",)
    assert changes["typing_extensions"].direction == "downgrade"


@pytest.mark.parametrize(
    ("ecosystem", "base", "head", "expected"),
    [
        ("pypi", ("1.0",), ("1.0.post1",), "upgrade"),
        ("pypi", ("1.0",), ("1.0.dev1",), "downgrade"),
        ("pypi", ("1!0.1",), ("2.0",), "downgrade"),
        ("npm", ("1.0.0-alpha.10",), ("1.0.0-alpha.2",), "downgrade"),
        ("npm", ("1.0.0", "2.0.0"), ("0.9.0", "3.0.0"), "mixed"),
        ("npm", ("1.0.0", "3.0.0"), ("1.0.0", "2.0.0", "3.0.0"), "unknown"),
        (
            "go",
            ("v0.0.0-20230101000000-aaaaaaaaaaaa",),
            ("v0.0.0-20240101000000-bbbbbbbbbbbb",),
            "upgrade",
        ),
        ("npm", ("latest",), ("1.0.0",), "unknown"),
        ("oci", ("3.11",), ("3.12",), "unknown"),
        ("pypi", (), ("1.0",), "unknown"),
    ],
)
def test_version_direction(
    ecosystem: str, base: tuple[str, ...], head: tuple[str, ...], expected: str
) -> None:
    assert version_direction(ecosystem, base, head) == expected


def test_same_versions() -> None:
    assert same_versions("pypi", ("1.0",), ("1.0.0",))
    assert same_versions("oci", ("latest",), ("latest",))
    assert not same_versions("oci", ("latest",), ("stable",))
    assert not same_versions("npm", ("1.0.0",), ("1.0.1",))


def test_package_key_aliases() -> None:
    assert package_key("golang", "Golang.org/x/Text") == ("go", "golang.org/x/text")
    assert package_key("PyPI", "Typing_Extensions") == ("pypi", "typing-extensions")


# --------------------------------------------------------------------------- #
# OSV matching and OpenVEX suppression through canonical identity
# --------------------------------------------------------------------------- #


def _advisory(
    advisory_id: str, ecosystem: str, name: str, fixed: str, range_type: str
) -> dict[str, Any]:
    return {
        "id": advisory_id,
        "aliases": [],
        "summary": f"Test advisory for {name}",
        "affected": [
            {
                "package": {"ecosystem": ecosystem, "name": name},
                "ranges": [
                    {
                        "type": range_type,
                        "events": [{"introduced": "0"}, {"fixed": fixed}],
                    }
                ],
            }
        ],
        "database_specific": {"severity": "HIGH", "cvss_score": 7.5},
    }


CATALOGS = AuditCatalogs(
    advisories=build_database(
        parse_osv_catalog(
            {
                "catalog_version": "test",
                "advisories": [
                    _advisory("OSV-MS-1", "PyPI", "markupsafe", "3.0.0", "ECOSYSTEM"),
                    _advisory(
                        "OSV-GO-1", "Go", "golang.org/x/text", "0.15.0", "SEMVER"
                    ),
                ],
            }
        )
    )
)


def _advisories(analysis: AnalyzeResponse) -> set[str]:
    return {item.advisory_id for item in analysis.vulnerabilities}


@pytest.mark.parametrize(
    ("content", "filename", "fmt", "expected"),
    [
        (UV_LOCK, "uv.lock", None, {"OSV-MS-1"}),
        (_pypi_cyclonedx(), "bom.json", None, {"OSV-MS-1"}),
        (_pypi_cyclonedx("3.0.0"), "bom.json", None, set()),
        (PYPI_SPDX, None, InputFormat.SPDX_JSON, {"OSV-MS-1"}),
        (GO_MOD, "go.mod", None, {"OSV-GO-1"}),
        # SPDX names the module 'text'; the purl carries the canonical path.
        (GO_SPDX, None, InputFormat.SPDX_JSON, {"OSV-GO-1"}),
    ],
)
def test_osv_matches_by_canonical_identity(
    content: str, filename: str | None, fmt: InputFormat | None, expected: set[str]
) -> None:
    analysis = analyze_content(content, fmt, filename, catalogs=CATALOGS)
    assert _advisories(analysis) == expected


def _vex(advisory_id: str, product: str) -> dict[str, Any]:
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.test/vex/1",
        "author": "SecOps",
        "timestamp": "2027-01-01T00:00:00Z",
        "version": 1,
        "statements": [
            {
                "vulnerability": {"name": advisory_id},
                "products": [{"@id": product}],
                "status": "not_affected",
                "justification": "vulnerable_code_not_in_execute_path",
                "expires": "2027-06-30",
            }
        ],
    }


@pytest.mark.parametrize(
    ("content", "filename", "fmt", "advisory", "product", "suppressed"),
    [
        # Mixed-case name and PEP 440-equivalent version still match.
        (UV_LOCK, "uv.lock", None, "OSV-MS-1", "pkg:pypi/MarkupSafe@2.1.5.0", True),
        (
            _pypi_cyclonedx(),
            "bom.json",
            None,
            "OSV-MS-1",
            "pkg:pypi/markupsafe@2.1.5",
            True,
        ),
        (UV_LOCK, "uv.lock", None, "OSV-MS-1", "pkg:pypi/markupsafe@2.1.4", False),
        # Go: 'v' prefix is insignificant; SPDX short name matched via purl.
        (
            GO_MOD,
            "go.mod",
            None,
            "OSV-GO-1",
            "pkg:golang/golang.org/x/text@0.14.0",
            True,
        ),
        (
            GO_SPDX,
            None,
            InputFormat.SPDX_JSON,
            "OSV-GO-1",
            "pkg:golang/golang.org/x/text",
            True,
        ),
        (GO_MOD, "go.mod", None, "OSV-GO-1", "pkg:golang/golang.org/x/net", False),
    ],
)
def test_openvex_matches_by_canonical_identity(
    content: str,
    filename: str | None,
    fmt: InputFormat | None,
    advisory: str,
    product: str,
    suppressed: bool,
) -> None:
    analysis = analyze_content(content, fmt, filename, catalogs=CATALOGS)
    rules = parse_openvex(_vex(advisory, product), "vex.json")
    outcome = apply_suppressions(analysis, rules, AS_OF)
    assert (advisory not in _advisories(outcome.effective)) is suppressed
