"""Unit and HTTP tests for the offline slopsquatting and license detectors."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from supply_radar.engine.service import analyze_content, scenario_detail
from supply_radar.main import app
from supply_radar.schemas import AnalyzeResponse, DependencyNode, SecurityFinding
from supply_radar.secops import catalog as catalog_module
from supply_radar.secops.audit import audit_nodes, sort_findings
from supply_radar.secops.catalog import (
    CATALOG_DIR,
    SPDX_LICENSES_FILE,
    TRUSTED_PACKAGES_FILE,
    CatalogError,
    parse_spdx_catalog,
    parse_trusted_catalog,
    read_yaml,
    spdx_catalog,
    trusted_catalog,
)
from supply_radar.secops.licenses import (
    audit_licenses,
    classify_identifier,
    classify_license,
    license_finding,
    most_permissive,
    strictest,
)
from supply_radar.secops.slopsquatting import (
    assess_name,
    check_packages,
    closest_trusted,
    confusable_skeleton,
    damerau_levenshtein,
    deletion_variants,
    ecosystem_index,
    has_digest,
    is_adjacent_transposition,
    matching_suffix,
    max_distance_for,
    mutable_reference_finding,
    name_finding,
    normalize_name,
)

client = TestClient(app)
CHECK_PATH = "/api/v1/slopsquatting/check"


def make_node(**overrides: Any) -> DependencyNode:
    """Build a non-root dependency node with sensible defaults."""
    fields: dict[str, Any] = {
        "id": "pypi:demo@1.0.0",
        "name": "demo",
        "version": "1.0.0",
        "ecosystem": "pypi",
        "depth": 1,
        "direct": True,
        "fan_in": 1,
        "fan_out": 0,
        "transitive_reach": 1,
        "license": "MIT",
        "pinned": True,
    }
    fields.update(overrides)
    return DependencyNode(**fields)


def first_signal(ecosystem: str, name: str) -> tuple[str, str, int | None] | None:
    signal = assess_name(ecosystem, name).signal
    if signal is None:
        return None
    return signal.signal, signal.matched, signal.distance


def by_package(findings: tuple[SecurityFinding, ...]) -> dict[str, list[str]]:
    grouped: dict[str, list[str]] = {}
    for finding in findings:
        grouped.setdefault(finding.package, []).append(finding.signal)
    return grouped


# --------------------------------------------------------------------------- #
# Damerau-Levenshtein and normalization
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("source", "target", "expected"),
    [
        ("requests", "requests", 0),
        ("reqeusts", "requests", 1),
        ("ab", "ba", 1),
        ("ca", "abc", 2),
        ("", "abc", 3),
        ("abc", "", 3),
        ("kitten", "sitting", 3),
        ("lodash", "lodahs", 1),
        ("fastapi", "fsatpai", 2),
    ],
)
def test_damerau_levenshtein(source: str, target: str, expected: int) -> None:
    assert damerau_levenshtein(source, target) == expected
    assert damerau_levenshtein(target, source) == expected


def test_adjacent_transposition_detection() -> None:
    assert is_adjacent_transposition("reqeusts", "requests")
    assert not is_adjacent_transposition("requests", "requests")
    assert not is_adjacent_transposition("abc", "abcd")
    assert not is_adjacent_transposition("axc", "abc")
    assert not is_adjacent_transposition("bacd", "abdc")
    assert not is_adjacent_transposition("abc", "bca")


def test_distance_budget_scales_with_length() -> None:
    assert max_distance_for(3) == 0
    assert max_distance_for(5) == 1
    assert max_distance_for(8) == 2


def test_deletion_variants() -> None:
    assert deletion_variants("abc", 0) == frozenset({"abc"})
    assert deletion_variants("abc", 1) == frozenset({"abc", "bc", "ac", "ab"})
    assert "a" in deletion_variants("abc", 2)


@pytest.mark.parametrize(
    ("name", "normalization", "expected"),
    [
        ("Typing_Extensions", "pep503", "typing-extensions"),
        ("zope.interface", "pep503", "zope-interface"),
        ("Foo__-.Bar", "pep503", "foo-bar"),
        ("Lodash", "lowercase", "lodash"),
        ("neo_async", "lowercase", "neo_async"),
        ("docker.io/library/Python", "docker", "python"),
        ("library/nginx", "docker", "nginx"),
        ("grafana/grafana", "docker", "grafana/grafana"),
    ],
)
def test_normalize_name(name: str, normalization: Any, expected: str) -> None:
    assert normalize_name(name, normalization) == expected


def test_confusable_skeleton_folds_lookalikes() -> None:
    homoglyphs = trusted_catalog().homoglyphs
    assert confusable_skeleton("r3qu35t5", homoglyphs) == confusable_skeleton(
        "requests", homoglyphs
    )
    cyrillic_express = "еxprеss"
    assert confusable_skeleton(cyrillic_express, homoglyphs) == "express"


# --------------------------------------------------------------------------- #
# Name assessment
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("ecosystem", "name"),
    [
        ("pypi", "typing_extensions"),
        ("pypi", "Typing.Extensions"),
        ("pypi", "typing-extensions"),
        ("pypi", "Pydantic_Core"),
        ("pypi", "requests"),
        ("npm", "lodash"),
        ("npm", "preact"),
        ("docker", "library/python"),
        ("oci", "docker.io/library/nginx"),
    ],
)
def test_trusted_and_pep503_equivalents_are_not_flagged(
    ecosystem: str, name: str
) -> None:
    assessment = assess_name(ecosystem, name)
    assert assessment.trusted
    assert assessment.signal is None


@pytest.mark.parametrize("name", ["psycopg-binary", "psycopg_binary", "psycopg-pool"])
def test_official_psycopg3_distributions_are_trusted(name: str) -> None:
    """Regression: psycopg v3 wheels were flagged as typosquats of psycopg2."""
    assessment = assess_name("pypi", name)
    assert assessment.trusted
    assert assessment.signal is None


def test_transposition_typosquat() -> None:
    assert first_signal("pypi", "reqeusts") == ("transposition", "requests", 1)
    signal = assess_name("pypi", "reqeusts").signal
    assert signal is not None
    assert signal.category == "typosquatting"
    assert signal.severity == "critical"


def test_edit_distance_typosquat_severity() -> None:
    near = assess_name("pypi", "requestss").signal
    assert near is not None
    assert (near.signal, near.severity, near.distance) == (
        "edit_distance",
        "critical",
        1,
    )
    far = assess_name("pypi", "requestsxy").signal
    assert far is not None
    assert (far.signal, far.severity, far.distance) == ("edit_distance", "high", 2)


@pytest.mark.parametrize(
    ("ecosystem", "name", "matched"),
    [
        ("pypi", "req_uests", "requests"),
        ("pypi", "fast-api", "fastapi"),
        ("pypi", "fast_api", "fastapi"),
        ("npm", "lod-ash", "lodash"),
        ("npm", "body_parser", "body-parser"),
    ],
)
def test_separator_confusion(ecosystem: str, name: str, matched: str) -> None:
    result = first_signal(ecosystem, name)
    assert result is not None
    assert result[:2] == ("separator_confusion", matched)


@pytest.mark.parametrize(
    ("ecosystem", "name", "matched"),
    [
        ("npm", "lod4sh", "lodash"),
        ("npm", "l0dash", "lodash"),
        ("npm", "еxpress", "express"),
        ("pypi", "r3qu35t5", "requests"),
        ("pypi", "рydаntic", "pydantic"),
        ("pypi", "djαngo", "django"),
        ("docker", "pyth0n", "python"),
    ],
)
def test_homoglyph_spoofing(ecosystem: str, name: str, matched: str) -> None:
    result = first_signal(ecosystem, name)
    assert result is not None
    assert result[:2] == ("homoglyph", matched)


def test_homoglyph_detects_beyond_edit_distance() -> None:
    result = first_signal("pypi", "r3qu35t5")
    assert result is not None
    assert result[2] is not None and result[2] > 2


@pytest.mark.parametrize(
    ("ecosystem", "name", "anchor"),
    [
        ("pypi", "fastapi-jwt-helper", "fastapi"),
        ("pypi", "django_auth_helper", "django"),
        ("pypi", "openai-client-sdk", "openai"),
        ("pypi", "langchain-assistant", "langchain"),
        ("pypi", "requests-wrapper", "requests"),
        ("npm", "react-utils", "react"),
        ("npm", "express-auth-kit", "express"),
    ],
)
def test_ai_slopsquatting_pattern(ecosystem: str, name: str, anchor: str) -> None:
    signal = assess_name(ecosystem, name).signal
    assert signal is not None
    assert signal.category == "ai_slopsquatting"
    assert signal.signal == "hallucination_pattern"
    assert signal.matched == anchor
    assert any("absent from the curated" in line for line in signal.evidence)


@pytest.mark.parametrize(
    ("ecosystem", "name"),
    [
        ("pypi", "fastapi-utils"),
        ("pypi", "django-extensions"),
        ("pypi", "flask-jwt-extended"),
        ("pypi", "pydantic-settings"),
        ("pypi", "fastapi-awesome-routing"),
        ("pypi", "invoice-renderer"),
        ("pypi", "zz"),
        ("pypi", ""),
        ("npm", "next-auth"),
    ],
)
def test_no_false_positive_names(ecosystem: str, name: str) -> None:
    assert assess_name(ecosystem, name).signal is None


def test_matching_suffix_prefers_longest() -> None:
    suffixes = ("helper", "jwt-helper", "kit")
    assert matching_suffix("jwt-helper", suffixes) == "jwt-helper"
    assert matching_suffix("auth-kit", suffixes) == "kit"
    assert matching_suffix("routing", suffixes) is None


def test_unsupported_ecosystem_is_not_evaluated() -> None:
    assessment = assess_name("nuget", "Serde")
    assert assessment.ecosystem is None
    assert assessment.normalized == "serde"
    assert not assessment.trusted
    assert assessment.signal is None
    assert ecosystem_index("nuget") is None


def test_overlong_names_skip_distance_scan() -> None:
    index = ecosystem_index("pypi")
    assert index is not None
    assert closest_trusted(index, "x" * 200) is None


def test_name_finding_none_without_signal() -> None:
    assert name_finding(assess_name("pypi", "fastapi"), "fastapi", "pypi", None) is None


# --------------------------------------------------------------------------- #
# Mutable references
# --------------------------------------------------------------------------- #


def test_mutable_container_tag() -> None:
    node = make_node(
        id="pkg:docker/library/python@latest",
        name="python",
        version="latest",
        ecosystem="docker",
        pinned=False,
        tag="latest",
    )
    finding = mutable_reference_finding(node)
    assert finding is not None
    assert (finding.signal, finding.severity) == ("mutable_tag", "high")
    assert len(finding.evidence) == 1
    assert finding.title == "Mutable reference: python@latest"


@pytest.mark.parametrize("ref", ["main", "master", "dev", "nightly", "edge"])
def test_mutable_branch_reference(ref: str) -> None:
    node = make_node(name="rules", version=ref, ecosystem="github", pinned=False)
    finding = mutable_reference_finding(node)
    assert finding is not None
    assert finding.signal == "mutable_branch_ref"


@pytest.mark.parametrize("spec", ["^1.0.28", "~2.6.0", ">=1.0,<2", "*", "1.x", "1 - 2"])
def test_version_range_reference(spec: str) -> None:
    finding = mutable_reference_finding(make_node(version=spec, pinned=False))
    assert finding is not None
    assert (finding.signal, finding.severity) == ("version_range", "medium")


def test_unpinned_without_version_and_tag_without_digest() -> None:
    unpinned = mutable_reference_finding(make_node(version=None, pinned=False))
    assert unpinned is not None
    assert unpinned.signal == "unpinned"
    assert unpinned.title.endswith("@unversioned")
    tagged = mutable_reference_finding(
        make_node(
            name="python", version="3.12", ecosystem="oci", pinned=False, tag="3.12"
        )
    )
    assert tagged is not None
    assert tagged.signal == "tag_without_digest"


def test_pinned_and_digest_references_are_clean() -> None:
    assert mutable_reference_finding(make_node()) is None
    digest = make_node(
        id="oci:python:latest@sha256:abc",
        name="python",
        version="latest",
        ecosystem="oci",
        pinned=True,
        tag="latest",
    )
    assert has_digest(digest)
    assert mutable_reference_finding(digest) is None
    assert not has_digest(make_node(pinned=False, purl="pkg:docker/x@sha256:abc"))


# --------------------------------------------------------------------------- #
# SPDX licenses
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("MIT", "permissive"),
        ("mit", "permissive"),
        ("Apache-2.0", "permissive"),
        ("0BSD", "permissive"),
        ("PSF-2.0", "permissive"),
        ("MPL-2.0", "weak_copyleft"),
        ("LGPL-3.0-only", "weak_copyleft"),
        ("GPL-2.0-only", "copyleft"),
        ("GPL-3.0-or-later", "copyleft"),
        ("AGPL-3.0-only", "copyleft"),
        ("AGPL-3.0-or-later", "copyleft"),
        ("EUPL-1.2", "copyleft"),
        ("SSPL-1.0", "source_available"),
        ("GPL-2.0+", "copyleft"),
        ("MIT+", "permissive"),
        ("Proprietary", "unknown"),
        ("LicenseRef-Commercial", "unknown"),
        (None, "unknown"),
        ("   ", "unknown"),
    ],
)
def test_classify_license(expression: str | None, expected: str) -> None:
    assert classify_license(expression) == expected


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("MIT AND GPL-3.0-only", "copyleft"),
        ("MIT OR Apache-2.0", "permissive"),
        ("MIT OR GPL-3.0-only", "permissive"),
        ("GPL-3.0-only OR LicenseRef-Commercial", "copyleft"),
        ("LicenseRef-A OR LicenseRef-B", "unknown"),
        ("MIT AND LicenseRef-Internal", "unknown"),
        ("GPL-3.0-only AND LicenseRef-Internal", "copyleft"),
        ("MIT AND (SSPL-1.0 OR MPL-2.0)", "weak_copyleft"),
        ("(MIT OR GPL-2.0-only) AND AGPL-3.0-only", "copyleft"),
        ("Apache-2.0 AND SSPL-1.0", "source_available"),
        ("GPL-2.0-or-later WITH Classpath-exception-2.0", "copyleft"),
        ("mit or apache-2.0", "permissive"),
    ],
)
def test_compound_spdx_expressions(expression: str, expected: str) -> None:
    assert classify_license(expression) == expected


@pytest.mark.parametrize(
    "expression",
    [
        "MIT AND",
        "AND MIT",
        "(MIT",
        "MIT)",
        "(MIT OR Apache-2.0",
        "MIT Apache-2.0",
        "(MIT Apache-2.0)",
        "()",
        "MIT WITH",
        "(" * 20 + "MIT" + ")" * 20,
        " AND ".join(["MIT"] * 100),
    ],
)
def test_malformed_or_oversized_expressions_are_unknown(expression: str) -> None:
    assert classify_license(expression) == "unknown"


def test_category_combinators() -> None:
    assert strictest(["permissive", "copyleft", "unknown"]) == "copyleft"
    assert most_permissive(["unknown", "weak_copyleft", "copyleft"]) == "weak_copyleft"
    assert most_permissive(["unknown"]) == "unknown"
    assert classify_identifier("  apache-2.0 ") == "permissive"


def test_license_findings_and_breakdown() -> None:
    nodes = [
        make_node(id="a", name="a", license="MIT"),
        make_node(id="b", name="b", license="AGPL-3.0-only"),
        make_node(id="c", name="c", license="SSPL-1.0"),
        make_node(id="d", name="d", license="LGPL-2.1-only"),
        make_node(id="e", name="e", license=None),
        make_node(id="f", name="f", license="Proprietary"),
    ]
    findings, breakdown = audit_licenses(nodes)
    signals = {f.package: (f.signal, f.severity, f.license_category) for f in findings}
    assert signals == {
        "b": ("strong_copyleft", "high", "copyleft"),
        "c": ("source_available", "high", "source_available"),
        "d": ("weak_copyleft", "info", "weak_copyleft"),
        "e": ("missing_license", "low", "unknown"),
        "f": ("unrecognized_license", "low", "unknown"),
    }
    assert breakdown.total == 6
    assert (breakdown.permissive, breakdown.copyleft) == (1, 1)
    assert (breakdown.source_available, breakdown.weak_copyleft) == (1, 1)
    assert breakdown.unknown == 2
    assert breakdown.catalog_version == spdx_catalog().version
    assert license_finding(nodes[0], "permissive") is None


# --------------------------------------------------------------------------- #
# YAML catalogs
# --------------------------------------------------------------------------- #


def test_bundled_catalogs_are_versioned_and_valid() -> None:
    trusted = trusted_catalog()
    assert trusted.version
    assert {"pypi", "npm", "docker"} <= set(trusted.ecosystems)
    assert trusted.resolve_ecosystem("OCI") == "docker"
    assert trusted.resolve_ecosystem("nuget") is None
    licenses = {entry.id for entry in spdx_catalog().licenses}
    required = {
        "MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "0BSD",
        "PSF-2.0", "MPL-2.0", "LGPL-3.0-only", "GPL-2.0-only", "GPL-3.0-only",
        "GPL-3.0-or-later", "AGPL-3.0-only", "AGPL-3.0-or-later", "SSPL-1.0",
        "EUPL-1.2",
    }  # fmt: skip
    assert required <= licenses


def test_trusted_catalog_covers_demo_packages_and_excludes_squats() -> None:
    pypi = set(trusted_catalog().ecosystems["pypi"].packages)
    npm = set(trusted_catalog().ecosystems["npm"].packages)
    legit_pypi = {"fastapi", "pydantic", "starlette", "requests", "uvicorn", "httpx"}
    legit_npm = {"express", "lodash", "async", "minimist", "mkdirp", "portfinder"}
    assert legit_pypi <= pypi
    assert legit_npm <= npm
    assert not {"reqeusts", "fastapi-jwt-helper"} & pypi


def test_catalog_files_are_parsed_with_safe_load() -> None:
    raw = (CATALOG_DIR / TRUSTED_PACKAGES_FILE).read_text(encoding="utf-8")
    assert yaml.safe_load(raw)["version"] == trusted_catalog().version
    source = Path(catalog_module.__file__).read_text(encoding="utf-8")
    assert "yaml.safe_load(" in source
    assert "yaml.load(" not in source


def test_read_yaml_errors(tmp_path: Path) -> None:
    with pytest.raises(CatalogError, match="Cannot read catalog"):
        read_yaml(tmp_path / "missing.yaml")
    broken = tmp_path / "broken.yaml"
    broken.write_text("version: [unclosed", encoding="utf-8")
    with pytest.raises(CatalogError, match="Cannot read catalog"):
        read_yaml(broken)
    unsafe = tmp_path / "unsafe.yaml"
    unsafe.write_text("!!python/object/apply:os.system ['true']", encoding="utf-8")
    with pytest.raises(CatalogError):
        read_yaml(unsafe)


def _trusted_data() -> dict[str, Any]:
    data = read_yaml(CATALOG_DIR / TRUSTED_PACKAGES_FILE)
    assert isinstance(data, dict)
    return data


def test_trusted_catalog_validation_errors() -> None:
    assert parse_trusted_catalog(_trusted_data()).version == trusted_catalog().version
    with pytest.raises(CatalogError, match="Invalid trusted package catalog"):
        parse_trusted_catalog({"version": "1"})
    bad_glyphs = _trusted_data()
    bad_glyphs["homoglyphs"] = {"rn": "m"}
    with pytest.raises(CatalogError, match="single characters"):
        parse_trusted_catalog(bad_glyphs)
    bad_mode = _trusted_data()
    bad_mode["ecosystems"]["pypi"]["normalization"] = "upper"
    with pytest.raises(CatalogError):
        parse_trusted_catalog(bad_mode)


def test_spdx_catalog_validation_errors() -> None:
    data = read_yaml(CATALOG_DIR / SPDX_LICENSES_FILE)
    assert parse_spdx_catalog(data).version == spdx_catalog().version
    with pytest.raises(CatalogError, match="Invalid SPDX license catalog"):
        parse_spdx_catalog({"version": "1", "licenses": []})
    duplicate = {
        "version": "1",
        "licenses": [
            {"id": "MIT", "name": "MIT", "category": "permissive"},
            {"id": "mit", "name": "MIT", "category": "permissive"},
        ],
    }
    with pytest.raises(CatalogError, match="Duplicate SPDX identifier"):
        parse_spdx_catalog(duplicate)
    bad_category = {
        "version": "1",
        "licenses": [{"id": "X", "name": "X", "category": "unknown"}],
    }
    with pytest.raises(CatalogError):
        parse_spdx_catalog(bad_category)


# --------------------------------------------------------------------------- #
# Audit integration and scenarios
# --------------------------------------------------------------------------- #


def test_audit_skips_roots_and_sorts_by_severity() -> None:
    root = make_node(id="root", name="reqeusts", depth=0, license=None)
    squat = make_node(id="squat", name="reqeusts", license="MIT")
    gpl = make_node(id="gpl", name="fastapi", license="GPL-3.0-only")
    findings, breakdown = audit_nodes([root, squat, gpl], {"root"})
    assert [f.id for f in findings] == ["typosquatting:squat", "license_risk:gpl"]
    assert breakdown.total == 2
    assert sort_findings(tuple(reversed(findings))) == findings


def test_analyze_graph_defaults_remain_backward_compatible() -> None:
    fields = set(AnalyzeResponse.model_fields)
    assert {"findings", "license_breakdown"} <= fields
    response = analyze_content('FROM python:3.12-slim\nRUN pip install "reqeusts>=2"\n')
    signals = by_package(response.findings)
    assert "transposition" in signals["reqeusts"]
    assert "version_range" in signals["reqeusts"]
    assert "tag_without_digest" in signals["python"]


def test_ai_slopsquatting_scenario_findings() -> None:
    detail = scenario_detail("ai-slopsquatting-python")
    assert detail is not None
    findings = detail.analysis.findings
    squat = next(f for f in findings if f.package == "reqeusts")
    assert squat.category == "typosquatting"
    assert squat.matched_package == "requests"
    assert squat.distance == 1
    slop = next(f for f in findings if f.package == "fastapi-jwt-helper")
    assert slop.category == "ai_slopsquatting"
    flagged = {f.package for f in findings if f.category != "license_risk"}
    assert flagged == {"reqeusts", "fastapi-jwt-helper"}
    assert findings[0].severity == "critical"
    assert detail.analysis.license_breakdown.unknown == 22


def test_npm_scenario_has_no_name_or_license_false_positives() -> None:
    detail = scenario_detail("npm-transitive-pollution")
    assert detail is not None
    assert detail.analysis.findings == ()
    breakdown = detail.analysis.license_breakdown
    assert breakdown.permissive == breakdown.total == 16


def test_unpinned_docker_copyleft_scenario_findings() -> None:
    detail = scenario_detail("unpinned-docker-copyleft")
    assert detail is not None
    findings = detail.analysis.findings
    mutable = {f.title for f in findings if f.category == "mutable_reference"}
    assert "Mutable reference: python@latest" in mutable
    assert "Mutable reference: ledger-rules@main" in mutable
    licenses = {f.package: f for f in findings if f.category == "license_risk"}
    assert licenses["pymupdf"].evidence[0] == "Declared license: AGPL-3.0-only."
    assert licenses["bash"].evidence[0] == "Declared license: GPL-3.0-only."
    assert licenses["pymupdf"].severity == licenses["bash"].severity == "high"
    assert not any(f.category == "typosquatting" for f in findings)
    breakdown = detail.analysis.license_breakdown
    assert (breakdown.total, breakdown.copyleft, breakdown.weak_copyleft) == (9, 3, 1)


# --------------------------------------------------------------------------- #
# HTTP API
# --------------------------------------------------------------------------- #


def test_scenario_endpoint_exposes_findings() -> None:
    response = client.get("/api/v1/scenarios/ai-slopsquatting-python")
    assert response.status_code == 200
    analysis = response.json()["analysis"]
    categories = {f["category"] for f in analysis["findings"]}
    assert {"typosquatting", "ai_slopsquatting", "license_risk"} <= categories
    assert analysis["license_breakdown"]["total"] == 22


def test_analyze_endpoint_exposes_findings() -> None:
    payload = {"content": "FROM python:latest\n", "input_format": "Dockerfile"}
    response = client.post("/api/v1/analyze", json=payload)
    assert response.status_code == 200
    body = response.json()
    signals = {f["id"]: f["signal"] for f in body["findings"]}
    assert signals["mutable_reference:oci:python:latest"] == "mutable_tag"
    assert signals["license_risk:oci:python:latest"] == "missing_license"
    assert body["license_breakdown"]["total"] == 1


def test_check_endpoint_flags_squats() -> None:
    payload = {
        "ecosystem": "PyPI",
        "packages": ["reqeusts", "fastapi-jwt-helper", "typing_extensions", "reqeusts"],
    }
    response = client.post(CHECK_PATH, json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["ecosystem"] == "pypi"
    assert body["supported"] is True
    assert body["catalog_version"] == trusted_catalog().version
    results = {r["package"]: r for r in body["results"]}
    assert len(body["results"]) == 3
    assert results["reqeusts"]["findings"][0]["signal"] == "transposition"
    assert results["reqeusts"]["findings"][0]["node_id"] is None
    assert results["reqeusts"]["findings"][0]["id"] == "typosquatting:pypi:reqeusts"
    assert results["fastapi-jwt-helper"]["findings"][0]["category"] == (
        "ai_slopsquatting"
    )
    assert results["typing_extensions"]["trusted"] is True
    assert results["typing_extensions"]["normalized"] == "typing-extensions"


def test_check_endpoint_unsupported_ecosystem_and_aliases() -> None:
    unsupported = check_packages("nuget", ["serde"])
    assert not unsupported.supported
    assert unsupported.results[0].findings == ()
    aliased = client.post(CHECK_PATH, json={"ecosystem": "oci", "packages": ["pyth0n"]})
    assert aliased.json()["ecosystem"] == "docker"
    assert aliased.json()["results"][0]["findings"][0]["signal"] == "homoglyph"


@pytest.mark.parametrize(
    "payload",
    [
        {"ecosystem": "pypi", "packages": []},
        {"ecosystem": "", "packages": ["x"]},
        {"ecosystem": "pypi", "packages": [""]},
        {"ecosystem": "pypi", "packages": ["x" * 215]},
        {"ecosystem": "pypi", "packages": ["x"] * 501},
        {"ecosystem": "pypi", "packages": ["x"], "extra": True},
    ],
)
def test_check_endpoint_rejects_invalid_payloads(payload: dict[str, Any]) -> None:
    assert client.post(CHECK_PATH, json=payload).status_code == 422
