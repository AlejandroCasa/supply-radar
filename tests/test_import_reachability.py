"""Tests for prod/dev scope classification and offline import-level reachability."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from supply_radar.cli import EXIT_OK, EXIT_USAGE, main
from supply_radar.engine.models import (
    InputFormat,
    PackageRecord,
    classify_scope,
)
from supply_radar.engine.parsers import parse_supply_input
from supply_radar.engine.parsers.cyclonedx import component_scope
from supply_radar.engine.parsers.package_lock import npm_scope
from supply_radar.engine.parsers.uv_lock import reachable_from
from supply_radar.engine.scenarios import get_scenario
from supply_radar.engine.service import analyze_content
from supply_radar.schemas import AnalyzeResponse
from supply_radar.secops import import_reachability
from supply_radar.secops.import_reachability import (
    SourceImports,
    SourceScanError,
    apply_import_status,
    import_names,
    is_test_path,
    js_package_name,
    python_import_names,
    scan_js_source,
    scan_python_source,
    scan_source_dir,
)

CaptureFixture = pytest.CaptureFixture[str]


def _scenario_analysis(
    scenario_id: str, imports: SourceImports | None = None
) -> AnalyzeResponse:
    scenario = get_scenario(scenario_id)
    assert scenario is not None
    return analyze_content(
        scenario.content,
        scenario.input_format,
        scenario.filename,
        source_imports=imports,
    )


def _imports(
    pypi: set[str] | None = None, npm: set[str] | None = None
) -> SourceImports:
    prod = {"pypi": frozenset(pypi or ()), "npm": frozenset(npm or ())}
    return SourceImports(prod=prod, test={})


def _vuln_status(analysis: AnalyzeResponse) -> dict[str, str | None]:
    return {v.package_name: v.import_status for v in analysis.vulnerabilities}


def _scopes(content: str, fmt: InputFormat) -> dict[str, str]:
    parsed = parse_supply_input(content, fmt)
    return {
        record.name: record.classified_scope(fmt) for record in parsed.packages.values()
    }


def _write(root: Path, relative: str, content: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


# --------------------------------------------------------------------------- #
# Python AST scanner
# --------------------------------------------------------------------------- #


def test_python_scanner_collects_absolute_and_dynamic_imports() -> None:
    source = """
import os, yaml as y
import google.cloud.storage
from PIL import Image
from sklearn.linear_model import LinearRegression
from . import sibling
from .pkg import thing
import importlib
mod = importlib.import_module("jose.jwt")
legacy = __import__("dateutil")
dynamic = importlib.import_module(name_variable)
relative = importlib.import_module(".local")
noop = __import__()
other = print("not-an-import")

def f():
    import requests
"""
    assert scan_python_source(source) == frozenset(
        {
            "os",
            "yaml",
            "google",
            "pil",
            "sklearn",
            "importlib",
            "jose",
            "dateutil",
            "requests",
        }
    )


@pytest.mark.parametrize("source", ["def broken(:\n", "x = 1\x00"])
def test_python_scanner_tolerates_unparseable_sources(source: str) -> None:
    assert scan_python_source(source) == frozenset()


# --------------------------------------------------------------------------- #
# JavaScript / TypeScript token scanner
# --------------------------------------------------------------------------- #


def test_js_scanner_covers_es_commonjs_and_dynamic_imports() -> None:
    source = """
import React from 'react';
import { a,
  b } from "lodash/fp";
import * as ns from '@scope/pkg/deep/path';
import 'side-effect-only';
export { thing } from "re-exported";
export * from 're-all';
const fs = require('node:fs');
const express = require("express");
const lazy = await import('lazy-module');
const tpl = require(`template-literal`);
import local from './local';
import abs from '/abs/path';
import internal from '#internal';
import aliased from '@/components/Button';
const chars = Array.from('not-a-package');
obj.require('also-not');
/* import ghost from 'block-commented'; */
// const ghost2 = require('line-commented');
import type { Foo } from 'types-only';
"""
    assert scan_js_source(source) == frozenset(
        {
            "react",
            "lodash",
            "@scope/pkg",
            "side-effect-only",
            "re-exported",
            "re-all",
            "express",
            "lazy-module",
            "template-literal",
            "types-only",
        }
    )


@pytest.mark.parametrize(
    ("specifier", "expected"),
    [
        ("Lodash", "lodash"),
        ("lodash/fp", "lodash"),
        ("@Scope/Pkg/sub", "@scope/pkg"),
        ("@scope", None),
        ("@/alias", None),
        ("@scope/", None),
        ("./rel", None),
        ("../up", None),
        ("/abs", None),
        ("#imports", None),
        ("~/home", None),
        ("node:fs", None),
        ("https://cdn.example/x.js", None),
        ("", None),
    ],
)
def test_js_package_name(specifier: str, expected: str | None) -> None:
    assert js_package_name(specifier) == expected


# --------------------------------------------------------------------------- #
# Distribution -> import name aliases
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("distribution", "module"),
    [
        ("PyYAML", "yaml"),
        ("Pillow", "pil"),
        ("scikit-learn", "sklearn"),
        ("python-jose", "jose"),
        ("python-dateutil", "dateutil"),
        ("typing_extensions", "typing_extensions"),
        ("Typing-Extensions", "typing_extensions"),
        ("pydantic-core", "pydantic_core"),
        ("beautifulsoup4", "bs4"),
        ("google-cloud-storage", "google"),
        ("PyJWT", "jwt"),
        ("ruamel.yaml", "ruamel"),
    ],
)
def test_python_import_names_aliases(distribution: str, module: str) -> None:
    assert module in python_import_names(distribution)


def test_import_names_per_ecosystem() -> None:
    assert import_names("Express", "npm") == frozenset({"express"})
    assert "yaml" in import_names("pyyaml", "pypi")
    assert import_names("golang.org/x/net", "golang") == frozenset()


# --------------------------------------------------------------------------- #
# Source tree walker
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("relative", "expected"),
    [
        ("app/main.py", False),
        ("src/index.ts", False),
        ("tests/test_api.py", True),
        ("pkg/test/helpers.py", True),
        ("web/__tests__/App.tsx", True),
        ("Spec/thing.js", True),
        ("app/test_utils.py", True),
        ("app/utils_test.py", True),
        ("conftest.py", True),
        ("src/button.test.tsx", True),
        ("src/button.spec.mjs", True),
        ("src/contest.py", False),
    ],
)
def test_is_test_path(relative: str, expected: bool) -> None:
    assert is_test_path(Path(relative)) is expected


def test_scan_source_dir_splits_prod_and_test_imports(tmp_path: Path) -> None:
    _write(tmp_path, "app/main.py", "import fastapi\nfrom yaml import safe_load\n")
    _write(tmp_path, "app/broken.py", "def nope(:\n")
    _write(tmp_path, "tests/test_main.py", "import pytest\nimport httpx\n")
    _write(tmp_path, "web/index.ts", "import express from 'express';\n")
    _write(tmp_path, "web/index.test.ts", "import jest from 'jest';\n")
    _write(tmp_path, "web/README.md", "import nothing from 'markdown';\n")
    _write(tmp_path, "node_modules/lib/index.js", "require('vendored');\n")
    _write(tmp_path, ".venv/lib/site.py", "import hidden\n")
    _write(tmp_path, "build/out.js", "require('built');\n")

    imports = scan_source_dir(tmp_path)

    assert imports.prod_imports("pypi") == frozenset({"fastapi", "yaml"})
    assert imports.prod_imports("npm") == frozenset({"express"})
    assert imports.test["pypi"] == frozenset({"pytest", "httpx"})
    assert imports.test["npm"] == frozenset({"jest"})
    assert imports.prod_imports("golang") == frozenset()
    assert imports.files_scanned == 5
    assert imports.files_skipped == 0
    assert imports.truncated is False


def test_scan_source_dir_skips_oversized_files_and_truncates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(import_reachability, "MAX_SOURCE_FILE_BYTES", 16)
    _write(tmp_path, "a.py", "import a_module_with_a_long_name\n")
    _write(tmp_path, "b.py", "import b\n")
    _write(tmp_path, "c.py", "import c\n")

    imports = scan_source_dir(tmp_path, max_files=2)

    assert imports.files_skipped == 1
    assert imports.files_scanned == 1
    assert imports.truncated is True
    assert imports.prod_imports("pypi") == frozenset({"b"})


def test_scan_source_dir_does_not_follow_symlinks(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    _write(outside, "secret.py", "import leaked\n")
    project = tmp_path / "project"
    _write(project, "app.py", "import kept\n")
    try:
        (project / "link.py").symlink_to(outside / "secret.py")
        (project / "linked_dir").symlink_to(outside, target_is_directory=True)
    except OSError:  # pragma: no cover - platforms without symlink support
        pytest.skip("symlinks unsupported")

    assert scan_source_dir(project).prod_imports("pypi") == frozenset({"kept"})


def test_scan_source_dir_rejects_missing_directory(tmp_path: Path) -> None:
    with pytest.raises(SourceScanError, match="source directory not found"):
        scan_source_dir(tmp_path / "missing")
    file_path = tmp_path / "file.py"
    file_path.write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(SourceScanError):
        scan_source_dir(file_path)


def test_scan_source_dir_counts_unreadable_files_as_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path, "a.py", "import a\n")

    def _fail(*_args: object, **_kwargs: object) -> str:
        raise OSError("denied")

    monkeypatch.setattr(Path, "read_text", _fail)
    imports = scan_source_dir(tmp_path)
    assert (imports.files_scanned, imports.files_skipped) == (0, 1)


# --------------------------------------------------------------------------- #
# Scope classification
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("raw", "fmt", "expected"),
    [
        ("dev", InputFormat.REQUIREMENTS_TXT, "dev"),
        ("test", InputFormat.SPDX_JSON, "dev"),
        ("build", InputFormat.SPDX_JSON, "dev"),
        (None, InputFormat.UV_LOCK, "prod"),
        ("optional", InputFormat.PACKAGE_LOCK, "prod"),
        (None, InputFormat.REQUIREMENTS_TXT, "unknown"),
        ("indirect", InputFormat.GO_MOD, "unknown"),
        (None, InputFormat.YARN_LOCK, "unknown"),
    ],
)
def test_classify_scope(raw: str | None, fmt: InputFormat, expected: str) -> None:
    assert classify_scope(raw, fmt) == expected


def test_package_record_explicit_dependency_scope_wins() -> None:
    record = PackageRecord(
        id="x", name="x", version="1", ecosystem="pypi", dependency_scope="dev"
    )
    assert record.classified_scope(InputFormat.REQUIREMENTS_TXT) == "dev"
    plain = PackageRecord(id="y", name="y", version="1", ecosystem="pypi")
    assert plain.classified_scope(InputFormat.REQUIREMENTS_TXT) == "unknown"


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        ({"dev": True}, "dev"),
        ({"dev": True, "optional": True}, "dev"),
        ({"optional": True}, "optional"),
        ({"devOptional": True}, "optional"),
        ({}, None),
    ],
)
def test_npm_scope_flags(entry: dict[str, Any], expected: str | None) -> None:
    assert npm_scope(entry) == expected


def test_package_lock_v3_and_v1_extract_dev_scope() -> None:
    v3 = {
        "lockfileVersion": 3,
        "packages": {
            "": {
                "name": "app",
                "dependencies": {"a": "1"},
                "devDependencies": {"d": "1"},
            },
            "node_modules/a": {"version": "1.0.0"},
            "node_modules/d": {"version": "1.0.0", "dev": True},
        },
    }
    scopes = _scopes(json.dumps(v3), InputFormat.PACKAGE_LOCK)
    assert (scopes["a"], scopes["d"]) == ("prod", "dev")
    v1 = {
        "lockfileVersion": 1,
        "name": "app",
        "dependencies": {
            "a": {"version": "1.0.0"},
            "d": {"version": "1.0.0", "dev": True},
        },
    }
    scopes = _scopes(json.dumps(v1), InputFormat.PACKAGE_LOCK)
    assert (scopes["a"], scopes["d"]) == ("prod", "dev")


_UV_LOCK = """
version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "shared" }, { name = "web" }]

[package.optional-dependencies]
extra = [{ name = "plugin" }]

[package.dev-dependencies]
dev = [{ name = "pytest" }, { name = "shared" }]

[[package]]
name = "web"
version = "1.0.0"
dependencies = [{ name = "shared" }]

[[package]]
name = "shared"
version = "1.0.0"

[[package]]
name = "plugin"
version = "1.0.0"

[[package]]
name = "pytest"
version = "8.0.0"
dependencies = [{ name = "pluggy" }]

[[package]]
name = "pluggy"
version = "1.5.0"
"""


def test_uv_lock_marks_packages_reachable_only_via_dev_groups() -> None:
    scopes = _scopes(_UV_LOCK, InputFormat.UV_LOCK)
    assert scopes["pytest"] == scopes["pluggy"] == "dev"
    assert scopes["shared"] == scopes["web"] == scopes["plugin"] == "prod"
    assert scopes["app"] == "prod"


def test_uv_lock_without_roots_keeps_everything_prod() -> None:
    content = _UV_LOCK.replace('source = { editable = "." }\n', "")
    assert set(_scopes(content, InputFormat.UV_LOCK).values()) == {"prod"}


def test_reachable_from_is_cycle_safe() -> None:
    edges = {("a", "b"), ("b", "a"), ("b", "c"), ("x", "y")}
    assert reachable_from(["a"], edges) == {"a", "b", "c"}


_DEV_PROPERTY = "cdx:npm:package:development"


@pytest.mark.parametrize(
    ("component", "expected"),
    [
        ({"scope": "excluded"}, "dev"),
        ({"scope": "optional"}, "optional"),
        ({"scope": "required"}, None),
        ({}, None),
        ({"properties": [{"name": _DEV_PROPERTY, "value": "true"}]}, "dev"),
        ({"properties": [{"name": _DEV_PROPERTY, "value": "false"}]}, None),
        ({"properties": ["junk", {"name": "other", "value": "true"}]}, None),
        ({"properties": "not-a-list"}, None),
    ],
)
def test_cyclonedx_component_scope(
    component: dict[str, Any], expected: str | None
) -> None:
    assert component_scope(component) == expected


def test_cyclonedx_sbom_dependency_scope_on_nodes() -> None:
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "root", "name": "app"}},
        "components": [
            {"bom-ref": "a", "name": "a", "version": "1", "purl": "pkg:npm/a@1"},
            {
                "bom-ref": "t",
                "name": "t",
                "version": "1",
                "purl": "pkg:npm/t@1",
                "scope": "excluded",
            },
        ],
    }
    analysis = analyze_content(json.dumps(sbom), InputFormat.CYCLONEDX_JSON)
    scopes = {node.id: node.dependency_scope for node in analysis.nodes}
    assert scopes == {"root": "prod", "a": "prod", "t": "dev"}


def test_unscoped_formats_report_unknown_and_scoped_formats_dev() -> None:
    requirements = analyze_content("requests==2.31.0\n", InputFormat.REQUIREMENTS_TXT)
    deps = [n for n in requirements.nodes if n.depth > 0]
    assert deps
    assert {n.dependency_scope for n in deps} == {"unknown"}
    npm = _scenario_analysis("npm-transitive-pollution")
    handlebars = next(n for n in npm.nodes if n.name == "handlebars")
    assert handlebars.scope == "dev"
    assert handlebars.dependency_scope == "dev"


# --------------------------------------------------------------------------- #
# Finding tagging
# --------------------------------------------------------------------------- #


def test_dev_only_tagging_without_source_scan() -> None:
    statuses = _vuln_status(_scenario_analysis("npm-transitive-pollution"))
    assert statuses["handlebars"] == "DEV_ONLY"
    assert statuses["express"] is None
    assert statuses["lodash"] is None
    python = _scenario_analysis("ai-slopsquatting-python")
    findings = {f.package: f.import_status for f in python.findings}
    assert findings["pytest"] == "DEV_ONLY"


def test_npm_source_scan_tags_imported_transitive_and_lockfile_only() -> None:
    analysis = _scenario_analysis(
        "npm-transitive-pollution", _imports(npm={"express", "handlebars"})
    )
    statuses = _vuln_status(analysis)
    assert statuses["express"] == "IMPORTED_IN_PROD"
    # Pulled in transitively by the imported ``express``.
    assert statuses["body-parser"] == "IMPORTED_IN_PROD"
    assert statuses["qs"] == "IMPORTED_IN_PROD"
    # Dev scope wins even when imported.
    assert statuses["handlebars"] == "DEV_ONLY"
    # Only reachable through ``portfinder``, which no prod code imports.
    assert statuses["lodash"] == "LOCKFILE_ONLY"
    assert statuses["async"] == "LOCKFILE_ONLY"
    assert statuses["minimist"] == "LOCKFILE_ONLY"


def test_python_source_scan_uses_import_aliases_and_closure() -> None:
    analysis = _scenario_analysis("ai-slopsquatting-python", _imports(pypi={"fastapi"}))
    statuses = _vuln_status(analysis)
    assert statuses["starlette"] == "IMPORTED_IN_PROD"
    assert statuses["urllib3"] == "LOCKFILE_ONLY"
    findings = {f.package: f.import_status for f in analysis.findings}
    assert findings["pytest"] == "DEV_ONLY"


def test_test_only_imports_do_not_count_as_prod(tmp_path: Path) -> None:
    _write(tmp_path, "tests/test_client.py", "import urllib3\nimport fastapi\n")
    imports = scan_source_dir(tmp_path)
    statuses = _vuln_status(_scenario_analysis("ai-slopsquatting-python", imports))
    assert statuses["urllib3"] == "LOCKFILE_ONLY"
    assert statuses["starlette"] == "LOCKFILE_ONLY"


def test_unscannable_ecosystems_stay_undetermined() -> None:
    analysis = _scenario_analysis("unpinned-docker-copyleft", _imports(pypi={"celery"}))
    by_ecosystem: dict[str, set[str | None]] = {}
    for finding in analysis.findings:
        by_ecosystem.setdefault(finding.ecosystem, set()).add(finding.import_status)
    assert by_ecosystem["pypi"] == {"LOCKFILE_ONLY"}
    # SBOM ``pkg:docker`` / ``pkg:github`` purls map onto canonical ecosystems.
    for ecosystem in ("oci", "deb", "github-actions"):
        assert by_ecosystem[ecosystem] == {None}


def test_apply_import_status_is_idempotent_and_handles_root_findings() -> None:
    analysis = _scenario_analysis("ai-slopsquatting-python")
    root_finding = analysis.findings[0].model_copy(update={"node_id": None})
    patched = analysis.model_copy(update={"findings": (root_finding,)})
    tagged = apply_import_status(patched, _imports(pypi={"fastapi"}))
    assert tagged.findings[0].import_status is None
    once = apply_import_status(analysis, _imports(pypi={"fastapi"}))
    assert apply_import_status(once, _imports(pypi={"fastapi"})) == once


# --------------------------------------------------------------------------- #
# CLI --source-dir
# --------------------------------------------------------------------------- #


@pytest.fixture
def npm_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    scenario = get_scenario("npm-transitive-pollution")
    assert scenario is not None
    (tmp_path / "package-lock.json").write_text(scenario.content, encoding="utf-8")
    _write(tmp_path, "src/server.js", "const express = require('express');\n")
    _write(tmp_path, "src/server.test.js", "const async = require('async');\n")
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_cli_source_dir_text_output(npm_project: Path, capsys: CaptureFixture) -> None:
    code = main(["check", "package-lock.json", "--source-dir", "src"])
    out = capsys.readouterr().out
    assert code == EXIT_OK
    assert "Dependency scope: 12 prod, 4 dev, 0 unknown" in out
    assert "Vulnerability import status: " in out
    assert "LOCKFILE_ONLY" in out
    assert "1 DEV_ONLY" in out
    assert "0 IMPORTED_IN_PROD" not in out


def test_cli_source_dir_json_and_brief(
    npm_project: Path, capsys: CaptureFixture
) -> None:
    code = main(
        [
            "check",
            "package-lock.json",
            "--source-dir",
            "src",
            "--output",
            "json",
            "--brief-out",
            "brief.md",
        ]
    )
    document = json.loads(capsys.readouterr().out)
    assert code == EXIT_OK
    statuses = {
        v["package_name"]: v["import_status"]
        for v in document["analysis"]["vulnerabilities"]
    }
    assert statuses["express"] == "IMPORTED_IN_PROD"
    assert statuses["async"] == "LOCKFILE_ONLY"
    assert statuses["handlebars"] == "DEV_ONLY"
    nodes = {n["name"]: n["dependency_scope"] for n in document["analysis"]["nodes"]}
    assert nodes["handlebars"] == "dev"
    brief = (npm_project / "brief.md").read_text(encoding="utf-8")
    assert "CVE Import Status" in brief
    assert "IMPORTED_IN_PROD" in brief


def test_cli_source_dir_applies_to_base_diff(
    npm_project: Path, capsys: CaptureFixture
) -> None:
    argv = ["check", "package-lock.json", "--base", "package-lock.json"]
    assert main([*argv, "--source-dir", "."]) == EXIT_OK
    assert "PR diff vs base" in capsys.readouterr().out


def test_cli_without_source_dir_only_tags_dev(
    npm_project: Path, capsys: CaptureFixture
) -> None:
    assert main(["check", "package-lock.json"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "Vulnerability import status: 0 IMPORTED_IN_PROD, 0 LOCKFILE_ONLY" in out


def test_cli_text_omits_status_line_when_nothing_tagged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: CaptureFixture
) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert main(["check", "requirements.txt"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "0 prod, 0 dev, 1 unknown" in out
    assert "Vulnerability import status" not in out


def test_cli_missing_source_dir_is_usage_error(
    npm_project: Path, capsys: CaptureFixture
) -> None:
    code = main(["check", "package-lock.json", "--source-dir", "missing"])
    assert code == EXIT_USAGE
    assert "source directory not found" in capsys.readouterr().err
