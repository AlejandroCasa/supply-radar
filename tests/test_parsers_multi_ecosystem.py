"""Deterministic tests for the multi-ecosystem lockfile, SPDX and Actions parsers."""

from __future__ import annotations

import json
from typing import Any

import pytest

from supply_radar.engine.graph import analyze_graph
from supply_radar.engine.models import (
    InputFormat,
    PackageRecord,
    ParsedGraph,
    SupplyParseError,
)
from supply_radar.engine.parsers import detect_format, parse_supply_input
from supply_radar.engine.parsers._common import (
    load_toml_document,
    load_yaml_mapping,
    npm_purl,
    split_npm_spec,
)
from supply_radar.engine.parsers.cargo_lock import parse_dependency
from supply_radar.engine.parsers.github_actions import (
    action_record,
    is_commit_sha,
    uses_record,
)
from supply_radar.engine.parsers.go_mod import read_go_mod
from supply_radar.engine.parsers.pnpm_lock import dependency_key, package_key
from supply_radar.engine.parsers.poetry_lock import poetry_scope
from supply_radar.engine.parsers.requirements_txt import (
    logical_lines,
    looks_like_requirements,
    parse_requirement,
    url_requirement,
)
from supply_radar.engine.parsers.spdx import package_purl
from supply_radar.engine.parsers.yarn_lock import (
    classic_entries,
    is_berry,
    normalize_descriptor,
    split_pair,
)
from supply_radar.engine.service import analyze_content
from supply_radar.schemas import AnalyzeResponse
from supply_radar.secops.catalog import trusted_catalog
from supply_radar.secops.ecosystems import canonical_ecosystem
from supply_radar.secops.osv import canonical_ecosystem as osv_canonical
from supply_radar.secops.slopsquatting import assess_name
from supply_radar.secops.versions import parse_version, version_parser

SHA = "b4ffde65f46336ab88eb53be808477a3936bae11"


def _parse(content: str, input_format: InputFormat) -> ParsedGraph:
    return parse_supply_input(content, input_format)


def _edges_from(graph: ParsedGraph, source: str) -> set[str]:
    return {target for origin, target in graph.edges if origin == source}


def _findings(analysis: AnalyzeResponse, node_id: str) -> list[str]:
    return [f.signal for f in analysis.findings if f.node_id == node_id]


# ------------------------------------------------------------------ pnpm

PNPM_V9 = """\
lockfileVersion: '9.0'

settings:
  autoInstallPeers: true

importers:

  .:
    dependencies:
      react-dom:
        specifier: ^18.2.0
        version: 18.2.0(react@18.2.0)
      shared:
        specifier: workspace:*
        version: link:packages/shared
    devDependencies:
      typescript:
        specifier: ^5.4.0
        version: 5.4.5

  packages/shared:
    dependencies:
      '@scope/util':
        specifier: ^1.0.0
        version: 1.0.0
    optionalDependencies:
      fsevents:
        specifier: ^2.3.0
        version: 2.3.3

packages:

  '@scope/util@1.0.0':
    resolution: {integrity: sha512-util}

  fsevents@2.3.3:
    resolution: {integrity: sha512-fsevents}

  loose-envify@1.4.0:
    resolution: {tarball: https://registry.example/loose-envify-1.4.0.tgz}

  react-dom@18.2.0:
    resolution: {integrity: sha512-reactdom}

  react@18.2.0:
    resolution: {integrity: sha512-react}

  typescript@5.4.5:
    resolution: {integrity: sha512-ts}

snapshots:

  '@scope/util@1.0.0': {}

  fsevents@2.3.3:
    optional: true

  loose-envify@1.4.0: {}

  react-dom@18.2.0(react@18.2.0):
    dependencies:
      loose-envify: 1.4.0
      react: 18.2.0
      missing-pkg: 9.9.9

  react@18.2.0:
    dependencies:
      loose-envify: 1.4.0

  typescript@5.4.5: {}
"""

PNPM_V6 = """\
lockfileVersion: '6.0'

dependencies:
  express:
    specifier: ^4.18.0
    version: 4.18.2

devDependencies:
  jest:
    specifier: ^29.0.0
    version: 29.7.0

packages:

  /express@4.18.2:
    resolution: {integrity: sha512-express}
    dependencies:
      accepts: 1.3.8
      string-width-cjs: /string-width@4.2.3
    dev: false

  /accepts@1.3.8:
    resolution: {integrity: sha512-accepts}
    dev: false

  /string-width@4.2.3:
    resolution: {integrity: sha512-sw}
    dev: false

  /jest@29.7.0:
    resolution: {integrity: sha512-jest}
    dev: true
"""

PNPM_V5 = """\
lockfileVersion: 5.4

specifiers:
  '@babel/core': ^7.0.0

dependencies:
  '@babel/core': 7.20.0_supports-color@9.0.0

packages:

  /@babel/core/7.20.0_supports-color@9.0.0:
    resolution: {integrity: sha512-core}
    dependencies:
      debug: 4.3.4
    dev: false

  /debug/4.3.4:
    resolution: {integrity: sha512-debug}
    dev: false
"""


def test_pnpm_v9_importers_snapshots_and_scopes() -> None:
    graph = _parse(PNPM_V9, InputFormat.PNPM_LOCK)
    assert graph.input_format is InputFormat.PNPM_LOCK
    assert graph.roots == ["pnpm-importer:.", "pnpm-importer:packages/shared"]
    assert _edges_from(graph, "pnpm-importer:.") == {
        "npm:react-dom@18.2.0",
        "npm:typescript@5.4.5",
        "pnpm-importer:packages/shared",
    }
    assert _edges_from(graph, "npm:react-dom@18.2.0") == {
        "npm:loose-envify@1.4.0",
        "npm:react@18.2.0",
    }
    assert graph.packages["npm:typescript@5.4.5"].scope == "dev"
    assert graph.packages["npm:fsevents@2.3.3"].scope == "optional"
    assert graph.packages["npm:react-dom@18.2.0"].scope is None
    util = graph.packages["npm:@scope/util@1.0.0"]
    assert util.purl == "pkg:npm/%40scope/util@1.0.0"
    assert util.source == "sha512-util"
    envify = graph.packages["npm:loose-envify@1.4.0"]
    assert envify.source == "https://registry.example/loose-envify-1.4.0.tgz"
    assert any("missing-pkg@9.9.9" in warning for warning in graph.warnings)


def test_pnpm_v6_single_project_dev_flags_and_aliases() -> None:
    graph = _parse(PNPM_V6, InputFormat.PNPM_LOCK)
    assert graph.roots == ["pnpm-importer:."]
    assert graph.packages["npm:jest@29.7.0"].scope == "dev"
    assert graph.packages["npm:express@4.18.2"].scope is None
    assert _edges_from(graph, "npm:express@4.18.2") == {
        "npm:accepts@1.3.8",
        "npm:string-width@4.2.3",
    }
    assert all(record.pinned for record in graph.packages.values())


def test_pnpm_v5_legacy_keys_strip_peer_suffix() -> None:
    graph = _parse(PNPM_V5, InputFormat.PNPM_LOCK)
    assert "npm:@babel/core@7.20.0" in graph.packages
    assert _edges_from(graph, "pnpm-importer:.") == {"npm:@babel/core@7.20.0"}
    assert _edges_from(graph, "npm:@babel/core@7.20.0") == {"npm:debug@4.3.4"}


def test_pnpm_key_helpers() -> None:
    assert package_key("/@scope/pkg@1.0.0(react@18.2.0)") == ("@scope/pkg", "1.0.0")
    assert package_key("/left-pad/1.3.0") == ("left-pad", "1.3.0")
    assert package_key("@scope/pkg/2.0.0_peer@1.0.0") == ("@scope/pkg", "2.0.0")
    assert dependency_key("x", "link:../x") is None
    assert dependency_key("x", "workspace:*") is None
    assert dependency_key("alias", "real@2.0.0") == "real@2.0.0"
    assert dependency_key("x", "1.0.0(y@2.0.0)") == "x@1.0.0"


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("packages: {}\n", "lockfileVersion"),
        ("- not\n- a mapping\n", "mapping"),
        ("lockfileVersion: '9.0'\nimporters: [unclosed\n", "Invalid"),
    ],
)
def test_pnpm_malformed(content: str, message: str) -> None:
    with pytest.raises(SupplyParseError, match=message):
        _parse(content, InputFormat.PNPM_LOCK)


# ------------------------------------------------------------------ yarn

YARN_V1 = """\
# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


"@babel/highlight@^7.10.4", "@babel/highlight@^7.12.13":
  version "7.12.13"
  resolved "https://registry.yarnpkg.com/@babel/highlight/-/highlight-7.12.13.tgz"
  integrity sha512-highlight
  dependencies:
    chalk "^2.0.0"
    js-tokens "^4.0.0"
  optionalDependencies:
    fsevents "^2.0.0"

chalk@^2.0.0:
  version "2.4.2"
  resolved "https://registry.yarnpkg.com/chalk/-/chalk-2.4.2.tgz"
  dependencies:
    ghost "^1.0.0"

js-tokens@^4.0.0:
  version "4.0.0"
"""

YARN_BERRY = """\
# This file is generated by running "yarn install" inside your project.

__metadata:
  version: 8
  cacheKey: 10c0

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    lodash: "npm:^4.17.21"
    typescript: "patch:typescript@npm%3A^5.4.0#~builtin<compat/typescript>"
  languageName: unknown
  linkType: soft

"lodash@npm:^4.17.21":
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"
  checksum: 10c0/lodash
  languageName: node
  linkType: hard

"typescript@patch:typescript@npm%3A^5.4.0#~builtin<compat/typescript>":
  version: 5.4.5
  resolution: "typescript@patch:typescript@npm%3A5.4.5#~builtin<compat/typescript>"
  dependencies:
    fsevents: "npm:^2.3.0"
  dependenciesMeta:
    fsevents:
      optional: true
  languageName: node
  linkType: hard
"""


def test_yarn_classic_v1() -> None:
    graph = _parse(YARN_V1, InputFormat.YARN_LOCK)
    assert graph.roots == ["yarn-lockfile:root"]
    highlight = "npm:@babel/highlight@7.12.13"
    assert _edges_from(graph, "yarn-lockfile:root") == {highlight}
    assert _edges_from(graph, highlight) == {"npm:chalk@2.4.2", "npm:js-tokens@4.0.0"}
    assert graph.packages[highlight].source is not None
    warnings = " ".join(graph.warnings)
    assert "ghost@^1.0.0" in warnings
    assert "fsevents" not in warnings


def test_yarn_berry_workspaces_and_protocols() -> None:
    graph = _parse(YARN_BERRY, InputFormat.YARN_LOCK)
    assert graph.roots == ["yarn-workspace:app"]
    assert _edges_from(graph, "yarn-workspace:app") == {
        "npm:lodash@4.17.21",
        "npm:typescript@5.4.5",
    }
    assert graph.packages["yarn-workspace:app"].ecosystem == "workspace"
    assert graph.packages["npm:lodash@4.17.21"].purl == "pkg:npm/lodash@4.17.21"
    assert graph.warnings == []


def test_yarn_helpers() -> None:
    assert is_berry(YARN_BERRY) and not is_berry(YARN_V1)
    assert split_pair('"@a/b" "^1.0.0"') == ("@a/b", "^1.0.0")
    assert split_pair("version 1.0.0") == ("version", "1.0.0")
    assert normalize_descriptor("lodash@npm:^4.0.0") == "lodash@^4.0.0"
    orphan = classic_entries("  version 1.0.0\n    dep ^1\nx@^1:\n  deps:\n    y ^2\n")
    assert len(orphan) == 1 and orphan[0].dependencies == {}


@pytest.mark.parametrize(
    "content",
    ["# yarn lockfile v1\n\n", "__metadata:\n  version: 8\n", ":\n  version 1\n"],
)
def test_yarn_without_entries(content: str) -> None:
    with pytest.raises(SupplyParseError, match="no package entries"):
        _parse(content, InputFormat.YARN_LOCK)


# ---------------------------------------------------------------- poetry

POETRY_LOCK = """\
# This file is automatically @generated by Poetry 1.8.2 and should not be changed.

[[package]]
name = "Requests"
version = "2.31.0"
description = "HTTP"
optional = false
python-versions = ">=3.7"
category = "main"

[package.dependencies]
certifi = ">=2017.4.17"
charset_normalizer = ">=2,<4"
PySocks = {version = ">=1.5.6", optional = true}

[[package]]
name = "certifi"
version = "2024.2.2"
optional = false
python-versions = ">=3.6"

[package.source]
type = "legacy"
url = "https://mirror.example/simple"
reference = "mirror"

[[package]]
name = "charset-normalizer"
version = "3.3.2"
optional = false
python-versions = ">=3.7"

[[package]]
name = "pytest"
version = "8.0.0"
optional = false
python-versions = ">=3.8"
groups = ["dev"]

[package.dependencies]
pluggy = ">=1.3"

[[package]]
name = "pluggy"
version = "1.4.0"
optional = false
python-versions = ">=3.8"
category = "dev"

[metadata]
lock-version = "2.0"
python-versions = "^3.11"
content-hash = "abc"
"""


def test_poetry_lock_graph() -> None:
    graph = _parse(POETRY_LOCK, InputFormat.POETRY_LOCK)
    assert graph.roots == ["poetry-lockfile:root"]
    assert _edges_from(graph, "poetry-lockfile:root") == {
        "pypi:requests@2.31.0",
        "pypi:pytest@8.0.0",
    }
    assert _edges_from(graph, "pypi:requests@2.31.0") == {
        "pypi:certifi@2024.2.2",
        "pypi:charset-normalizer@3.3.2",
    }
    assert graph.packages["pypi:pytest@8.0.0"].scope == "dev"
    assert graph.packages["pypi:pluggy@1.4.0"].scope == "dev"
    assert graph.packages["pypi:requests@2.31.0"].scope is None
    certifi = graph.packages["pypi:certifi@2024.2.2"]
    assert certifi.source == "legacy+https://mirror.example/simple"
    assert certifi.purl == "pkg:pypi/certifi@2024.2.2"
    assert graph.warnings == []


def test_poetry_scope_and_warnings() -> None:
    assert poetry_scope({"optional": True}) == "optional"
    assert poetry_scope({"groups": ["main", "dev"]}) is None
    content = (
        '[[package]]\nname = "a"\nversion = "1"\n'
        '[package.dependencies]\nb = "*"\n'
        'c = [{version = "1", optional = true}]\n'
        '[package.source]\ntype = "directory"\n'
    )
    graph = _parse(content, InputFormat.POETRY_LOCK)
    assert graph.warnings == ["Unresolved poetry dependency 'b' of 'a'."]
    assert graph.packages["pypi:a@1"].source == "directory"


@pytest.mark.parametrize(
    ("content", "message"),
    [("[metadata]\nlock-version = '2.0'\n", "no \\[\\[package"), ("[[x", "Invalid")],
)
def test_poetry_malformed(content: str, message: str) -> None:
    with pytest.raises(SupplyParseError, match=message):
        _parse(content, InputFormat.POETRY_LOCK)


# ---------------------------------------------------------- requirements

REQUIREMENTS = f"""\
# Production requirements
--index-url https://pypi.org/simple
-r base.txt
--constraint constraints.txt
Django==4.2.11 \\
    --hash=sha256:aaa \\
    --hash=sha256:bbb
requests[socks]>=2.31,<3 ; python_version >= "3.8"
flask~=3.0
numpy
black===24.1.0  # pinned formatter
-e git+https://github.com/org/lib.git@{SHA}#egg=org-lib
-e git+https://github.com/org/tool.git@main#egg=tool
-e .
pkg @ https://files.example/pkg-1.0.tar.gz#sha256=ccc
./wheels/local_pkg-2.0.0-py3-none-any.whl
"""


def test_requirements_txt_graph() -> None:
    graph = _parse(REQUIREMENTS, InputFormat.REQUIREMENTS_TXT)
    assert graph.roots == ["requirements:root"]
    direct = _edges_from(graph, "requirements:root")
    assert direct == {
        "pypi:django@4.2.11",
        "pypi:requests",
        "pypi:flask",
        "pypi:numpy",
        "pypi:black@24.1.0",
        f"pypi:org-lib@{SHA}",
        "pypi:tool",
        "pypi:pkg",
        "pypi:local-pkg@2.0.0",
    }
    django = graph.packages["pypi:django@4.2.11"]
    assert django.pinned and django.source == "sha256:aaa"
    assert django.purl == "pkg:pypi/django@4.2.11"
    requests = graph.packages["pypi:requests"]
    assert not requests.pinned and requests.tag == ">=2.31,<3"
    assert graph.packages["pypi:numpy"].tag is None
    assert graph.packages[f"pypi:org-lib@{SHA}"].pinned
    tool = graph.packages["pypi:tool"]
    assert not tool.pinned and tool.tag == "main"
    assert graph.packages["pypi:pkg"].pinned
    assert graph.packages["pypi:local-pkg@2.0.0"].pinned
    warnings = " ".join(graph.warnings)
    assert "base.txt" in warnings and "constraints.txt" in warnings
    assert "editable requirement '.'" in warnings


def test_requirements_helpers() -> None:
    lines = logical_lines("a==1 \\\n  --hash=x\n# c\n\nb\\")
    assert [" ".join(line.split()) for line in lines] == ["a==1 --hash=x", "b"]
    assert parse_requirement("!!!") is None
    assert parse_requirement("x==1.*") == parse_requirement("x == 1.*")
    star = parse_requirement("x==1.*")
    assert star is not None and not star.pinned and star.specifier == "==1.*"
    assert url_requirement("https://example.com/") is None
    archive = url_requirement("https://example.com/archive.zip", "named")
    assert archive is not None and archive.name == "named" and not archive.pinned


def test_requirements_without_entries() -> None:
    with pytest.raises(SupplyParseError, match="no requirements"):
        _parse("# only comments\n-r other.txt\n--pre\n", InputFormat.REQUIREMENTS_TXT)


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        ("flask==3.0.0\nrequests>=2\n", True),
        ("-r base.txt\n", True),
        ("numpy\n", False),
        ("hello world\n", False),
        ("", False),
    ],
)
def test_looks_like_requirements(content: str, expected: bool) -> None:
    assert looks_like_requirements(content) is expected


# ----------------------------------------------------------------- go.mod

GO_MOD = """\
module github.com/acme/service // main module

go 1.22

toolchain go1.22.1

require github.com/spf13/cobra v1.8.0

require (
\tgithub.com/stretchr/testify v1.9.0
\tgolang.org/x/text v0.14.0 // indirect
\tgithub.com/old/dep v1.0.0
\tgithub.com/local/dep v0.1.0
\t"github.com/quoted/mod" v2.0.0+incompatible
\tbroken-line
)

replace github.com/old/dep => github.com/new/dep v1.2.0

replace (
\tgithub.com/local/dep v0.1.0 => ../local-dep
\tgithub.com/unused => github.com/other v1.0.0
\tnot a replace
)

exclude github.com/bad/dep v0.0.1
"""


def test_go_mod_graph() -> None:
    graph = _parse(GO_MOD, InputFormat.GO_MOD)
    root = "go:github.com/acme/service"
    assert graph.roots == [root]
    assert _edges_from(graph, root) == {
        "go:github.com/spf13/cobra@v1.8.0",
        "go:github.com/stretchr/testify@v1.9.0",
        "go:golang.org/x/text@v0.14.0",
        "go:github.com/new/dep@v1.2.0",
        "go:github.com/local/dep",
        "go:github.com/quoted/mod@v2.0.0+incompatible",
    }
    text = graph.packages["go:golang.org/x/text@v0.14.0"]
    assert text.scope == "indirect"
    assert text.purl == "pkg:golang/golang.org/x/text@v0.14.0"
    assert graph.packages["go:github.com/spf13/cobra@v1.8.0"].scope is None
    replaced = graph.packages["go:github.com/new/dep@v1.2.0"]
    assert replaced.source == "replace:github.com/old/dep" and replaced.pinned
    local = graph.packages["go:github.com/local/dep"]
    assert not local.pinned and local.source == "replace:../local-dep"
    assert len(graph.warnings) == 2


def test_go_mod_reader_and_errors() -> None:
    module = read_go_mod(
        "module x\nreplace a v1 => b\nreplace a => c v2\nrequire a v1\n"
    )
    assert module.module == "x"
    assert [item.new_path for item in module.replaces["a"]] == ["b", "c"]
    with pytest.raises(SupplyParseError, match="no 'module'"):
        _parse("go 1.22\nrequire a v1.0.0\n", InputFormat.GO_MOD)


# -------------------------------------------------------------- Cargo.lock

CARGO_LOCK = """\
# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 3

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "serde",
 "rand 0.8.5",
 "rand 0.7.3 (registry+https://github.com/rust-lang/crates.io-index)",
 "ghost",
]

[[package]]
name = "rand"
version = "0.7.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaa"

[[package]]
name = "rand"
version = "0.8.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "bbb"

[[package]]
name = "serde"
version = "1.0.197"
source = "git+https://github.com/serde-rs/serde?rev=abc#abcdef"
"""


def test_cargo_lock_graph() -> None:
    graph = _parse(CARGO_LOCK, InputFormat.CARGO_LOCK)
    assert graph.roots == ["cargo:app@0.1.0"]
    assert _edges_from(graph, "cargo:app@0.1.0") == {
        "cargo:serde@1.0.197",
        "cargo:rand@0.8.5",
        "cargo:rand@0.7.3",
    }
    assert graph.packages["cargo:rand@0.8.5"].purl == "pkg:cargo/rand@0.8.5"
    assert graph.warnings == ["Unresolved Cargo dependency 'ghost' of 'app'."]


def test_cargo_lock_without_workspace_root() -> None:
    content = '[[package]]\nname = "a"\nversion = "1.0.0"\nsource = "registry+x"\n'
    graph = _parse(content, InputFormat.CARGO_LOCK)
    assert graph.roots == ["cargo-lockfile:root"]
    assert _edges_from(graph, "cargo-lockfile:root") == {"cargo:a@1.0.0"}
    assert parse_dependency("a 1.0 (registry+x)") == ("a", "1.0")
    assert parse_dependency("a (registry+x)") == ("a", None)
    assert parse_dependency("") == ("", None)
    with pytest.raises(SupplyParseError, match="no \\[\\[package"):
        _parse("version = 3\n", InputFormat.CARGO_LOCK)


# -------------------------------------------------------------------- SPDX


def _spdx(**overrides: Any) -> dict[str, Any]:
    document: dict[str, Any] = {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "demo",
        "packages": [
            {
                "SPDXID": "SPDXRef-app",
                "name": "app",
                "versionInfo": "1.0.0",
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": "Apache-2.0",
                "downloadLocation": "NOASSERTION",
            },
            {
                "SPDXID": "SPDXRef-lodash",
                "name": "lodash",
                "versionInfo": "4.17.21",
                "licenseConcluded": "MIT",
                "downloadLocation": "https://registry.npmjs.org/lodash",
                "externalRefs": [
                    {"referenceCategory": "SECURITY", "referenceType": "cpe23Type"},
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:npm/lodash@4.17.21",
                    },
                ],
            },
            {
                "SPDXID": "SPDXRef-jest",
                "name": "jest",
                "versionInfo": "^29.0.0",
                "externalRefs": [
                    {"referenceType": "purl", "referenceLocator": "pkg:npm/jest"}
                ],
            },
            {
                "SPDXID": "SPDXRef-alpine",
                "name": "alpine",
                "versionInfo": "latest",
                "externalRefs": [
                    {
                        "referenceType": "purl",
                        "referenceLocator": "pkg:docker/alpine@latest",
                    }
                ],
            },
            {"SPDXID": "SPDXRef-orphan", "name": "orphan", "versionInfo": "NONE"},
            {"name": "no-id"},
        ],
        "relationships": [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": "SPDXRef-app",
            },
            {
                "spdxElementId": "SPDXRef-app",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": "SPDXRef-lodash",
            },
            {
                "spdxElementId": "SPDXRef-jest",
                "relationshipType": "DEV_DEPENDENCY_OF",
                "relatedSpdxElement": "SPDXRef-app",
            },
            {
                "spdxElementId": "SPDXRef-app",
                "relationshipType": "CONTAINS",
                "relatedSpdxElement": "SPDXRef-alpine",
            },
            {
                "spdxElementId": "SPDXRef-app",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": "SPDXRef-ghost",
            },
            {
                "spdxElementId": "SPDXRef-app",
                "relationshipType": "DESCRIBED_BY",
                "relatedSpdxElement": "NOASSERTION",
            },
            {
                "spdxElementId": "SPDXRef-lodash",
                "relationshipType": "GENERATED_FROM",
                "relatedSpdxElement": "SPDXRef-app",
            },
        ],
    }
    document.update(overrides)
    return document


def test_spdx_graph() -> None:
    graph = _parse(json.dumps(_spdx()), InputFormat.SPDX_JSON)
    assert graph.roots == ["SPDXRef-app"]
    # The root already has explicit edges, so orphans are not force-attached.
    assert _edges_from(graph, "SPDXRef-app") == {
        "SPDXRef-lodash",
        "SPDXRef-jest",
        "SPDXRef-alpine",
    }
    app = graph.packages["SPDXRef-app"]
    assert app.license == "Apache-2.0" and app.source is None
    lodash = graph.packages["SPDXRef-lodash"]
    assert lodash.ecosystem == "npm" and lodash.license == "MIT" and lodash.pinned
    jest = graph.packages["SPDXRef-jest"]
    assert jest.scope == "dev" and not jest.pinned
    alpine = graph.packages["SPDXRef-alpine"]
    assert alpine.ecosystem == "oci" and alpine.tag == "latest"
    assert alpine.purl == "pkg:oci/alpine?tag=latest"
    assert graph.packages["SPDXRef-orphan"].version is None
    assert "no-id" not in {record.name for record in graph.packages.values()}
    assert any("SPDXRef-ghost" in warning for warning in graph.warnings)


def test_spdx_document_describes_and_multiple_roots() -> None:
    document = _spdx(
        documentDescribes=["SPDXRef-app", "SPDXRef-orphan", "SPDXRef-missing"],
        relationships=[
            {
                "spdxElementId": "SPDXRef-lodash",
                "relationshipType": "DESCRIBED_BY",
                "relatedSpdxElement": "SPDXRef-DOCUMENT",
            }
        ],
    )
    graph = _parse(json.dumps(document), InputFormat.SPDX_JSON)
    assert graph.roots == ["SPDXRef-app", "SPDXRef-orphan", "SPDXRef-lodash"]
    assert graph.edges == set()
    assert any("SPDXRef-missing" in warning for warning in graph.warnings)


@pytest.mark.parametrize("version", [None, "SPDX-3.0", 2])
def test_spdx_rejects_unsupported_versions(version: object) -> None:
    with pytest.raises(SupplyParseError, match="spdxVersion"):
        _parse(json.dumps(_spdx(spdxVersion=version)), InputFormat.SPDX_JSON)


def test_spdx_purl_helper() -> None:
    assert package_purl({"externalRefs": [{"referenceType": "purl"}]}) is None
    assert package_purl({}) is None


# --------------------------------------------------------- GitHub Actions

WORKFLOW = f"""\
name: CI
on:
  push:
    branches: [main]
jobs:
  test:
    runs-on: ubuntu-latest
    container: python:3.12-slim
    services:
      db:
        image: postgres@sha256:{"a" * 64}
      cache:
        image: ${{{{ matrix.cache }}}}
    steps:
      - uses: actions/checkout@{SHA}
      - uses: actions/setup-python@v5
      - uses: tj-actions/changed-files@main
      - uses: ./.github/actions/local
      - uses: docker://alpine:3.19
      - uses: actions/cache
      - uses: ${{{{ matrix.action }}}}
      - run: echo no-uses
  release:
    uses: acme/workflows/.github/workflows/release.yml@v1.2.0
  bogus: "not a job"
"""

COMPOSITE_ACTION = """\
name: Setup
description: Composite action
runs:
  using: composite
  steps:
    - uses: actions/setup-node@v4
    - run: npm ci
      shell: bash
"""


def test_github_actions_workflow_graph() -> None:
    graph = _parse(WORKFLOW, InputFormat.GITHUB_ACTIONS)
    assert graph.roots == ["github-workflow:CI"]
    assert _edges_from(graph, "github-workflow:CI") == {
        "github-job:test",
        "github-job:release",
    }
    test_deps = _edges_from(graph, "github-job:test")
    assert f"github-actions:actions/checkout@{SHA}" in test_deps
    assert "oci:python:3.12-slim" in test_deps
    assert f"oci:postgres@sha256:{'a' * 64}" in test_deps
    assert "oci:alpine:3.19" in test_deps
    assert "github-actions:./.github/actions/local" in test_deps
    assert _edges_from(graph, "github-job:release") == {
        "github-actions:acme/workflows/.github/workflows/release.yml@v1.2.0"
    }
    pinned = graph.packages[f"github-actions:actions/checkout@{SHA}"]
    assert pinned.pinned and pinned.tag is None and pinned.version == SHA
    assert pinned.ecosystem == "github-actions"
    tagged = graph.packages["github-actions:actions/setup-python@v5"]
    assert not tagged.pinned and tagged.tag == "v5"
    assert tagged.purl == "pkg:github/actions/setup-python@v5"
    branch = graph.packages["github-actions:tj-actions/changed-files@main"]
    assert not branch.pinned and branch.tag == "main"
    unversioned = graph.packages["github-actions:actions/cache"]
    assert not unversioned.pinned and unversioned.version is None
    assert graph.packages["github-actions:./.github/actions/local"].pinned
    warnings = " ".join(graph.warnings)
    assert "has no '@ref'" in warnings
    assert "dynamic expression" in warnings
    assert "dynamic container image" in warnings


def test_github_actions_composite_action() -> None:
    graph = _parse(COMPOSITE_ACTION, InputFormat.GITHUB_ACTIONS)
    assert graph.roots == ["github-workflow:Setup"]
    assert _edges_from(graph, "github-workflow:Setup") == {
        "github-actions:actions/setup-node@v4"
    }


def test_github_actions_mutable_reference_findings() -> None:
    analysis = analyze_content(WORKFLOW, InputFormat.GITHUB_ACTIONS)
    pinned = f"github-actions:actions/checkout@{SHA}"
    assert "tag_without_digest" not in _findings(analysis, pinned)
    assert not any(
        f.category == "mutable_reference" and f.node_id == pinned
        for f in analysis.findings
    )
    assert "tag_without_digest" in _findings(
        analysis, "github-actions:actions/setup-python@v5"
    )
    assert "mutable_tag" in _findings(
        analysis, "github-actions:tj-actions/changed-files@main"
    )
    assert "unpinned" in _findings(analysis, "github-actions:actions/cache")


@pytest.mark.parametrize(
    ("reference", "pinned"),
    [
        (SHA, True),
        (SHA.upper(), False),
        (SHA[:7], False),
        (SHA + "0", False),
        ("v4", False),
        ("v4.1.1", False),
        ("main", False),
        ("master", False),
    ],
)
def test_action_sha_pinning(reference: str, pinned: bool) -> None:
    assert is_commit_sha(reference) is pinned
    record = action_record(f"actions/checkout@{reference}")
    assert record.pinned is pinned
    assert record.tag == (None if pinned else reference)


def test_uses_record_variants() -> None:
    docker = uses_record(f"docker://ghcr.io/acme/tool@sha256:{'b' * 64}")
    assert docker.ecosystem == "oci" and docker.pinned
    assert uses_record("../shared/action").source == "local"


@pytest.mark.parametrize(
    ("content", "message"),
    [("name: nothing\non: push\n", "no 'jobs'"), ("[a, b]\n", "mapping")],
)
def test_github_actions_malformed(content: str, message: str) -> None:
    with pytest.raises(SupplyParseError, match=message):
        _parse(content, InputFormat.GITHUB_ACTIONS)


# --------------------------------------------------------------- detection


@pytest.mark.parametrize(
    ("filename", "expected"),
    [
        ("pnpm-lock.yaml", InputFormat.PNPM_LOCK),
        ("web/yarn.lock", InputFormat.YARN_LOCK),
        ("poetry.lock", InputFormat.POETRY_LOCK),
        ("requirements.txt", InputFormat.REQUIREMENTS_TXT),
        ("requirements-dev.txt", InputFormat.REQUIREMENTS_TXT),
        ("requirements/prod.in", InputFormat.REQUIREMENTS_TXT),
        ("go.mod", InputFormat.GO_MOD),
        ("Cargo.lock", InputFormat.CARGO_LOCK),
        ("dist/app.spdx.json", InputFormat.SPDX_JSON),
        ("spdx.json", InputFormat.SPDX_JSON),
        (".github/workflows/ci.yml", InputFormat.GITHUB_ACTIONS),
        ("C:\\repo\\.github\\workflows\\release.YAML", InputFormat.GITHUB_ACTIONS),
        ("action.yml", InputFormat.GITHUB_ACTIONS),
    ],
)
def test_detect_new_formats_by_filename(filename: str, expected: InputFormat) -> None:
    assert detect_format("", filename) is expected


@pytest.mark.parametrize(
    "filename", ["notes.txt", "config.yml", "workflows/ci.yml", "dev-requirements.md"]
)
def test_detect_ignores_unrelated_filenames(filename: str) -> None:
    with pytest.raises(SupplyParseError, match="Unable to detect"):
        detect_format("plain prose here", filename)


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (PNPM_V9, InputFormat.PNPM_LOCK),
        (PNPM_V5, InputFormat.PNPM_LOCK),
        (YARN_V1, InputFormat.YARN_LOCK),
        (YARN_BERRY, InputFormat.YARN_LOCK),
        (POETRY_LOCK, InputFormat.POETRY_LOCK),
        (CARGO_LOCK, InputFormat.CARGO_LOCK),
        ('[[package]]\nname = "x"\nsource = "registry+y"\n', InputFormat.CARGO_LOCK),
        (GO_MOD, InputFormat.GO_MOD),
        (WORKFLOW, InputFormat.GITHUB_ACTIONS),
        (COMPOSITE_ACTION, InputFormat.GITHUB_ACTIONS),
        (json.dumps(_spdx()), InputFormat.SPDX_JSON),
        ("flask==3.0.0\nrequests>=2.0\n", InputFormat.REQUIREMENTS_TXT),
    ],
)
def test_detect_new_formats_by_content(content: str, expected: InputFormat) -> None:
    assert detect_format(content, "upload.bin") is expected


def test_auto_detected_end_to_end_analysis() -> None:
    for content, filename in (
        (PNPM_V9, "pnpm-lock.yaml"),
        (YARN_V1, "yarn.lock"),
        (POETRY_LOCK, "poetry.lock"),
        (REQUIREMENTS, "requirements.txt"),
        (GO_MOD, "go.mod"),
        (CARGO_LOCK, "Cargo.lock"),
        (json.dumps(_spdx()), "sbom.spdx.json"),
        (WORKFLOW, ".github/workflows/ci.yml"),
    ):
        graph = parse_supply_input(content, filename=filename)
        analysis = analyze_graph(graph, filename)
        assert len(analysis.nodes) == len(graph.packages)
        assert all(node.depth >= 0 for node in analysis.nodes)


def test_scope_propagates_to_dependency_nodes() -> None:
    analysis = analyze_content(GO_MOD, InputFormat.GO_MOD)
    scopes = {node.id: node.scope for node in analysis.nodes}
    assert scopes["go:golang.org/x/text@v0.14.0"] == "indirect"
    assert scopes["go:github.com/spf13/cobra@v1.8.0"] is None


# ------------------------------------------------------- shared helpers


def test_common_helpers() -> None:
    assert split_npm_spec("@scope/a@^1") == ("@scope/a", "^1")
    assert split_npm_spec("plain") == ("plain", "")
    assert npm_purl("a", None) == "pkg:npm/a"
    assert npm_purl("@Types/Node", "20.1.0") == "pkg:npm/%40types/node@20.1.0"
    with pytest.raises(SupplyParseError, match="Invalid demo TOML"):
        load_toml_document("x = ", "demo")
    with pytest.raises(SupplyParseError, match="Invalid demo YAML"):
        load_yaml_mapping("a: [", "demo")
    record = PackageRecord(id="x", name="x", version=None, ecosystem="npm")
    assert record.scope is None


# ------------------------------------------------- SecOps ecosystem wiring


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("PyPI", "pypi"),
        ("npm", "npm"),
        ("Go", "go"),
        ("golang", "go"),
        ("crates.io", "cargo"),
        ("GitHub Actions", "github-actions"),
        ("githubactions", "github-actions"),
    ],
)
def test_canonical_ecosystems(raw: str, expected: str) -> None:
    assert canonical_ecosystem(raw) == expected
    assert osv_canonical(raw) == expected


def test_version_parsers_for_new_ecosystems() -> None:
    for ecosystem in ("Go", "crates.io", "cargo", "GitHub Actions"):
        assert version_parser(ecosystem) is not None
    assert parse_version("go", "v1.10.0") == (1, 10, 0, (1,))
    assert parse_version("cargo", "0.8.5") == (0, 8, 5, (1,))
    assert parse_version("github-actions", SHA) is None


def test_trusted_catalog_new_ecosystems() -> None:
    catalog = trusted_catalog()
    assert catalog.resolve_ecosystem("crates.io") == "cargo"
    assert catalog.resolve_ecosystem("githubactions") == "github-actions"
    assert catalog.resolve_ecosystem("go") is None
    assert assess_name("cargo", "serde").trusted
    assert assess_name("github-actions", "actions/checkout").trusted
    typo = assess_name("github-actions", "actions/chekout")
    assert typo.signal is not None and typo.signal.category == "typosquatting"
    assert assess_name("go", "github.com/x/y").ecosystem is None
