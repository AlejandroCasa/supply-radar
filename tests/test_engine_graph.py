"""Unit and HTTP contract tests for the offline supply-chain graph engine."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from supply_radar.api import MAX_BODY_BYTES
from supply_radar.engine.graph import analyze_graph, ancestor_counts, resolve_depths
from supply_radar.engine.models import (
    MAX_INPUT_BYTES,
    MAX_WARNINGS,
    InputFormat,
    PackageRecord,
    ParsedGraph,
    SupplyInputTooLargeError,
    SupplyParseError,
)
from supply_radar.engine.parsers import (
    detect_format,
    enforce_size_limit,
    parse_supply_input,
)
from supply_radar.engine.parsers.cyclonedx import (
    ecosystem_from_purl,
    is_pinned_version,
    licenses_expression,
)
from supply_radar.engine.parsers.dockerfile import (
    expand_variables,
    logical_lines,
    parse_image_reference,
)
from supply_radar.engine.parsers.installers import (
    build_record,
    normalize_command,
    packages_from_command,
    split_npm_spec,
)
from supply_radar.engine.parsers.package_lock import package_name, resolve_module_path
from supply_radar.engine.scenarios import SCENARIOS, get_scenario
from supply_radar.engine.service import analyze_content, scenario_detail
from supply_radar.main import app
from supply_radar.schemas import AnalyzeResponse, DependencyNode

UV_LOCK = """\
version = 1
requires-python = ">=3.12"

[[package]]
name = "demo"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "fastapi" }, { name = "Typing_Extensions" }]

[package.optional-dependencies]
http = [{ name = "httpx" }]

[package.dev-dependencies]
dev = [{ name = "pytest" }, { name = "ghost" }]

[[package]]
name = "fastapi"
version = "0.115.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "starlette" }, { name = "typing-extensions" }]

[[package]]
name = "starlette"
version = "0.38.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "anyio", version = "4.4.0" }]

[[package]]
name = "anyio"
version = "3.7.1"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "anyio"
version = "4.4.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "typing-extensions"
version = "4.12.2"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "httpx"
version = "0.27.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "anyio", version = "3.7.1" }]

[[package]]
name = "pytest"
version = "8.3.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "local-tool"
source = { path = "tools/local" }
"""

PACKAGE_LOCK_V3: dict[str, object] = {
    "name": "web",
    "version": "1.0.0",
    "lockfileVersion": 3,
    "packages": {
        "": {
            "name": "web",
            "version": "1.0.0",
            "dependencies": {"a": "^1.0.0", "@scope/ui": "2.0.0", "ws-lib": "*"},
            "devDependencies": {"jest": "^29.0.0"},
        },
        "node_modules/a": {
            "version": "1.0.0",
            "license": "MIT",
            "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
            "dependencies": {"b": "^2.0.0"},
            "optionalDependencies": {"fsevents": "^2.0.0"},
        },
        "node_modules/a/node_modules/b": {
            "version": "2.0.0",
            "license": {"type": "ISC"},
            "dependencies": {"a": "^1.0.0", "c": "^1.0.0"},
        },
        "node_modules/b": {"version": "1.0.0"},
        "node_modules/c": {"version": "1.0.0", "license": "GPL-3.0-only"},
        "node_modules/@scope/ui": {"version": "2.0.0", "dependencies": {"c": "1"}},
        "node_modules/jest": {"version": "29.7.0", "dev": True},
        "node_modules/ws-lib": {"resolved": "packages/ws-lib", "link": True},
        "node_modules/dangling": {"resolved": "packages/missing", "link": True},
        "packages/ws-lib": {"name": "ws-lib", "version": "0.0.1"},
        "node_modules/bad": "not-an-object",
    },
}

PACKAGE_LOCK_V1: dict[str, object] = {
    "name": "legacy-app",
    "version": "0.9.0",
    "lockfileVersion": 1,
    "dependencies": {
        "express": {
            "version": "4.17.1",
            "requires": {"debug": "2.6.9"},
            "dependencies": {
                "debug": {"version": "2.6.9", "requires": {"ms": "2.0.0"}}
            },
        },
        "ms": {"version": "2.0.0"},
        "left-pad": {"version": "1.3.0"},
        "broken": "nope",
    },
}

CYCLONEDX_16: dict[str, object] = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "metadata": {
        "component": {"bom-ref": "app", "name": "app", "version": "1.0.0"},
    },
    "components": [
        {
            "bom-ref": "pkg:maven/org.example/core@1.2.3",
            "group": "org.example",
            "name": "core",
            "version": "1.2.3",
            "purl": "pkg:maven/org.example/core@1.2.3",
            "licenses": [
                {"license": {"id": "Apache-2.0"}},
                {"license": {"name": "Custom License"}},
                {"license": {"id": "Apache-2.0"}},
                {"license": "invalid"},
                "invalid",
            ],
            "components": [
                {
                    "name": "core-shaded",
                    "version": "1.2.3",
                    "purl": "pkg:maven/org.example/core-shaded@1.2.3",
                }
            ],
        },
        {
            "name": "nginx",
            "version": "1.27",
            "purl": "pkg:docker/library/nginx@sha256:abc123",
        },
        {"name": "no-purl", "version": "^1.0.0"},
        {"version": "1.0"},
        "not-a-component",
    ],
}

CYCLONEDX_15_WITH_DEPS: dict[str, object] = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "metadata": {"component": {"bom-ref": "svc", "name": "svc"}},
    "components": [
        {"bom-ref": "x", "name": "x", "version": "1.0.0", "purl": "pkg:npm/x@1.0.0"},
        {"bom-ref": "y", "name": "y", "version": "latest", "purl": "pkg:oci/y@latest"},
    ],
    "dependencies": [
        {"ref": "svc", "dependsOn": ["x"]},
        {"ref": "x", "dependsOn": ["y", "ghost", 7]},
        {"ref": "y", "dependsOn": ["x"]},
        {"ref": "y"},
        "garbage",
    ],
}

DOCKERFILE = """\
# syntax=docker/dockerfile:1
ARG PY_VERSION=3.12
ARG BASE_DIGEST
FROM --platform=$BUILDPLATFORM python:${PY_VERSION}-slim AS builder
RUN pip install --no-cache-dir -r requirements.txt \\
    && pip install "fastapi==0.115.0" uvicorn[standard]>=0.30 -e . \\
    && python3 -m pip install requests==2.32.3
RUN --mount=type=cache,target=/root/.cache uv pip install httpx==0.27.0
RUN ["npm", "install", "-g", "left-pad@1.3.0", "@scope/tool@^2.0.0", "lodash"]
RUN apt-get update && apt-get install -y --no-install-recommends curl=7.88.1 git
RUN apk add --no-cache musl-dev && echo done
FROM node:20@sha256:deadbeef AS assets
RUN yarn add react@18.3.1
FROM scratch AS empty
FROM gcr.io/distroless/python3
COPY --from=builder /app /app
COPY --from=assets /dist /dist
COPY --from=1 /x /x
COPY --from=busybox:1.36 /bin/sh /bin/sh
COPY ./local /local
"""


def _node(result: AnalyzeResponse, node_id: str) -> DependencyNode:
    return next(node for node in result.nodes if node.id == node_id)


# --------------------------------------------------------------------- uv.lock


def test_uv_lock_builds_direct_and_transitive_graph() -> None:
    result = analyze_content(UV_LOCK, InputFormat.UV_LOCK)
    assert result.input_format is InputFormat.UV_LOCK
    assert result.roots[0] == "pypi:demo@0.1.0"
    root = _node(result, "pypi:demo@0.1.0")
    assert root.depth == 0 and not root.direct
    fastapi = _node(result, "pypi:fastapi@0.115.0")
    assert fastapi.direct and fastapi.depth == 1
    assert fastapi.purl == "pkg:pypi/fastapi@0.115.0"
    assert fastapi.source == "registry:https://pypi.org/simple"
    assert _node(result, "pypi:typing-extensions@4.12.2").fan_in == 2
    assert _node(result, "pypi:anyio@4.4.0").depth == 3
    assert _node(result, "pypi:anyio@3.7.1").depth == 2
    assert _node(result, "pypi:pytest@8.3.0").direct
    assert any("ghost" in warning for warning in result.warnings)


def test_uv_lock_unversioned_orphan_becomes_extra_root() -> None:
    result = analyze_content(UV_LOCK, InputFormat.UV_LOCK)
    orphan = _node(result, "pypi:local-tool")
    assert orphan.depth == 0
    assert not orphan.pinned
    assert orphan.source == "path:tools/local"
    assert "pypi:local-tool" in result.roots


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("[[package]\nname=", "Invalid uv.lock TOML"),
        ("version = 1\n", "no \\[\\[package\\]\\]"),
        ('version = 1\n[[package]]\nversion = "1"\n', "no \\[\\[package\\]\\]"),
    ],
)
def test_uv_lock_malformed_inputs(content: str, message: str) -> None:
    with pytest.raises(SupplyParseError, match=message):
        parse_supply_input(content, InputFormat.UV_LOCK)


def test_uv_lock_without_explicit_root_uses_entry_points() -> None:
    content = """\
[[package]]
name = "b"
version = "1.0"
dependencies = [{ name = "a" }]

[[package]]
name = "a"
version = "1.0"
"""
    result = analyze_content(content)
    assert result.roots == ("pypi:b@1.0",)
    assert _node(result, "pypi:a@1.0").direct


# ----------------------------------------------------------- package-lock.json


def test_package_lock_v3_nested_resolution_and_licenses() -> None:
    result = analyze_content(json.dumps(PACKAGE_LOCK_V3), filename="package-lock.json")
    assert result.input_format is InputFormat.PACKAGE_LOCK
    assert result.roots[0] == "npm:web@1.0.0"
    nested_b = _node(result, "npm:b@2.0.0")
    assert nested_b.license == "ISC"
    assert nested_b.depth == 2
    assert _node(result, "npm:a@1.0.0").license == "MIT"
    assert _node(result, "npm:c@1.0.0").license == "GPL-3.0-only"
    assert _node(result, "npm:@scope/ui@2.0.0").direct
    assert _node(result, "npm:jest@29.7.0").direct
    assert _node(result, "npm:ws-lib@0.0.1").direct
    assert "npm:b@1.0.0" in result.roots
    edges = {(edge.source, edge.target) for edge in result.edges}
    assert ("npm:b@2.0.0", "npm:a@1.0.0") in edges
    assert any("fsevents" in warning for warning in result.warnings)


def test_package_lock_v1_legacy_dependencies_fallback() -> None:
    result = analyze_content(json.dumps(PACKAGE_LOCK_V1))
    assert result.roots[0] == "npm:legacy-app@0.9.0"
    assert _node(result, "npm:express@4.17.1").direct
    assert _node(result, "npm:left-pad@1.3.0").direct
    assert _node(result, "npm:debug@2.6.9").depth == 2
    assert _node(result, "npm:ms@2.0.0").depth == 3


def test_package_lock_helpers() -> None:
    packages: dict[str, dict[str, object]] = {
        "node_modules/a": {},
        "node_modules/a/node_modules/b": {},
        "node_modules/c": {},
    }
    nested = "node_modules/a/node_modules/b"
    assert resolve_module_path(packages, nested, "c") == "node_modules/c"
    assert resolve_module_path(packages, "node_modules/a", "b") == nested
    assert resolve_module_path(packages, nested, "zzz") is None
    assert package_name("node_modules/@s/x", {}) == "@s/x"
    assert package_name("packages/w", {"name": "w"}) == "w"
    assert package_name("packages/w", {}) == "packages/w"


def test_package_lock_root_name_fallback() -> None:
    lock = {"lockfileVersion": 2, "packages": {"": {}, "node_modules/x": {}}}
    result = analyze_content(json.dumps(lock), InputFormat.PACKAGE_LOCK)
    assert result.roots[0] == "npm:root"
    assert not _node(result, "npm:x").pinned


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ("{not json", "Invalid package-lock.json JSON"),
        ("[1, 2]", "object at the top level"),
        ('{"lockfileVersion": 9, "packages": {}}', "lockfileVersion"),
        ('{"lockfileVersion": 3, "packages": {}}', "no 'packages'"),
        ("[" * 100_000 + "]" * 100_000, "nested too deeply|object at the top"),
    ],
)
def test_package_lock_malformed_inputs(payload: str, message: str) -> None:
    with pytest.raises(SupplyParseError, match=message):
        parse_supply_input(payload, InputFormat.PACKAGE_LOCK)


# ------------------------------------------------------------------ CycloneDX


def test_cyclonedx_16_flat_sbom_links_root_to_components() -> None:
    result = analyze_content(json.dumps(CYCLONEDX_16), filename="bom.json")
    assert result.input_format is InputFormat.CYCLONEDX_JSON
    assert result.roots == ("app",)
    core = _node(result, "pkg:maven/org.example/core@1.2.3")
    assert core.direct
    assert core.name == "org.example/core"
    assert core.ecosystem == "maven"
    assert core.license == "Apache-2.0 AND Custom License"
    nginx = _node(result, "pkg:docker/library/nginx@sha256:abc123")
    assert nginx.pinned and nginx.tag == "1.27" and nginx.ecosystem == "oci"
    assert nginx.purl == "pkg:oci/nginx@sha256:abc123"
    loose = _node(result, "no-purl@^1.0.0")
    assert loose.ecosystem == "generic" and not loose.pinned
    assert _node(result, "pkg:maven/org.example/core-shaded@1.2.3").direct


def test_cyclonedx_15_dependencies_with_cycle_and_unknown_refs() -> None:
    result = analyze_content(json.dumps(CYCLONEDX_15_WITH_DEPS))
    x_node = _node(result, "x")
    y_node = _node(result, "y")
    assert x_node.depth == 1 and y_node.depth == 2
    assert not y_node.pinned and y_node.tag == "latest"
    assert x_node.transitive_reach == 2
    assert y_node.transitive_reach == 2
    assert len(result.warnings) == 2


def test_cyclonedx_without_metadata_component() -> None:
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {"component": {"version": "1"}},
        "components": [{"name": "solo", "version": "1.0.0"}],
    }
    result = analyze_content(json.dumps(bom))
    assert result.roots == ("solo@1.0.0",)
    no_metadata = {**bom, "metadata": "oops"}
    assert analyze_content(json.dumps(no_metadata)).roots == ("solo@1.0.0",)


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ({"bomFormat": "SPDX", "specVersion": "1.5"}, "bomFormat"),
        ({"bomFormat": "CycloneDX", "specVersion": "1.2"}, "specVersion"),
        ({"bomFormat": "CycloneDX", "specVersion": "1.6"}, "No packages"),
    ],
)
def test_cyclonedx_malformed_inputs(document: dict[str, str], message: str) -> None:
    with pytest.raises(SupplyParseError, match=message):
        parse_supply_input(json.dumps(document), InputFormat.CYCLONEDX_JSON)


def test_cyclonedx_helpers() -> None:
    assert ecosystem_from_purl(None) == "generic"
    assert ecosystem_from_purl("not-a-purl") == "generic"
    assert ecosystem_from_purl("pkg:/x") == "generic"
    assert ecosystem_from_purl("pkg:PyPI/x@1") == "pypi"
    assert is_pinned_version(None, None) is False
    assert is_pinned_version("latest", None) is False
    assert is_pinned_version("~1.2", None) is False
    assert is_pinned_version("1.2.3", None) is True
    assert is_pinned_version(None, "pkg:oci/x@sha256:1") is True
    assert licenses_expression("MIT") is None
    assert licenses_expression([]) is None
    assert licenses_expression([{"expression": "MIT OR GPL-2.0-only"}]) == (
        "MIT OR GPL-2.0-only"
    )


# ----------------------------------------------------------------- Dockerfile


def test_dockerfile_multistage_graph() -> None:
    result = analyze_content(DOCKERFILE, filename="Dockerfile")
    assert result.input_format is InputFormat.DOCKERFILE
    final = "dockerfile:3:stage-3"
    assert result.roots[0] == final
    ids = {node.id for node in result.nodes}
    edges = {(edge.source, edge.target) for edge in result.edges}
    builder = "dockerfile:0:builder"
    assert (final, builder) in edges
    assert (final, "dockerfile:1:assets") in edges
    assert (final, "oci:busybox:1.36") in edges
    assert (builder, "oci:python:3.12-slim") in edges
    assert "oci:gcr.io/distroless/python3:latest" in ids
    assert "dockerfile:2:empty" in result.roots
    expected_packages = {
        "pypi:fastapi@0.115.0",
        "pypi:uvicorn",
        "pypi:requests@2.32.3",
        "pypi:httpx@0.27.0",
        "npm:left-pad@1.3.0",
        "npm:@scope/tool",
        "npm:lodash",
        "deb:curl@7.88.1",
        "deb:git",
        "apk:musl-dev",
        "npm:react@18.3.1",
    }
    assert expected_packages <= ids
    assert not any(node_id.endswith(("requirements.txt", ":.")) for node_id in ids)


def test_dockerfile_pinning_and_tags() -> None:
    result = analyze_content(DOCKERFILE, InputFormat.DOCKERFILE)
    distroless = _node(result, "oci:gcr.io/distroless/python3:latest")
    assert not distroless.pinned and distroless.tag == "latest"
    node_image = _node(result, "oci:node:20@sha256:deadbeef")
    assert node_image.pinned and node_image.tag == "20"
    assert _node(result, "npm:@scope/tool").tag == "^2.0.0"
    assert _node(result, "pypi:uvicorn").tag == ">=0.30"
    assert _node(result, "deb:curl@7.88.1").pinned
    assert not _node(result, "deb:git").pinned


def test_dockerfile_digest_only_reference() -> None:
    result = analyze_content("FROM alpine@sha256:abc\nRUN echo hi\n")
    image = _node(result, "oci:alpine@sha256:abc")
    assert image.pinned and image.tag is None and image.version == "sha256:abc"


def test_dockerfile_exec_form_fallbacks() -> None:
    content = 'FROM python:3.12\nRUN ["pip", "install", broken\nRUN [] \n'
    graph = parse_supply_input(content, InputFormat.DOCKERFILE)
    assert set(graph.packages) == {"dockerfile:0:stage-0", "oci:python:3.12"}


def test_dockerfile_scratch_only_stage() -> None:
    graph = parse_supply_input("FROM scratch\n", InputFormat.DOCKERFILE)
    assert list(graph.packages) == ["dockerfile:0:stage-0"]


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("RUN pip install x\nCOPY --from=a /a /a\n", "no FROM"),
        ("FROM --platform=linux/amd64\n", "missing an image"),
    ],
)
def test_dockerfile_malformed_inputs(content: str, message: str) -> None:
    with pytest.raises(SupplyParseError, match=message):
        parse_supply_input(content, InputFormat.DOCKERFILE)


def test_dockerfile_helpers() -> None:
    assert logical_lines("FROM a \\\n  AS b\n\n# c\nRUN x \\") == [
        "FROM a AS b",
        "RUN x",
    ]
    args = {"V": "1"}
    assert expand_variables("${V}-$V-${X:-d}-${Y}-$Z", args) == "1-1-d-${Y}-$Z"
    reference = parse_image_reference("registry:5000/team/app:1.0@sha256:f")
    assert reference.name == "registry:5000/team/app"
    assert reference.tag == "1.0" and reference.digest == "sha256:f"
    assert parse_image_reference("registry:5000/team/app").tag is None
    assert parse_image_reference("app:").tag is None


def test_installer_helpers() -> None:
    assert normalize_command([]) == []
    assert normalize_command(["sudo", "DEBIAN_FRONTEND=x"]) == []
    assert normalize_command(["/usr/bin/pip3.12", "install"]) == ["pip", "install"]
    assert normalize_command(["python3", "-m", "pip", "install", "x"]) == [
        "pip",
        "install",
        "x",
    ]
    assert split_npm_spec("@scope/pkg") == ("@scope/pkg", "")
    assert split_npm_spec("pkg@1.0.0") == ("pkg", "1.0.0")
    assert build_record("npm", "@") is None
    assert build_record("pypi", "!!!") is None
    assert build_record("deb", "UPPER") is None
    assert build_record("pypi", "django==4.*") is not None
    unbalanced = packages_from_command("pip install requests 'oops")
    assert [record.id for record in unbalanced] == ["pypi:requests"]
    assert packages_from_command("apt-get -o Opt=1 install") == []
    assert packages_from_command("npm ci && echo ok") == []
    assert packages_from_command("pip install https://x/y.whl ./local") == []


# ---------------------------------------------------- dispatcher & guardrails


@pytest.mark.parametrize(
    ("filename", "expected"),
    [
        ("uv.lock", InputFormat.UV_LOCK),
        ("C:\\repo\\npm-shrinkwrap.json", InputFormat.PACKAGE_LOCK),
        ("dist/app.cdx.json", InputFormat.CYCLONEDX_JSON),
        ("Dockerfile.prod", InputFormat.DOCKERFILE),
        ("api.dockerfile", InputFormat.DOCKERFILE),
        ("Containerfile", InputFormat.DOCKERFILE),
    ],
)
def test_detect_format_by_filename(filename: str, expected: InputFormat) -> None:
    assert detect_format("", filename) is expected


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (UV_LOCK, InputFormat.UV_LOCK),
        (json.dumps(PACKAGE_LOCK_V3), InputFormat.PACKAGE_LOCK),
        (json.dumps(CYCLONEDX_16), InputFormat.CYCLONEDX_JSON),
        (DOCKERFILE, InputFormat.DOCKERFILE),
    ],
)
def test_detect_format_by_content(content: str, expected: InputFormat) -> None:
    assert detect_format(content, "unknown.txt") is expected


@pytest.mark.parametrize("content", ['{"name": "x"}', "hello world"])
def test_detect_format_unknown(content: str) -> None:
    with pytest.raises(SupplyParseError, match="Unable to detect"):
        detect_format(content)


def test_size_guardrails() -> None:
    enforce_size_limit("abc", limit=3)
    with pytest.raises(SupplyInputTooLargeError):
        enforce_size_limit("abcd", limit=3)
    with pytest.raises(SupplyInputTooLargeError) as excinfo:
        enforce_size_limit("\u00e9\u00e9", limit=3)
    assert excinfo.value.size == 4 and excinfo.value.limit == 3
    with pytest.raises(SupplyParseError, match="empty"):
        parse_supply_input("   \n")


def test_parsed_graph_node_and_warning_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    graph = ParsedGraph(InputFormat.UV_LOCK)
    for index in range(MAX_WARNINGS + 5):
        graph.warn(f"w{index}")
    assert len(graph.warnings) == MAX_WARNINGS
    monkeypatch.setattr("supply_radar.engine.models.MAX_NODES", 1)
    graph.add_package(PackageRecord("a", "a", None, "pypi"))
    graph.add_package(PackageRecord("a", "a", None, "pypi"))
    with pytest.raises(SupplyParseError, match="node limit"):
        graph.add_package(PackageRecord("b", "b", None, "pypi"))


# ------------------------------------------------------------- graph engine


def test_pure_cycle_terminates_and_counts_reach() -> None:
    graph = ParsedGraph(InputFormat.CYCLONEDX_JSON)
    for name in ("c", "a", "b"):
        graph.add_package(PackageRecord(name, name, "1", "generic"))
    graph.add_edge("a", "b")
    graph.add_edge("b", "c")
    graph.add_edge("c", "a")
    graph.add_edge("a", "a")
    graph.edges.add(("a", "a"))
    graph.edges.add(("a", "missing"))
    result = analyze_graph(graph)
    assert result.roots == ("a",)
    assert [node.depth for node in result.nodes] == [0, 1, 2]
    assert all(node.transitive_reach == 2 for node in result.nodes)
    assert result.summary.total_edges == 3


def test_resolve_depths_prefers_entry_points() -> None:
    children: dict[str, list[str]] = {"a": ["b"], "b": [], "z": ["a"]}
    parents: dict[str, list[str]] = {"a": ["z"], "b": ["a"], "z": []}
    roots, depths = resolve_depths(["unknown"], children, parents)
    assert roots == ["z"]
    assert depths == {"z": 0, "a": 1, "b": 2}


def test_ancestor_counts_diamond() -> None:
    parents: dict[str, list[str]] = {"r": [], "x": ["r"], "y": ["r"], "z": ["x", "y"]}
    counts = ancestor_counts(["r", "x", "y", "z"], parents)
    assert counts == {"r": 0, "x": 1, "y": 1, "z": 3}


def test_single_node_graph_scores_zero() -> None:
    graph = ParsedGraph(InputFormat.UV_LOCK)
    graph.add_package(PackageRecord("solo", "solo", "1", "pypi"))
    summary = analyze_graph(graph).summary
    assert summary.blast_radius_score == 0
    assert summary.critical_hubs == ()
    assert summary.max_depth == 0


def test_analysis_is_deterministic() -> None:
    first = analyze_content(DOCKERFILE).model_dump()
    second = analyze_content(DOCKERFILE).model_dump()
    assert first == second


# ------------------------------------------------------------------ scenarios


def test_scenarios_cover_expected_ids() -> None:
    assert [s.id for s in SCENARIOS] == [
        "ai-slopsquatting-python",
        "npm-transitive-pollution",
        "unpinned-docker-copyleft",
    ]
    assert get_scenario("nope") is None
    assert scenario_detail("nope") is None


def test_scenario_ai_slopsquatting_python() -> None:
    detail = scenario_detail("ai-slopsquatting-python")
    assert detail is not None
    analysis = detail.analysis
    assert analysis.input_format is InputFormat.UV_LOCK
    typosquat = _node(analysis, "pypi:reqeusts@2.31.1")
    assert typosquat.direct and typosquat.fan_in == 2
    assert _node(analysis, "pypi:fastapi-jwt-helper@0.3.1").direct
    hub_ids = [hub.id for hub in analysis.summary.critical_hubs]
    assert "pypi:reqeusts@2.31.1" in hub_ids
    assert 0 < analysis.summary.blast_radius_score <= 100
    assert not detail.input_truncated


def test_scenario_npm_transitive_pollution() -> None:
    detail = scenario_detail("npm-transitive-pollution")
    assert detail is not None
    analysis = detail.analysis
    lodash = _node(analysis, "npm:lodash@4.17.15")
    assert lodash.depth == 3 and not lodash.direct
    assert _node(analysis, "npm:minimist@1.2.5").fan_in == 2
    assert _node(analysis, "npm:debug@3.2.7").depth == 2
    assert analysis.summary.max_depth == 3


def test_scenario_unpinned_docker_copyleft() -> None:
    detail = scenario_detail("unpinned-docker-copyleft")
    assert detail is not None
    analysis = detail.analysis
    base = _node(analysis, "pkg:docker/library/python@latest")
    assert base.direct and not base.pinned and base.tag == "latest"
    licenses = {node.license for node in analysis.nodes}
    assert {"AGPL-3.0-only", "GPL-3.0-only"} <= licenses
    assert analysis.summary.unpinned_count == 3


# ------------------------------------------------------------------- HTTP API


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


def test_api_lists_scenarios(client: TestClient) -> None:
    response = client.get("/api/v1/scenarios")
    assert response.status_code == 200
    scenarios = response.json()["scenarios"]
    assert len(scenarios) == 3
    assert scenarios[1]["input_format"] == "package-lock.json"


def test_api_scenario_detail_and_404(client: TestClient) -> None:
    response = client.get("/api/v1/scenarios/unpinned-docker-copyleft")
    assert response.status_code == 200
    payload = response.json()
    assert payload["scenario"]["id"] == "unpinned-docker-copyleft"
    assert payload["input_preview"].startswith("{")
    assert payload["analysis"]["summary"]["total_nodes"] == 10
    missing = client.get("/api/v1/scenarios/does-not-exist")
    assert missing.status_code == 404


def test_api_analyze_all_formats(client: TestClient) -> None:
    inputs = [
        (UV_LOCK, "uv.lock"),
        (json.dumps(PACKAGE_LOCK_V3), "package-lock.json"),
        (json.dumps(CYCLONEDX_15_WITH_DEPS), "cyclonedx-json"),
        (DOCKERFILE, "Dockerfile"),
    ]
    for content, expected in inputs:
        response = client.post("/api/v1/analyze", json={"content": content})
        assert response.status_code == 200, response.text
        assert response.json()["input_format"] == expected


def test_api_analyze_explicit_format_and_filename(client: TestClient) -> None:
    response = client.post(
        "/api/v1/analyze",
        json={"content": DOCKERFILE, "input_format": "Dockerfile", "filename": "D"},
    )
    assert response.status_code == 200
    assert response.json()["filename"] == "D"


@pytest.mark.parametrize(
    ("body", "status_code"),
    [
        ({"content": "{broken", "input_format": "cyclonedx-json"}, 400),
        ({"content": "plain text"}, 400),
        ({"content": ""}, 422),
        ({"content": "x", "input_format": "pom.xml"}, 422),
        ({"content": "x", "extra": True}, 422),
    ],
)
def test_api_analyze_rejects_malformed_input(
    client: TestClient, body: dict[str, object], status_code: int
) -> None:
    response = client.post("/api/v1/analyze", json=body)
    assert response.status_code == status_code


def test_api_analyze_rejects_oversized_content(client: TestClient) -> None:
    content = "FROM a\n" + "#" * MAX_INPUT_BYTES
    response = client.post("/api/v1/analyze", json={"content": content})
    assert response.status_code == 413
    assert "limit" in response.json()["detail"]


def test_api_body_guard_rejects_oversized_envelope(client: TestClient) -> None:
    response = client.post(
        "/api/v1/analyze",
        content=b"{}",
        headers={
            "content-type": "application/json",
            "content-length": str(MAX_BODY_BYTES + 1),
        },
    )
    assert response.status_code == 413
    ok = client.get("/api/v1/scenarios", headers={"content-length": "abc"})
    assert ok.status_code == 200
