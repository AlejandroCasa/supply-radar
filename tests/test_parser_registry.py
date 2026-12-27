"""Tests for the declarative ``LockfileParser`` protocol and parser registry."""

from __future__ import annotations

import json

import pytest

from supply_radar.engine import parsers
from supply_radar.engine.models import InputFormat, ParsedGraph
from supply_radar.engine.parsers import (
    PARSER_REGISTRY,
    LockfileParser,
    ParserSpec,
    detect_format,
    parse_supply_input,
    parser_for,
    parser_for_path,
    registered_formats,
)
from supply_radar.engine.parsers.registry import (
    PRIORITY,
    normalize_path,
    parser_for_discovery,
)
from supply_radar.engine.scenarios import SCENARIOS
from tests.test_engine_graph import DOCKERFILE
from tests.test_parsers_multi_ecosystem import (
    CARGO_LOCK,
    GO_MOD,
    PNPM_V9,
    POETRY_LOCK,
    REQUIREMENTS,
    WORKFLOW,
    YARN_V1,
    _spdx,
)

SCENARIO_CONTENT = {s.input_format: s.content for s in SCENARIOS}

SAMPLES: dict[InputFormat, tuple[str, str]] = {
    InputFormat.UV_LOCK: ("uv.lock", SCENARIO_CONTENT[InputFormat.UV_LOCK]),
    InputFormat.PACKAGE_LOCK: (
        "package-lock.json",
        SCENARIO_CONTENT[InputFormat.PACKAGE_LOCK],
    ),
    InputFormat.PNPM_LOCK: ("pnpm-lock.yaml", PNPM_V9),
    InputFormat.YARN_LOCK: ("yarn.lock", YARN_V1),
    InputFormat.POETRY_LOCK: ("poetry.lock", POETRY_LOCK),
    InputFormat.REQUIREMENTS_TXT: ("requirements.txt", REQUIREMENTS),
    InputFormat.GO_MOD: ("go.mod", GO_MOD),
    InputFormat.CARGO_LOCK: ("Cargo.lock", CARGO_LOCK),
    InputFormat.DOCKERFILE: ("Dockerfile", DOCKERFILE),
    InputFormat.CYCLONEDX_JSON: (
        "ledger-worker.cdx.json",
        SCENARIO_CONTENT[InputFormat.CYCLONEDX_JSON],
    ),
    InputFormat.SPDX_JSON: ("app.spdx.json", json.dumps(_spdx())),
    InputFormat.GITHUB_ACTIONS: (".github/workflows/ci.yml", WORKFLOW),
}


def test_registry_covers_every_input_format_exactly_once() -> None:
    formats = registered_formats()
    assert sorted(formats) == sorted(InputFormat)
    assert len(formats) == len(set(formats)) == len(PARSER_REGISTRY)
    assert set(SAMPLES) == set(InputFormat)


def test_priority_prefers_resolved_lockfiles() -> None:
    assert PRIORITY[InputFormat.UV_LOCK] == 0
    assert PRIORITY[InputFormat.PACKAGE_LOCK] < PRIORITY[InputFormat.DOCKERFILE]
    assert PRIORITY[InputFormat.DOCKERFILE] < PRIORITY[InputFormat.GITHUB_ACTIONS]


@pytest.mark.parametrize("spec", PARSER_REGISTRY, ids=lambda s: s.input_format.value)
def test_every_spec_satisfies_the_protocol(spec: ParserSpec) -> None:
    assert isinstance(spec, LockfileParser)
    parser: LockfileParser = spec
    assert parser_for(parser.input_format) is spec


@pytest.mark.parametrize("input_format", list(InputFormat), ids=str)
def test_dispatch_parses_every_supported_format(input_format: InputFormat) -> None:
    filename, content = SAMPLES[input_format]
    spec = parser_for(input_format)
    assert spec.matches(filename)
    assert parser_for_path(filename) is spec
    graph = spec.parse(content)
    assert isinstance(graph, ParsedGraph)
    assert graph.input_format is input_format
    assert graph.packages
    # Public facade routes through the same registry entry (by name and by enum).
    via_name = parse_supply_input(content, filename=filename)
    via_enum = parse_supply_input(content, input_format)
    assert set(via_name.packages) == set(graph.packages) == set(via_enum.packages)


def test_legacy_parsers_mapping_is_a_read_only_registry_view() -> None:
    legacy = parsers._PARSERS
    assert set(legacy) == set(InputFormat)
    for spec in PARSER_REGISTRY:
        assert legacy[spec.input_format] is spec.parse_fn
    with pytest.raises(TypeError):
        legacy[InputFormat.UV_LOCK] = spec.parse_fn  # type: ignore[index]


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("uv.lock", InputFormat.UV_LOCK),
        ("services/api/UV.LOCK", InputFormat.UV_LOCK),
        ("web\\package-lock.json", InputFormat.PACKAGE_LOCK),
        ("npm-shrinkwrap.json", InputFormat.PACKAGE_LOCK),
        ("pnpm-lock.yaml", InputFormat.PNPM_LOCK),
        ("yarn.lock", InputFormat.YARN_LOCK),
        ("poetry.lock", InputFormat.POETRY_LOCK),
        ("Cargo.lock", InputFormat.CARGO_LOCK),
        ("go.mod", InputFormat.GO_MOD),
        ("requirements.txt", InputFormat.REQUIREMENTS_TXT),
        ("requirements-dev.txt", InputFormat.REQUIREMENTS_TXT),
        ("requirements/base.in", InputFormat.REQUIREMENTS_TXT),
        ("bom.json", InputFormat.CYCLONEDX_JSON),
        ("sbom.json", InputFormat.CYCLONEDX_JSON),
        ("dist/app.cdx.json", InputFormat.CYCLONEDX_JSON),
        ("spdx.json", InputFormat.SPDX_JSON),
        ("app.spdx.json", InputFormat.SPDX_JSON),
        ("Dockerfile", InputFormat.DOCKERFILE),
        ("Containerfile", InputFormat.DOCKERFILE),
        ("Dockerfile.prod", InputFormat.DOCKERFILE),
        ("deploy/api.dockerfile", InputFormat.DOCKERFILE),
        (".github/workflows/ci.yml", InputFormat.GITHUB_ACTIONS),
        (".github/workflows/release.yaml", InputFormat.GITHUB_ACTIONS),
        ("action.yml", InputFormat.GITHUB_ACTIONS),
        ("actions/setup/action.yaml", InputFormat.GITHUB_ACTIONS),
        # Prefix pass beats suffix pass, exactly as the legacy detector did.
        ("dockerfile.cdx.json", InputFormat.DOCKERFILE),
    ],
)
def test_path_resolution(path: str, expected: InputFormat) -> None:
    spec = parser_for_path(path)
    assert spec is not None
    assert spec.input_format is expected
    assert detect_format("", path) is expected


@pytest.mark.parametrize(
    "path",
    [
        "README.md",
        "pyproject.toml",
        "package.json",
        "docs/requirements.md",
        "workflows/ci.yml",
        ".github/dependabot.yml",
        "constraints.txt",
        "",
    ],
)
def test_unrecognized_paths_resolve_to_nothing(path: str) -> None:
    assert parser_for_path(path) is None
    assert not any(spec.matches(path) for spec in PARSER_REGISTRY)


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("supply_radar/engine/parsers/dockerfile.py", None),
        ("docs/Dockerfile.md", None),
        ("dockerfile.cdx.json", None),
        ("Dockerfile.prod", InputFormat.DOCKERFILE),
        ("Dockerfile", InputFormat.DOCKERFILE),
        ("requirements-dev.txt", InputFormat.REQUIREMENTS_TXT),
        (".github/workflows/ci.yml", InputFormat.GITHUB_ACTIONS),
        ("README.md", None),
    ],
)
def test_discovery_excludes_source_modules(
    path: str, expected: InputFormat | None
) -> None:
    spec = parser_for_discovery(path)
    assert (None if spec is None else spec.input_format) is expected
    # Explicit single-file detection stays backwards compatible.
    if path.endswith("dockerfile.py"):
        assert detect_format("", path) is InputFormat.DOCKERFILE


def test_normalize_path_lowercases_and_converts_separators() -> None:
    assert normalize_path("A\\B\\Dockerfile") == ("a/b/dockerfile", "dockerfile")


def test_spec_without_rules_matches_nothing() -> None:
    bare = ParserSpec(InputFormat.UV_LOCK, parser_for(InputFormat.UV_LOCK).parse_fn)
    assert not bare.matches("uv.lock")
    assert not bare.match_prefix("uv.lock", "uv.lock")
    assert not bare.match_suffix("uv.lock", "uv.lock")
    assert not bare.match_path("uv.lock", "uv.lock")
