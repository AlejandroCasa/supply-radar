"""Offline tests for unified multi-artifact repository scans (``check <dir>``)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest
from pytest import CaptureFixture, MonkeyPatch

from supply_radar.cli import EXIT_GATE_FAILED, EXIT_OK, EXIT_USAGE, main
from supply_radar.engine import repository
from supply_radar.engine.models import InputFormat, PackageRecord, ParsedGraph
from supply_radar.engine.parsers import ParserSpec, parser_for
from supply_radar.engine.repository import (
    DiscoveredArtifact,
    ParsedArtifact,
    RepositoryScanError,
    discover_artifacts,
    is_local_node,
    merge_artifacts,
    parse_artifact,
    parse_repository,
    primary_format,
    read_artifact,
    stronger_scope,
)
from supply_radar.engine.scenarios import SCENARIOS
from supply_radar.engine.service import analyze_content, analyze_directory
from supply_radar.schemas import AnalyzeResponse
from tests.test_engine_graph import DOCKERFILE
from tests.test_parsers_multi_ecosystem import WORKFLOW

SCENARIO = {s.input_format: s for s in SCENARIOS}
UV_LOCK = SCENARIO[InputFormat.UV_LOCK].content
NPM_LOCK = SCENARIO[InputFormat.PACKAGE_LOCK].content
WORKFLOW_PATH = ".github/workflows/ci.yml"
NOISE_DIRS = (
    ".git",
    ".venv",
    "node_modules/left-pad",
    "__pycache__",
    "dist",
    "build",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    "target",
    "vendor",
)


def _write(root: Path, relpath: str, content: str) -> Path:
    path = root / relpath
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _repo(root: Path) -> Path:
    """uv.lock + package-lock.json + Dockerfile + CI workflow + noisy dirs."""
    _write(root, "uv.lock", UV_LOCK)
    _write(root, "web/package-lock.json", NPM_LOCK)
    _write(root, "Dockerfile", DOCKERFILE)
    _write(root, WORKFLOW_PATH, WORKFLOW)
    _write(root, "README.md", "# demo\n")
    _write(root, "pkg/parsers/dockerfile.py", "FROM = 'not a Dockerfile'\n")
    for noise in NOISE_DIRS:
        _write(root, f"{noise}/uv.lock", "this is not a lockfile")
        _write(root, f"{noise}/package-lock.json", "{ broken")
    return root


def _symlink(link: Path, target: Path, directory: bool = False) -> None:
    try:
        os.symlink(target, link, target_is_directory=directory)
    except (OSError, NotImplementedError):  # pragma: no cover - platform specific
        pytest.skip("symlinks are not supported on this platform")


# --------------------------------------------------------------------------- #
# Discovery
# --------------------------------------------------------------------------- #


def test_discovery_is_sorted_and_skips_noisy_directories(tmp_path: Path) -> None:
    discovery = discover_artifacts(_repo(tmp_path))
    assert [item.relpath for item in discovery.artifacts] == [
        WORKFLOW_PATH,
        "Dockerfile",
        "uv.lock",
        "web/package-lock.json",
    ]
    assert [item.parser.input_format for item in discovery.artifacts] == [
        InputFormat.GITHUB_ACTIONS,
        InputFormat.DOCKERFILE,
        InputFormat.UV_LOCK,
        InputFormat.PACKAGE_LOCK,
    ]
    assert discovery.root == tmp_path.resolve()
    assert discovery.warnings == ()


def test_symlink_escaping_root_is_rejected(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    _write(repo, "uv.lock", UV_LOCK)
    secret = _write(outside, "package-lock.json", NPM_LOCK)
    _symlink(repo / "package-lock.json", secret)
    _symlink(repo / "linked", outside, directory=True)
    discovery = discover_artifacts(repo)
    assert [item.relpath for item in discovery.artifacts] == ["uv.lock"]
    assert discovery.warnings == (
        "Skipped directory symlink 'linked' escaping the repository root.",
        "Skipped file symlink 'package-lock.json' escaping the repository root.",
    )
    analysis = analyze_directory(repo)
    assert all("checkout-web" not in node.name for node in analysis.nodes)
    assert any("escaping the repository root" in w for w in analysis.warnings)


def test_internal_symlinks_are_deduplicated_and_not_followed(tmp_path: Path) -> None:
    real = _write(tmp_path, "app/uv.lock", UV_LOCK)
    _symlink(tmp_path / "Dockerfile", real.parent / "missing")  # dangling
    _symlink(tmp_path / "uv.lock", real)
    _symlink(tmp_path / "mirror", real.parent, directory=True)
    discovery = discover_artifacts(tmp_path)
    # Top-down sorted walk: the in-root alias is met first; the real file is
    # then deduplicated by resolved path and the directory alias never entered.
    assert [item.relpath for item in discovery.artifacts] == ["uv.lock"]
    assert discovery.artifacts[0].path == real.resolve()
    assert discovery.warnings == ()


@pytest.mark.parametrize("target", ["missing", "file.txt"])
def test_root_must_be_an_existing_directory(tmp_path: Path, target: str) -> None:
    _write(tmp_path, "file.txt", "x")
    with pytest.raises(RepositoryScanError, match="directory"):
        discover_artifacts(tmp_path / target)


def test_walk_limits(tmp_path: Path, monkeypatch: MonkeyPatch) -> None:
    _repo(tmp_path)
    monkeypatch.setattr(repository, "MAX_ARTIFACTS", 2)
    with pytest.raises(RepositoryScanError, match="more than 2"):
        discover_artifacts(tmp_path)
    monkeypatch.setattr(repository, "MAX_ARTIFACTS", 256)
    monkeypatch.setattr(repository, "MAX_WALK_ENTRIES", 3)
    with pytest.raises(RepositoryScanError, match="exceeded 3 entries"):
        discover_artifacts(tmp_path)


def test_depth_limit_prunes_deep_directories(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    _write(tmp_path, "uv.lock", UV_LOCK)
    _write(tmp_path, "a/b/c/Dockerfile", DOCKERFILE)
    monkeypatch.setattr(repository, "MAX_DEPTH", 1)
    relpaths = [item.relpath for item in discover_artifacts(tmp_path).artifacts]
    assert relpaths == ["uv.lock"]


# --------------------------------------------------------------------------- #
# Reading / parsing
# --------------------------------------------------------------------------- #


def _artifact(path: Path, relpath: str, fmt: InputFormat) -> DiscoveredArtifact:
    return DiscoveredArtifact(path, relpath, parser_for(fmt))


def test_read_artifact_guards(tmp_path: Path, monkeypatch: MonkeyPatch) -> None:
    binary = tmp_path / "uv.lock"
    binary.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(RepositoryScanError, match="cannot read uv.lock"):
        read_artifact(_artifact(binary, "uv.lock", InputFormat.UV_LOCK))
    big = _write(tmp_path, "Dockerfile", DOCKERFILE)
    monkeypatch.setattr(repository, "MAX_INPUT_BYTES", 8)
    with pytest.raises(RepositoryScanError, match="exceeds the 8-byte limit"):
        read_artifact(_artifact(big, "Dockerfile", InputFormat.DOCKERFILE))


def test_parse_artifact_blank_empty_and_invalid(tmp_path: Path) -> None:
    uv = _artifact(tmp_path / "uv.lock", "uv.lock", InputFormat.UV_LOCK)
    assert parse_artifact(uv, "  \n") is None
    hollow = DiscoveredArtifact(
        tmp_path / "uv.lock",
        "uv.lock",
        ParserSpec(InputFormat.UV_LOCK, lambda _: ParsedGraph(InputFormat.UV_LOCK)),
    )
    assert parse_artifact(hollow, "version = 1\n") is None
    with pytest.raises(RepositoryScanError, match=r"^uv\.lock: Invalid uv\.lock"):
        parse_artifact(uv, "[[package]\nbroken")


def test_total_repository_byte_cap(tmp_path: Path, monkeypatch: MonkeyPatch) -> None:
    _repo(tmp_path)
    monkeypatch.setattr(repository, "MAX_REPOSITORY_BYTES", 100)
    with pytest.raises(RepositoryScanError, match="exceed the 100-byte limit"):
        parse_repository(tmp_path)


def test_invalid_artifact_fails_the_scan_with_its_path(tmp_path: Path) -> None:
    _write(tmp_path, "uv.lock", UV_LOCK)
    _write(tmp_path, "web/package-lock.json", "{ not json")
    with pytest.raises(RepositoryScanError, match=r"^web/package-lock\.json: "):
        parse_repository(tmp_path)


def test_empty_and_unrecognized_directories_raise(tmp_path: Path) -> None:
    with pytest.raises(RepositoryScanError, match="no supported supply-chain"):
        parse_repository(tmp_path)
    _write(tmp_path, "README.md", "# nothing to see\n")
    _write(tmp_path, "uv.lock", "\n")  # blank artifact is skipped
    with pytest.raises(RepositoryScanError, match="no supported supply-chain"):
        analyze_directory(tmp_path)


# --------------------------------------------------------------------------- #
# Unified graph merge
# --------------------------------------------------------------------------- #


def test_multi_ecosystem_merge_into_one_graph(tmp_path: Path) -> None:
    analysis = analyze_directory(_repo(tmp_path))
    assert analysis.input_format is InputFormat.UV_LOCK  # primary artifact
    assert analysis.filename == tmp_path.resolve().name
    manifest = {item.path: item for item in analysis.artifacts}
    assert list(manifest) == [
        WORKFLOW_PATH,
        "Dockerfile",
        "uv.lock",
        "web/package-lock.json",
    ]
    ecosystems = {node.ecosystem for node in analysis.nodes}
    assert {"pypi", "npm", "github-actions", "dockerfile"} <= ecosystems
    # Every artifact keeps its sub-roots as roots of the unified graph.
    for item in analysis.artifacts:
        assert item.roots
        assert set(item.roots) <= set(analysis.roots)
    # Artifact-local nodes are namespaced, registry nodes keep canonical ids.
    workflow_root = manifest[WORKFLOW_PATH].roots[0]
    assert workflow_root == f"{WORKFLOW_PATH}#github-workflow:CI"
    assert manifest["uv.lock"].roots == ("pypi:payments-api@1.4.0",)
    assert all(
        node.artifacts and "#" not in node.id
        for node in analysis.nodes
        if node.purl is not None
    )
    for node in analysis.nodes:
        assert len(node.artifacts) >= 1
        if node.id.startswith("Dockerfile#"):
            assert node.artifacts == ("Dockerfile",)
    assert analysis.vulnerabilities  # npm advisories survive the merge
    assert {f.category for f in analysis.findings} >= {
        "typosquatting",
        "mutable_reference",
    }


def test_single_artifact_directory_matches_file_scan(tmp_path: Path) -> None:
    _write(tmp_path, "package-lock.json", NPM_LOCK)
    directory = analyze_directory(str(tmp_path))
    single = analyze_content(NPM_LOCK, InputFormat.PACKAGE_LOCK, "package-lock.json")
    assert directory.summary == single.summary
    assert directory.roots == single.roots
    assert [v.advisory_id for v in directory.vulnerabilities] == [
        v.advisory_id for v in single.vulnerabilities
    ]
    assert [f.id for f in directory.findings] == [f.id for f in single.findings]
    strip = {"artifacts"}
    assert [n.model_dump(exclude=strip) for n in directory.nodes] == [
        n.model_dump(exclude=strip) for n in single.nodes
    ]
    assert single.artifacts == ()
    assert all(not node.artifacts for node in single.nodes)


def test_shared_packages_collapse_by_canonical_identity(tmp_path: Path) -> None:
    _write(tmp_path, "requirements.txt", "requests==2.31.0\nflask==3.0.0\n")
    _write(tmp_path, "services/api/requirements.txt", "Requests==2.31.0\n")
    analysis = analyze_directory(tmp_path)
    by_id = {node.id: node for node in analysis.nodes}
    requests = by_id["pypi:requests@2.31.0"]
    assert requests.artifacts == (
        "requirements.txt",
        "services/api/requirements.txt",
    )
    assert requests.fan_in == 2
    assert set(analysis.roots) == {
        "requirements.txt#requirements:root",
        "services/api/requirements.txt#requirements:root",
    }
    assert by_id["pypi:flask@3.0.0"].artifacts == ("requirements.txt",)


def test_merge_keeps_strongest_scope_and_prefixes_warnings() -> None:
    def graph(scope: str | None, fmt: InputFormat) -> ParsedGraph:
        parsed = ParsedGraph(input_format=fmt)
        root = PackageRecord(
            id="local", name="root", version=None, ecosystem="workspace"
        )
        dep = PackageRecord(
            id="pypi:six@1.16.0", name="six", version="1.16.0", ecosystem="pypi"
        )
        parsed.add_package(root)
        parsed.add_package(PackageRecord(**{**_fields(dep), "scope": scope}))
        parsed.add_root("local")
        parsed.add_edge("local", "pypi:six@1.16.0")
        parsed.add_edge("local", "pypi:dangling@0.1.0")
        parsed.warn("odd input")
        return parsed

    dev = ParsedArtifact(
        "dev/uv.lock", InputFormat.UV_LOCK, graph("dev", InputFormat.UV_LOCK)
    )
    loose = ParsedArtifact(
        "requirements.txt",
        InputFormat.REQUIREMENTS_TXT,
        graph(None, InputFormat.REQUIREMENTS_TXT),
    )
    merged, manifest = merge_artifacts([loose, dev], ["walk note"])
    six = merged.packages["pypi:six@1.16.0"]
    assert six.dependency_scope == "unknown"  # unknown outranks dev
    assert six.artifacts == ("dev/uv.lock", "requirements.txt")
    assert merged.input_format is InputFormat.UV_LOCK
    assert set(merged.packages) == {
        "requirements.txt#local",
        "dev/uv.lock#local",
        "pypi:six@1.16.0",
    }
    assert ("dev/uv.lock#local", "pypi:six@1.16.0") in merged.edges
    assert all("dangling" not in target for _, target in merged.edges)
    assert merged.warnings == [
        "requirements.txt: odd input",
        "dev/uv.lock: odd input",
        "walk note",
    ]
    assert [item.package_count for item in manifest] == [2, 2]


def _fields(record: PackageRecord) -> dict[str, Any]:
    return {name: getattr(record, name) for name in record.__slots__}


def test_scope_and_identity_helpers() -> None:
    assert stronger_scope("dev", "prod") == "prod"
    assert stronger_scope("prod", "unknown") == "prod"
    assert stronger_scope("dev", "unknown") == "unknown"
    assert stronger_scope("dev", "dev") == "dev"
    stage = PackageRecord(
        id="dockerfile:0:b", name="b", version=None, ecosystem="dockerfile"
    )
    pkg = PackageRecord(id="npm:a@1.0.0", name="a", version="1.0.0", ecosystem="npm")
    assert is_local_node(stage)
    assert not is_local_node(pkg)
    with pytest.raises(RepositoryScanError):
        merge_artifacts([])
    lone = ParsedArtifact(
        "z/go.mod", InputFormat.GO_MOD, ParsedGraph(InputFormat.GO_MOD)
    )
    first = ParsedArtifact(
        "a/go.mod", InputFormat.GO_MOD, ParsedGraph(InputFormat.GO_MOD)
    )
    assert primary_format([lone, first]) is InputFormat.GO_MOD


# --------------------------------------------------------------------------- #
# CLI: supply-radar check <dir>
# --------------------------------------------------------------------------- #


def _run(
    monkeypatch: MonkeyPatch, cwd: Path, capsys: CaptureFixture[str], *argv: str
) -> tuple[int, str, str]:
    monkeypatch.chdir(cwd)
    code = main(["check", *argv])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_cli_check_dot_text_output(
    tmp_path: Path, monkeypatch: MonkeyPatch, capsys: CaptureFixture[str]
) -> None:
    code, out, err = _run(monkeypatch, _repo(tmp_path), capsys, ".")
    assert (code, err) == (EXIT_OK, "")
    assert out.splitlines()[0].endswith("check: . (repository: 4 artifacts)")
    assert f"  - {WORKFLOW_PATH} (github-actions, " in out
    assert "  - web/package-lock.json (package-lock.json, " in out
    assert "Verdict: PASS" in out


def test_cli_check_directory_json_sarif_and_brief(
    tmp_path: Path, monkeypatch: MonkeyPatch, capsys: CaptureFixture[str]
) -> None:
    repo = _repo(tmp_path / "repo")
    code, out, _ = _run(
        monkeypatch,
        tmp_path,
        capsys,
        "repo",
        "--output",
        "json",
        "--sarif-out",
        "out/report.sarif",
        "--brief-out",
        "out/brief.md",
    )
    assert code == EXIT_OK
    document = json.loads(out)
    assert document["artifact_uri"] == "repo"
    analysis = AnalyzeResponse.model_validate(document["analysis"])
    assert [a.path for a in analysis.artifacts][2:] == [
        "uv.lock",
        "web/package-lock.json",
    ]

    sarif = json.loads((tmp_path / "out/report.sarif").read_text(encoding="utf-8"))
    run = sarif["runs"][0]
    assert [a["location"]["uri"] for a in run["artifacts"]] == [
        f"repo/{WORKFLOW_PATH}",
        "repo/Dockerfile",
        "repo/uv.lock",
        "repo/web/package-lock.json",
    ]
    assert run["properties"]["artifacts"][0] == WORKFLOW_PATH
    uris = {
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for result in run["results"]
    }
    assert {
        "repo/uv.lock",
        "repo/web/package-lock.json",
        f"repo/{WORKFLOW_PATH}",
    } <= uris
    assert "repo" not in uris  # every result points at its declaring artifact

    brief = (tmp_path / "out/brief.md").read_text(encoding="utf-8")
    assert "### Scanned artifacts (4)" in brief
    assert "<code>web/package-lock.json</code>" in brief
    assert repo.is_dir()


def test_cli_empty_directory_exits_2(
    tmp_path: Path, monkeypatch: MonkeyPatch, capsys: CaptureFixture[str]
) -> None:
    (tmp_path / "empty").mkdir()
    code, out, err = _run(monkeypatch, tmp_path, capsys, "empty")
    assert code == EXIT_USAGE
    assert out == ""
    assert "no supported supply-chain artifacts found in empty" in err


def test_cli_directory_parse_error_exits_2(
    tmp_path: Path, monkeypatch: MonkeyPatch, capsys: CaptureFixture[str]
) -> None:
    _write(tmp_path, "poetry.lock", "[[package]\n")
    code, _, err = _run(monkeypatch, tmp_path, capsys, ".")
    assert code == EXIT_USAGE
    assert "poetry.lock: Invalid poetry.lock TOML" in err


def test_cli_directory_rejects_explicit_format(
    tmp_path: Path, monkeypatch: MonkeyPatch, capsys: CaptureFixture[str]
) -> None:
    code, _, err = _run(
        monkeypatch, _repo(tmp_path), capsys, ".", "--format", "uv.lock"
    )
    assert code == EXIT_USAGE
    assert "--format cannot be combined with a directory target" in err


def test_cli_directory_gates_and_new_only_baseline(
    tmp_path: Path, monkeypatch: MonkeyPatch, capsys: CaptureFixture[str]
) -> None:
    base = tmp_path / "base"
    _write(base, "uv.lock", UV_LOCK)
    head = _repo(tmp_path / "head")
    code, out, _ = _run(monkeypatch, tmp_path, capsys, "head", "--fail-on-slopsquat")
    assert code == EXIT_GATE_FAILED
    assert "Gate fail_on_slopsquat: FAIL" in out
    # The uv.lock slopsquat already exists in the base directory: new-only mode
    # gates just the risk the other artifacts introduce.
    code, out, _ = _run(
        monkeypatch,
        tmp_path,
        capsys,
        "head",
        "--base",
        "base",
        "--fail-on-new-only",
        "--fail-on-slopsquat",
        "--output",
        "json",
    )
    document = json.loads(out)
    assert document["gates"]["mode"] == "new_only"
    assert document["gates"]["baseline_excluded"] > 0
    assert document["diff"]["added_packages"]
    expected = EXIT_OK if document["gates"]["passed"] else EXIT_GATE_FAILED
    assert code == expected
    # Identical base and head: nothing is new, so the gate passes.
    code, _, _ = _run(
        monkeypatch,
        tmp_path,
        capsys,
        "head",
        "--base",
        "head",
        "--fail-on-new-only",
        "--fail-on-slopsquat",
    )
    assert code == EXIT_OK
    assert head.is_dir()


def test_cli_directory_with_source_dir_reachability(
    tmp_path: Path, monkeypatch: MonkeyPatch, capsys: CaptureFixture[str]
) -> None:
    repo = _repo(tmp_path)
    _write(repo, "src/app.py", "import fastapi\n")
    code, out, _ = _run(
        monkeypatch, repo, capsys, ".", "--source-dir", "src", "--output", "json"
    )
    assert code == EXIT_OK
    statuses = {
        v["import_status"] for v in json.loads(out)["analysis"]["vulnerabilities"]
    }
    assert statuses <= {"IMPORTED_IN_PROD", "LOCKFILE_ONLY", "DEV_ONLY", None}
    assert statuses - {None}
