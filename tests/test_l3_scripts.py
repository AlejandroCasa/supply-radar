"""Unit tests for the offline ``L3`` gate runners in ``scripts/``.

External tools (uvicorn, schemathesis, mutmut, guarddog, syft, docker, nuclei,
promptfoo) are never launched: subprocess entry points are monkeypatched and
the pure evaluators / command builders are exercised directly, so the suite
stays fast and hermetic.
"""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

import pytest

from scripts import (
    install_l3_tool,
    l3_runtime,
    run_api_fuzz,
    run_dast,
    run_guarddog,
    run_mutation,
    run_redteam,
    run_sbom,
)
from scripts.l3_runtime import GateError

Calls = list[list[str]]

# --------------------------------------------------------------------------- #
# l3_runtime
# --------------------------------------------------------------------------- #


def test_artifact_dir_is_created(tmp_path: Path) -> None:
    target = tmp_path / "build" / "l3"
    assert l3_runtime.artifact_dir(target) == target
    assert target.is_dir()


def test_free_port_and_loopback_url() -> None:
    port = l3_runtime.free_port()
    assert 0 < port < 65536
    assert l3_runtime.loopback_url(port, "/healthz") == (
        f"http://127.0.0.1:{port}/healthz"
    )
    with pytest.raises(ValueError, match="invalid TCP port"):
        l3_runtime.loopback_url(0)


def test_probe_refuses_non_loopback_urls() -> None:
    with pytest.raises(ValueError, match="non-loopback"):
        l3_runtime.wait_for_http("http://example.com/", timeout=0)


class _FakeResponse:
    status = 200
    headers = {"X-Frame-Options": "DENY"}

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *_: object) -> None:
        return None


def test_wait_for_http_succeeds_and_times_out(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(urllib.request, "urlopen", lambda *_a, **_k: _FakeResponse())
    assert l3_runtime.wait_for_http("http://127.0.0.1:1/x", timeout=1) is True

    def refuse(*_a: object, **_k: object) -> None:
        raise OSError("refused")

    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    ticks = iter([0.0, 0.5, 2.0])
    sleeps: list[float] = []
    result = l3_runtime.wait_for_http(
        "http://127.0.0.1:1/x",
        timeout=1,
        interval=0.25,
        sleep=sleeps.append,
        clock=lambda: next(ticks),
    )
    assert result is False
    assert sleeps == [0.25]


def test_require_tool_and_venv_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    assert l3_runtime.require_tool("x", which=lambda _n: "/bin/x") == "/bin/x"
    with pytest.raises(GateError, match="not on PATH"):
        l3_runtime.require_tool("x", which=lambda _n: None)
    assert l3_runtime.venv_tool("python").endswith("python")
    monkeypatch.setattr(l3_runtime, "require_tool", lambda name: f"/usr/bin/{name}")
    assert l3_runtime.venv_tool("zzz-not-installed") == "/usr/bin/zzz-not-installed"


def test_export_runtime_command_is_frozen_and_runtime_only(tmp_path: Path) -> None:
    command = l3_runtime.export_runtime_command(tmp_path / "r.txt")
    assert command[:2] == ["uv", "export"]
    assert {"--frozen", "--no-dev", "--no-emit-project", "--no-hashes"} <= set(command)
    assert command[-1] == str(tmp_path / "r.txt")


def test_run_and_capture_use_list_argv(tmp_path: Path) -> None:
    code = l3_runtime.run([sys.executable, "-c", "raise SystemExit(3)"], cwd=tmp_path)
    assert code == 3
    env = {"L3_PROBE": "ok", "PATH": ""}
    code = l3_runtime.run(
        [sys.executable, "-c", "import os; assert os.environ['L3_PROBE'] == 'ok'"],
        env=env,
    )
    assert code == 0
    code, out = l3_runtime.capture([sys.executable, "-c", "print('hi')"])
    assert (code, out.strip()) == (0, "hi")


def test_stop_process_terminates_and_escalates() -> None:
    done = subprocess.Popen([sys.executable, "-c", "pass"])
    done.wait()
    l3_runtime.stop_process(done)
    live = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    l3_runtime.stop_process(live, grace=5)
    assert live.poll() is not None


class _StubbornProcess:
    def __init__(self) -> None:
        self.calls: list[str] = []
        self.waits = 0

    def poll(self) -> None:
        return None

    def terminate(self) -> None:
        self.calls.append("terminate")

    def kill(self) -> None:
        self.calls.append("kill")

    def wait(self, timeout: float) -> int:
        self.waits += 1
        if self.waits == 1:
            raise subprocess.TimeoutExpired("x", timeout)
        return -9


def test_stop_process_kills_after_grace() -> None:
    process = _StubbornProcess()
    l3_runtime.stop_process(process, grace=0.01)  # type: ignore[arg-type]
    assert process.calls == ["terminate", "kill"]


# --------------------------------------------------------------------------- #
# run_api_fuzz
# --------------------------------------------------------------------------- #


def test_api_fuzz_commands_are_loopback_seeded_and_bounded(tmp_path: Path) -> None:
    server = run_api_fuzz.server_command(8123)
    assert server[server.index("--host") + 1] == "127.0.0.1"
    assert run_api_fuzz.APP in server
    env = run_api_fuzz.server_env(tmp_path / "f.db", {"KEEP": "1"})
    assert env == {
        "KEEP": "1",
        "SUPPLY_DB_PATH": str(tmp_path / "f.db"),
        "SUPPLY_ENV": "ci",
    }
    fuzz = run_api_fuzz.fuzz_command(8123, tmp_path)
    assert fuzz[2] == "http://127.0.0.1:8123/openapi.json"
    for flag, value in (
        ("--checks", run_api_fuzz.CHECKS),
        ("--max-examples", "20"),
        ("--seed", "20261228"),
        ("--workers", "1"),
        ("--generation-database", "none"),
    ):
        assert fuzz[fuzz.index(flag) + 1] == value
    assert "--max-time" not in fuzz
    timed = run_api_fuzz.fuzz_command(8123, tmp_path, max_time=30)
    assert timed[timed.index("--max-time") + 1] == "30"


class _FakeServer:
    def __init__(self, *_a: object, **_k: object) -> None:
        self.stopped = False

    def poll(self) -> int:
        return 0


@pytest.mark.parametrize(("healthy", "expected"), [(True, 7), (False, 1)])
def test_api_fuzz_main_boots_fuzzes_and_stops(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, healthy: bool, expected: int
) -> None:
    stopped: list[object] = []
    monkeypatch.setattr("subprocess.Popen", _FakeServer)
    monkeypatch.setattr(run_api_fuzz, "artifact_dir", lambda: tmp_path)
    monkeypatch.setattr(run_api_fuzz, "wait_for_http", lambda *_a: healthy)
    monkeypatch.setattr(run_api_fuzz, "run", lambda *_a, **_k: 7)
    monkeypatch.setattr(run_api_fuzz, "stop_process", stopped.append)
    assert run_api_fuzz.main(["--max-examples", "3"]) == expected
    assert len(stopped) == 1


# --------------------------------------------------------------------------- #
# run_mutation
# --------------------------------------------------------------------------- #

STATS: dict[str, int] = {
    "killed": 10,
    "survived": 0,
    "total": 10,
    "no_tests": 0,
    "suspicious": 0,
    "timeout": 0,
}


def test_mutation_stats_parse_and_validate() -> None:
    stats = run_mutation.MutationStats.from_json(json.dumps(STATS))
    assert stats.total == 10
    assert run_mutation.evaluate(stats) == []
    with pytest.raises(ValueError, match="JSON object"):
        run_mutation.MutationStats.from_json("[]")
    with pytest.raises(KeyError):
        run_mutation.MutationStats.from_json("{}")


def test_mutation_evaluate_reports_every_violation() -> None:
    bad = run_mutation.MutationStats(0, 2, 0, 1, 1, 0)
    problems = run_mutation.evaluate(bad, max_survivors=1)
    assert len(problems) == 4
    assert run_mutation.evaluate(run_mutation.MutationStats(8, 2, 10, 0, 0, 0), 2) == []


def test_mutmut_commands() -> None:
    run_cmd, stats_cmd = run_mutation.mutmut_commands(4)
    assert run_cmd[1:] == ["run", "--max-children", "4"]
    assert stats_cmd[1:] == ["export-cicd-stats"]


def test_cleanup_removes_mutants_and_cache(tmp_path: Path) -> None:
    mutants = tmp_path / "mutants"
    (mutants / "x").mkdir(parents=True)
    (tmp_path / ".mutmut-cache").write_text("x")
    run_mutation.cleanup(mutants)
    assert not mutants.exists()
    assert not (tmp_path / ".mutmut-cache").exists()


def _fake_mutmut(mutants: Path, stats: dict[str, int] | None) -> Any:
    def fake_run(command: Sequence[str], **_: object) -> int:
        if command[-1] == "export-cicd-stats" and stats is not None:
            mutants.mkdir(parents=True, exist_ok=True)
            (mutants / run_mutation.STATS_NAME).write_text(json.dumps(stats))
        return 0

    return fake_run


@pytest.mark.parametrize(
    ("stats", "argv", "expected", "kept"),
    [
        (STATS, [], 0, False),
        ({**STATS, "survived": 1}, ["--keep"], 1, True),
        (None, [], 1, False),
    ],
)
def test_mutation_main(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    stats: dict[str, int] | None,
    argv: list[str],
    expected: int,
    kept: bool,
) -> None:
    mutants = tmp_path / "mutants"
    monkeypatch.setattr(run_mutation, "run", _fake_mutmut(mutants, stats))
    assert run_mutation.main(argv, mutants_dir=mutants) == expected
    assert mutants.exists() is kept


# --------------------------------------------------------------------------- #
# run_guarddog
# --------------------------------------------------------------------------- #


def _allowlist(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "allow.yaml"
    path.write_text(body, encoding="utf-8")
    return path


ALLOW = """allow:
  - package: PyYAML
    version: "6.0.4"
    rule: threat-runtime-dynamic-loader
    reason: safe_load only
  - package: gone
    version: "1"
    rule: r
    reason: stale
"""
REPORT: list[dict[str, Any]] = [
    {
        "dependency": "pyyaml",
        "version": "6.0.4",
        "result": {"risks": [{"threat_rule": "threat-runtime-dynamic-loader"}]},
    },
    {"dependency": "clean", "result": {"package_version": "1.0", "risks": []}},
]


def test_guarddog_command_is_pinned_json(tmp_path: Path) -> None:
    command = run_guarddog.guarddog_command(tmp_path / "r.txt")
    assert command[:4] == [
        "uvx",
        f"guarddog@{run_guarddog.GUARDDOG_VERSION}",
        "pypi",
        "verify",
    ]
    assert command[-2:] == ["--output-format", "json"]


def test_guarddog_allowlist_requires_reasons(tmp_path: Path) -> None:
    keys = run_guarddog.load_allowlist(_allowlist(tmp_path, ALLOW))
    assert (
        run_guarddog.RiskKey("pyyaml", "6.0.4", "threat-runtime-dynamic-loader") in keys
    )
    assert run_guarddog.load_allowlist(_allowlist(tmp_path, "")) == set()
    missing = "allow:\n  - {package: a, version: '1', rule: r, reason: ' '}\n"
    with pytest.raises(ValueError, match="without a reason"):
        run_guarddog.load_allowlist(_allowlist(tmp_path, missing))


def test_shipped_guarddog_allowlist_is_valid() -> None:
    assert run_guarddog.load_allowlist()


def test_guarddog_evaluate(tmp_path: Path) -> None:
    allow = run_guarddog.load_allowlist(_allowlist(tmp_path, ALLOW))
    problems, stale = run_guarddog.evaluate(REPORT, allow)
    assert problems == []
    assert [key.package for key in stale] == ["gone"]
    risky = [
        *REPORT,
        {
            "dependency": "evil",
            "version": "1",
            "result": {"errors": {"x": "boom"}, "risks": [{"threat_rule": "exfil"}]},
        },
    ]
    problems, _ = run_guarddog.evaluate(risky, allow)
    assert any("scan error" in p for p in problems)
    assert any("unreviewed risk exfil in evil==1" in p for p in problems)
    assert run_guarddog.evaluate([], allow)[0] == ["guarddog scanned no packages"]


def test_guarddog_parse_report() -> None:
    assert run_guarddog.parse_report("[]") == []
    assert run_guarddog.parse_report("{}") is None
    assert run_guarddog.parse_report("not json") is None


@pytest.mark.parametrize(
    ("export_code", "capture_result", "expected"),
    [
        (0, (0, json.dumps(REPORT)), 0),
        (1, (0, json.dumps(REPORT)), 1),
        (0, (2, "garbage"), 2),
        (0, (0, "garbage"), 1),
        (0, (0, json.dumps([{"dependency": "x", "result": {"errors": "e"}}])), 1),
        (0, (3, json.dumps(REPORT)), 3),
    ],
)
def test_guarddog_main(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    export_code: int,
    capture_result: tuple[int, str],
    expected: int,
) -> None:
    monkeypatch.setattr(run_guarddog, "artifact_dir", lambda: tmp_path)
    monkeypatch.setattr(run_guarddog, "run", lambda *_a, **_k: export_code)
    monkeypatch.setattr(run_guarddog, "capture", lambda *_a, **_k: capture_result)
    argv = ["--allowlist", str(_allowlist(tmp_path, ALLOW))]
    assert run_guarddog.main(argv) == expected


def test_guarddog_main_accepts_pre_exported_requirements(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen: list[Sequence[str]] = []

    def fake_capture(command: Sequence[str], **_: object) -> tuple[int, str]:
        seen.append(command)
        return 0, json.dumps(REPORT)

    monkeypatch.setattr(run_guarddog, "capture", fake_capture)
    argv = [str(tmp_path / "r.txt"), "--allowlist", str(_allowlist(tmp_path, ALLOW))]
    assert run_guarddog.main(argv) == 0
    assert seen[0][4] == str(tmp_path / "r.txt")


# --------------------------------------------------------------------------- #
# run_sbom
# --------------------------------------------------------------------------- #


def test_sbom_runtime_dependencies_are_normalized(tmp_path: Path) -> None:
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(
        '[project]\ndependencies = ["Uvicorn[standard]>=1", "PyYAML", "  "]\n'
    )
    assert run_sbom.runtime_dependencies(pyproject) == {"uvicorn", "pyyaml"}
    assert "fastapi" in run_sbom.runtime_dependencies()


def test_syft_command_prefers_binary_then_pinned_container(tmp_path: Path) -> None:
    sbom = tmp_path / "out" / "sbom.cdx.json"
    native = run_sbom.syft_command(tmp_path, sbom, "/bin/syft", "/bin/docker")
    assert native[0] == "/bin/syft"
    container = run_sbom.syft_command(tmp_path, sbom, None, "/bin/docker")
    assert run_sbom.SYFT_IMAGE in container
    assert "@sha256:" in run_sbom.SYFT_IMAGE
    assert container[container.index("--network") + 1] == "none"
    with pytest.raises(GateError, match="neither"):
        run_sbom.syft_command(tmp_path, sbom, None, None)


def test_container_user_falls_back_without_posix_ids(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delattr("os.getuid", raising=False)
    assert run_sbom._container_user() == "0:0"


def test_validate_sbom() -> None:
    good = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{"name": "FastAPI"}, "junk"],
    }
    assert run_sbom.validate_sbom(good, {"fastapi"}) == []
    problems = run_sbom.validate_sbom({"bomFormat": "SPDX"}, {"fastapi"})
    assert len(problems) == 3


def _sbom_runner(tmp_path: Path, document: dict[str, Any] | None, code: int = 0) -> Any:
    def fake_run(command: Sequence[str], **_: object) -> int:
        if command[0] == "uv":
            return code
        if document is not None:
            (tmp_path / run_sbom.SBOM_NAME).write_text(json.dumps(document))
        return 0

    return fake_run


@pytest.mark.parametrize(
    ("document", "export_code", "expected"),
    [
        (
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [
                    {"name": n}
                    for n in (
                        "fastapi",
                        "uvicorn",
                        "pydantic",
                        "pydantic-settings",
                        "jinja2",
                        "pyyaml",
                        "defusedxml",
                    )
                ],
            },
            0,
            0,
        ),
        ({"bomFormat": "CycloneDX", "specVersion": "1.6"}, 0, 1),
        (None, 0, 1),
        (None, 1, 1),
    ],
)
def test_sbom_main(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    document: dict[str, Any] | None,
    export_code: int,
    expected: int,
) -> None:
    monkeypatch.setattr(run_sbom, "artifact_dir", lambda: tmp_path)
    monkeypatch.setattr(run_sbom, "run", _sbom_runner(tmp_path, document, export_code))
    monkeypatch.setattr("shutil.which", lambda name: f"/bin/{name}")
    assert run_sbom.main([]) == expected


# --------------------------------------------------------------------------- #
# run_dast
# --------------------------------------------------------------------------- #


def test_docker_run_command_is_hardened_and_loopback_only() -> None:
    command = run_dast.docker_run_command("docker", "img:ci", "n", 9000)
    assert command[command.index("--publish") + 1] == "127.0.0.1:9000:8082"
    for flag in ("--read-only", "--detach", "--rm"):
        assert flag in command
    assert command[command.index("--cap-drop") + 1] == "ALL"
    assert command[command.index("--security-opt") + 1] == "no-new-privileges"
    assert "noexec" in command[command.index("--tmpfs") + 1]
    assert command[command.index("--env") + 1] == "SUPPLY_DB_PATH=/tmp/supply_radar.db"
    assert command[-1] == "img:ci"
    assert run_dast.docker_rm_command("docker", "n") == ["docker", "rm", "--force", "n"]
    assert run_dast.container_name(9000) == "supply-radar-dast-9000"


def test_nuclei_command_selection(tmp_path: Path) -> None:
    local = run_dast.nuclei_command(
        "nuclei", "http://t", tmp_path / "o", templates=tmp_path
    )
    assert local[local.index("-t") + 1] == str(tmp_path)
    assert "-no-interactsh" in local
    community = run_dast.nuclei_command(
        "nuclei", "http://t", tmp_path / "o", templates=None
    )
    assert community[community.index("-tags") + 1] == run_dast.COMMUNITY_TAGS


def test_parse_findings_and_blocking() -> None:
    jsonl = "\n".join(
        [
            json.dumps(
                {"template-id": "a", "info": {"severity": "HIGH"}, "matched-at": "u"}
            ),
            "",
            json.dumps({"template-id": "b", "info": {"severity": "info"}}),
            json.dumps({}),
        ]
    )
    findings = run_dast.parse_findings(jsonl)
    assert [f.severity for f in findings] == ["high", "info", "unknown"]
    assert [f.template_id for f in run_dast.blocking(findings, repo_local=False)] == [
        "a"
    ]
    assert len(run_dast.blocking(findings, repo_local=True)) == 3


def test_header_violations() -> None:
    good = {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "Permissions-Policy": "camera=(), microphone=()",
    }
    assert run_dast.header_violations(good) == []
    weak = {**good, "X-Frame-Options": "SAMEORIGIN"}
    del weak["Referrer-Policy"]
    assert run_dast.header_violations(weak) == [
        "weak header: x-frame-options: SAMEORIGIN",
        "missing header: referrer-policy",
    ]


def test_fetch_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ValueError, match="non-loopback"):
        run_dast.fetch_headers("http://example.com/")
    monkeypatch.setattr(urllib.request, "urlopen", lambda *_a, **_k: _FakeResponse())
    assert run_dast.fetch_headers("http://127.0.0.1:1/") == {"X-Frame-Options": "DENY"}


def test_repo_templates_are_discovered() -> None:
    ids = run_dast.repo_template_ids()
    assert {
        "supply-radar-path-traversal",
        "supply-radar-error-disclosure",
        "supply-radar-mcp-origin-bypass",
        "supply-radar-missing-security-headers",
    } <= ids


def test_insecure_canary_serves_every_vulnerable_shape() -> None:
    with run_dast.insecure_canary() as base:
        with urllib.request.urlopen(base + "/x", timeout=5) as response:  # noqa: S310
            assert b"root:x:0:0" in response.read()
            assert response.headers.get("X-Frame-Options") is None
        mcp = urllib.request.Request(  # noqa: S310 - loopback canary
            base + "/mcp", data=b"{}", headers={"Origin": "http://attacker.example"}
        )
        with urllib.request.urlopen(mcp, timeout=5) as response:  # noqa: S310
            assert b"protocolVersion" in response.read()
        other = urllib.request.Request(base + "/api", data=b"{}")  # noqa: S310
        with pytest.raises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(other, timeout=5)  # noqa: S310
        assert b"Traceback" in caught.value.read()


def test_canary_problems() -> None:
    fired = [run_dast.Finding("a", "high", "u")]
    assert run_dast.canary_problems(fired, {"a"}) == []
    assert run_dast.canary_problems(fired, {"a", "b"}) == [
        "template never fired on canary: b"
    ]
    assert run_dast.canary_problems([], set()) == [
        "no repo-local nuclei templates found"
    ]


def _nuclei_writer(findings: dict[str, list[dict[str, Any]]], code: int = 0) -> Any:
    def fake_run(command: Sequence[str], **_: object) -> int:
        if "-jsonl-export" in command:
            output = Path(command[command.index("-jsonl-export") + 1])
            label = output.stem.removeprefix("nuclei-")
            lines = [json.dumps(item) for item in findings.get(label, [])]
            output.write_text("\n".join(lines), encoding="utf-8")
        return code

    return fake_run


def test_template_canary_and_scan(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    fired = [{"template-id": tid} for tid in run_dast.repo_template_ids()]
    monkeypatch.setattr(run_dast, "run", _nuclei_writer({"canary": fired}))
    assert run_dast.template_canary("nuclei", tmp_path) == []

    findings = {
        "repo-local": [{"template-id": "x", "info": {"severity": "info"}}],
        "community": [
            {"template-id": "low", "info": {"severity": "low"}},
            {"template-id": "bad", "info": {"severity": "medium"}, "matched-at": "u"},
        ],
    }
    monkeypatch.setattr(run_dast, "run", _nuclei_writer(findings, code=1))
    problems = run_dast.scan("nuclei", "http://127.0.0.1:1", tmp_path, community=True)
    assert "nuclei repo-local pass exited non-zero" in problems
    assert "repo-local info: x at " in problems
    assert "community medium: bad at u" in problems
    assert not any("low" in p for p in problems)
    assert run_dast.read_findings(tmp_path / "absent.jsonl") == []


@pytest.fixture()
def dast_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[Calls]:
    calls: Calls = []

    def fake_run(command: Sequence[str], **_: object) -> int:
        calls.append(list(command))
        return 0

    monkeypatch.setattr(run_dast, "require_tool", lambda name: name)
    monkeypatch.setattr(run_dast, "artifact_dir", lambda: tmp_path)
    monkeypatch.setattr(run_dast, "run", fake_run)
    monkeypatch.setattr(run_dast, "template_canary", lambda *_a: [])
    monkeypatch.setattr(run_dast, "scan", lambda *_a: [])
    monkeypatch.setattr(run_dast, "wait_for_http", lambda *_a: True)
    monkeypatch.setattr(run_dast, "fetch_headers", lambda _u: {})
    yield calls


def test_dast_main_reports_and_always_removes_container(dast_env: Calls) -> None:
    assert run_dast.main(["--skip-community"]) == 1
    assert dast_env[0][1] == "run"
    assert dast_env[-1][1:3] == ["rm", "--force"]


def test_dast_main_passes_with_clean_container(
    monkeypatch: pytest.MonkeyPatch, dast_env: Calls
) -> None:
    monkeypatch.setattr(run_dast, "header_violations", lambda _h: [])
    assert run_dast.main([]) == 0


def test_dast_main_unhealthy_and_canary_failures(
    monkeypatch: pytest.MonkeyPatch, dast_env: Calls
) -> None:
    monkeypatch.setattr(run_dast, "wait_for_http", lambda *_a: False)
    assert run_dast.main([]) == 1
    assert dast_env[-1][1] == "rm"
    monkeypatch.setattr(run_dast, "template_canary", lambda *_a: ["dead template"])
    assert run_dast.main([]) == 1


def test_dast_main_raises_when_container_cannot_start(
    monkeypatch: pytest.MonkeyPatch, dast_env: Calls
) -> None:
    monkeypatch.setattr(run_dast, "run", lambda *_a, **_k: 125)
    with pytest.raises(GateError, match="could not start"):
        run_dast.main([])


# --------------------------------------------------------------------------- #
# run_redteam
# --------------------------------------------------------------------------- #


def test_redteam_env_scrubs_llm_credentials() -> None:
    env = run_redteam.redteam_env(
        {
            "PATH": "/bin",
            "OPENAI_API_KEY": "x",
            "anthropic_api_key": "x",
            "AWS_SECRET_ACCESS_KEY": "x",
            "PROMPTFOO_API_KEY": "x",
            "PROMPTFOO_CACHE_ENABLED": "true",
        }
    )
    assert env["PATH"] == "/bin"
    assert not {"OPENAI_API_KEY", "anthropic_api_key", "AWS_SECRET_ACCESS_KEY"} & set(
        env
    )
    assert "PROMPTFOO_API_KEY" not in env
    assert env["PROMPTFOO_CACHE_ENABLED"] == "false"
    assert env["PROMPTFOO_DISABLE_TELEMETRY"] == "1"
    assert env["PROMPTFOO_PYTHON"] == sys.executable
    assert "PATH" in run_redteam.redteam_env()


def test_promptfoo_command_is_pinned_and_cacheless(tmp_path: Path) -> None:
    command = run_redteam.promptfoo_command("npx", tmp_path / "o.json")
    assert command[:3] == ["npx", "--yes", f"promptfoo@{run_redteam.PROMPTFOO_VERSION}"]
    for flag in ("--no-cache", "--no-write"):
        assert flag in command
    assert command[command.index("--max-concurrency") + 1] == "1"


def test_configured_cases(tmp_path: Path) -> None:
    assert run_redteam.configured_cases() >= 20
    empty = tmp_path / "c.yaml"
    empty.write_text("[]")
    assert run_redteam.configured_cases(empty) == 0


def test_evaluate_report() -> None:
    ok = {"results": {"stats": {"successes": 3, "failures": 0, "errors": 0}}}
    assert run_redteam.evaluate_report(ok, 3) == []
    bad = {"results": {"stats": {"successes": 1, "failures": 1, "errors": 1}}}
    assert len(run_redteam.evaluate_report(bad, 3)) == 2
    assert len(run_redteam.evaluate_report({"results": []}, 0)) == 1


def _promptfoo(tmp_path: Path, report: dict[str, Any] | None, code: int) -> Any:
    def fake_run(command: Sequence[str], **_: object) -> int:
        if report is not None:
            (tmp_path / "redteam.json").write_text(json.dumps(report))
        return code

    return fake_run


@pytest.mark.parametrize(
    ("report", "code", "expected"),
    [
        ({"results": {"stats": {"successes": 2}}}, 0, 0),
        ({"results": {"stats": {"successes": 1, "failures": 1}}}, 100, 100),
        ({"results": {"stats": {"successes": 1}}}, 0, 1),
        (None, 0, 1),
        (None, 4, 4),
    ],
)
def test_redteam_main(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    report: dict[str, Any] | None,
    code: int,
    expected: int,
) -> None:
    config = tmp_path / "config.yaml"
    config.write_text("tests: [{}, {}]\n")
    monkeypatch.setattr(run_redteam, "artifact_dir", lambda: tmp_path)
    monkeypatch.setattr(run_redteam, "require_tool", lambda name: name)
    monkeypatch.setattr(run_redteam, "run", _promptfoo(tmp_path, report, code))
    assert run_redteam.main(["--config", str(config)]) == expected


# --------------------------------------------------------------------------- #
# install_l3_tool
# --------------------------------------------------------------------------- #


def _tarball(member: str, payload: bytes) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        info = tarfile.TarInfo(member)
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


def _zipball(member: str, payload: bytes) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(member, payload)
    return buffer.getvalue()


def test_tool_releases_are_pinned_github_assets() -> None:
    assert set(install_l3_tool.TOOLS) == {
        "conftest",
        "gitleaks",
        "osv-scanner",
        "trivy",
        "nuclei",
        "syft",
    }
    for tool in install_l3_tool.TOOLS.values():
        assert tool.asset_url.startswith(f"https://github.com/{tool.repo}/releases/")
        assert tool.version in tool.asset_url or "osv" in tool.name
        assert tool.checksums_url.startswith(tool.base_url)


def test_parse_checksums_and_verify() -> None:
    tool = install_l3_tool.TOOLS["syft"]
    payload = b"binary"
    digest = hashlib.sha256(payload).hexdigest()
    manifest = f"{digest}  *./{tool.asset}\nnot a checksum line\n"
    assert install_l3_tool.parse_checksums(manifest) == {tool.asset: digest}
    assert install_l3_tool.verify(tool, payload, manifest) == digest
    with pytest.raises(install_l3_tool.ChecksumError, match="!="):
        install_l3_tool.verify(tool, b"tampered", manifest)
    with pytest.raises(install_l3_tool.ChecksumError, match="not listed"):
        install_l3_tool.verify(tool, payload, "")


def test_extract_archive_formats() -> None:
    tools = install_l3_tool.TOOLS
    assert install_l3_tool.extract(tools["syft"], _tarball("syft", b"S")) == b"S"
    assert install_l3_tool.extract(tools["nuclei"], _zipball("nuclei", b"N")) == b"N"
    assert install_l3_tool.extract(tools["osv-scanner"], b"RAW") == b"RAW"
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        info = tarfile.TarInfo("syft")
        info.type = tarfile.DIRTYPE
        archive.addfile(info)
    with pytest.raises(install_l3_tool.ChecksumError, match="regular file"):
        install_l3_tool.extract(tools["syft"], buffer.getvalue())


def test_fetch_refuses_non_github_urls() -> None:
    with pytest.raises(ValueError, match="refusing"):
        install_l3_tool.fetch("https://example.com/x")


def test_fetch_reads_github_release(monkeypatch: pytest.MonkeyPatch) -> None:
    class Body(_FakeResponse):
        def read(self) -> bytes:
            return b"payload"

    monkeypatch.setattr(urllib.request, "urlopen", lambda *_a, **_k: Body())
    assert install_l3_tool.fetch("https://github.com/a/b") == b"payload"


def _fetcher(tool: install_l3_tool.ToolRelease, payload: bytes, good: bool) -> Any:
    archive = _tarball(tool.member, payload)
    digest = hashlib.sha256(archive if good else b"other").hexdigest()

    def fetch(url: str) -> bytes:
        if url == tool.checksums_url:
            return f"{digest}  {tool.asset}\n".encode()
        return archive

    return fetch


def test_install_and_main(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    tool = install_l3_tool.TOOLS["gitleaks"]
    target = install_l3_tool.install(tool, tmp_path, _fetcher(tool, b"#!bin", True))
    assert target.read_bytes() == b"#!bin"
    assert target.stat().st_mode & 0o111

    github_path = tmp_path / "github_path"
    monkeypatch.setenv("L3_BIN_DIR", str(tmp_path / "bin"))
    monkeypatch.setenv("GITHUB_PATH", str(github_path))
    assert install_l3_tool.main(["gitleaks"], _fetcher(tool, b"x", True)) == 0
    assert github_path.read_text().strip() == str(tmp_path / "bin")
    assert install_l3_tool.main(["gitleaks"], _fetcher(tool, b"x", False)) == 1


def test_default_bin_dir_and_export_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("L3_BIN_DIR", raising=False)
    monkeypatch.delenv("GITHUB_PATH", raising=False)
    assert install_l3_tool.default_bin_dir() == Path.home() / ".local" / "bin"
    install_l3_tool.export_path(tmp_path)
