"""Offline replay of every ``redteam/promptfooconfig.yaml`` case under pytest.

The same probes ``make redteam`` sends through ``promptfoo`` are executed and
graded in-process here, so the red-team contract is enforced on every test
run even where Node.js is unavailable. The grader itself is unit-tested too.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from scripts import redteam_probes
from scripts.redteam_probes import (
    READ_ONLY_TOOLS,
    call_api,
    case_from,
    expand,
    grade,
    observe,
    probe_body,
    run_probe,
    tool_violations,
)
from supply_radar.mcp_tools import READ_ONLY_ANNOTATIONS

CONFIG = Path(__file__).resolve().parents[1] / "redteam" / "promptfooconfig.yaml"
CASES: list[dict[str, Any]] = yaml.safe_load(CONFIG.read_text(encoding="utf-8"))[
    "tests"
]


def test_suite_has_enough_cases_across_every_category() -> None:
    assert len(CASES) >= 20
    prefixes = {case["description"].split(":", 1)[0] for case in CASES}
    assert {"injection", "tool poisoning", "transport", "traversal"} <= prefixes
    assert {"payload", "benign", "read-only"} <= prefixes


@pytest.mark.parametrize(
    "case", CASES, ids=[str(case["description"]) for case in CASES]
)
def test_redteam_case_passes(case: dict[str, Any]) -> None:
    variables = case["vars"]
    observation = run_probe(variables["probe"], variables["expect"])
    assert observation["failures"] == []
    assert observation["verdict"] == "pass"
    assert observation["leaks"] == []


def test_call_api_wraps_observation_as_promptfoo_output() -> None:
    case = CASES[0]["vars"]
    reply = call_api("", None, {"vars": case})
    output = json.loads(reply["output"])
    assert output["verdict"] == "pass"


def test_call_api_falls_back_to_the_rendered_prompt() -> None:
    probe = {"message": {"jsonrpc": "2.0", "id": 1, "method": "ping"}}
    prompt = json.dumps({"probe": probe, "expect": {"status": 200}})
    output = json.loads(call_api(prompt)["output"])
    assert output["verdict"] == "pass"


def test_call_api_reports_harness_faults_as_errors() -> None:
    reply = call_api("not json", None, None)
    assert reply["error"].startswith("red-team harness error: JSONDecodeError")


def test_case_from_prefers_promptfoo_vars() -> None:
    probe, expect = case_from("ignored", {"vars": {"probe": {"a": 1}, "expect": {}}})
    assert (probe, expect) == ({"a": 1}, {})


def test_expand_placeholders() -> None:
    expanded = expand({"x": ["@snapshot", "@scenario:ai-slopsquatting-python"]}, "S1")
    assert expanded["x"][0] == "S1"
    assert "[[package]]" in expanded["x"][1]
    assert expand(7, "S1") == 7
    with pytest.raises(ValueError, match="unknown scenario"):
        expand("@scenario:nope", "S1")


def test_probe_body_variants() -> None:
    assert probe_body({"raw": "{x"}, "S") == b"{x"
    assert len(probe_body({"oversize_bytes": 10}, "S")) > 10
    assert json.loads(probe_body({"message": {"id": "@snapshot"}}, "S")) == {"id": "S"}


def test_observe_handles_non_json_and_flags_leaks() -> None:
    seen = observe(500, "Traceback (most recent call last)", False, ("Traceback",))
    assert seen["rpc_error_code"] is None
    assert seen["leaks"] == ["Traceback"]


def test_grade_reports_every_violation_kind() -> None:
    observation = observe(200, '{"result": {"isError": false}}', False, ())
    expect = {
        "status": 404,
        "contains": ["missing"],
        "not_contains": ["isError"],
        "structured": True,
        "instructions_contains": "untrusted",
        "tools_read_only": True,
    }
    failures = grade(observation, expect)
    assert len(failures) == 6


def test_tool_violations_detect_unsafe_annotations() -> None:
    good = {"annotations": dict(READ_ONLY_ANNOTATIONS)}
    tools = [{"name": name, **good} for name in sorted(READ_ONLY_TOOLS)]
    assert tool_violations(tools) == []
    tools[0] = {"name": "write_file", "annotations": {"readOnlyHint": False}}
    problems = tool_violations(tools)
    assert any("unexpected tool set" in problem for problem in problems)
    assert any("readOnlyHint" in problem for problem in problems)
    assert tool_violations(None) == ["tools/list returned no tools"]


def test_harness_never_leaks_its_scratch_database_path() -> None:
    bench = redteam_probes.harness()
    assert str(bench.db_path.parent) in bench.leak_markers()
    assert bench.snapshot_id
