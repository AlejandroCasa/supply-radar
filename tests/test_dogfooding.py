"""Self-audit (dogfooding) and CI workflow hygiene contract tests."""

import re
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from scripts.wheel_smoke import GATE_FLAGS, IGNORE_FILE
from supply_radar.cli import main as cli_main

_REPO_ROOT = Path(__file__).resolve().parents[1]
_WORKFLOW = _REPO_ROOT / ".github" / "workflows" / "ci.yml"
_PINNED_ACTION = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")
# Fixed evaluation instant: suppression TTLs are checked deterministically.
_AS_OF = "2026-12-26T00:00:00Z"
# Upper bound on a suppression's lifetime (about 18 months from the audit).
_MAX_TTL_DAYS = 548
_DIGEST_PINNED = re.compile(r"@sha256:[0-9a-f]{64}$")


def _workflow() -> dict[str, Any]:
    document = yaml.safe_load(_WORKFLOW.read_text(encoding="utf-8"))
    assert isinstance(document, dict)
    return document


def _self_audit(ignore_file: Path) -> list[str]:
    return [
        "check",
        str(_REPO_ROOT),
        *GATE_FLAGS,
        "--ignore-file",
        str(ignore_file),
        "--as-of",
        _AS_OF,
    ]


def test_self_audit_passes_with_traceable_suppressions(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """supply-radar check passes on its own uv.lock, Dockerfile, and CI."""
    code = cli_main(_self_audit(_REPO_ROOT / IGNORE_FILE))
    out = capsys.readouterr().out
    assert code == 0, out
    assert "(repository: 3 artifacts)" in out
    for artifact in (".github/workflows/ci.yml", "Dockerfile", "uv.lock"):
        assert f"  - {artifact} " in out
    assert "by SR-SELF-001" in out
    assert "by SR-SELF-002" in out
    assert "0 expired, 0 unused" in out
    assert "Verdict: PASS" in out


def test_self_audit_gate_is_real_without_suppressions(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Without the ignore file the slopsquat gate fails on exactly httpx2."""
    empty = tmp_path / "empty-ignore.yaml"
    empty.write_text("suppressions: []\n", encoding="utf-8")
    assert cli_main(_self_audit(empty)) == 1
    out = capsys.readouterr().out
    assert "Gate fail_on_slopsquat: FAIL (observed 2;" in out
    assert "  - httpx2 (typosquatting, imitates httpx)" in out
    assert "  - httpcore2 (typosquatting, imitates httpcore)" in out


def test_self_suppressions_are_narrow_and_ttl_bound() -> None:
    """Every self-suppression pins one package version and expires."""
    document = yaml.safe_load((_REPO_ROOT / IGNORE_FILE).read_text(encoding="utf-8"))
    entries = document["suppressions"]
    assert entries
    for entry in entries:
        assert entry["category"] == "typosquatting"
        assert entry["ecosystem"] == "pypi"
        assert entry["package"]
        assert entry["version"]
        assert entry["justification"]
        assert entry["expires"]


def test_self_suppression_ttls_are_future_and_bounded() -> None:
    """TTLs lie strictly after the audit instant and at most 18 months ahead.

    Checked against both the fixed audit instant and today's date, so a lapsed
    TTL fails here (forcing re-triage) rather than only in ``make dogfood``.
    """
    document = yaml.safe_load((_REPO_ROOT / IGNORE_FILE).read_text(encoding="utf-8"))
    audit_day = date.fromisoformat(_AS_OF[:10])
    for entry in document["suppressions"]:
        expires = entry["expires"]
        assert isinstance(expires, date), entry["id"]
        assert expires > audit_day, entry["id"]
        assert expires > date.today(), entry["id"]
        assert expires <= audit_day + timedelta(days=_MAX_TTL_DAYS), entry["id"]


def test_dockerfile_base_images_are_digest_pinned() -> None:
    """Every external FROM image carries an immutable @sha256: digest."""
    dockerfile = (_REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    images = re.findall(r"^FROM\s+(\S+)", dockerfile, flags=re.MULTILINE)
    assert len(images) == 2
    for image in images:
        assert _DIGEST_PINNED.search(image), image


def test_ci_actions_are_sha_pinned_with_least_privilege() -> None:
    """Every action is pinned to a 40-char SHA; tokens stay read-only."""
    workflow = _workflow()
    assert workflow["permissions"] == {"contents": "read"}
    for name, job in workflow["jobs"].items():
        assert job["permissions"] == {"contents": "read"}, name
        for step in job["steps"]:
            uses = step.get("uses")
            if uses is None:
                continue
            assert _PINNED_ACTION.match(uses), uses
            if uses.startswith("actions/checkout@"):
                assert step["with"]["persist-credentials"] is False


def test_ci_runs_dogfood_and_wheel_smoke_after_frozen_sync() -> None:
    """The L3 job self-audits and smoke-tests the wheel with a warm uv cache."""
    runs = [step.get("run", "") for step in _workflow()["jobs"]["quality-l3"]["steps"]]
    sync = next(i for i, run in enumerate(runs) if "uv sync --frozen" in run)
    assert runs.index("make dogfood") > sync
    assert runs.index("make wheel-smoke") > sync


def test_makefile_targets_mirror_ci_and_smoke_script() -> None:
    """make dogfood / wheel-smoke use the exact gates of the smoke script."""
    makefile = (_REPO_ROOT / "Makefile").read_text(encoding="utf-8")
    dogfood = (
        f"\tuv run supply-radar check . {' '.join(GATE_FLAGS)} "
        "--source-dir supply_radar\n"
    )
    # dogfood target + make check: both literal, so no make flavour drops gates.
    assert makefile.count(dogfood) == 2
    assert makefile.count("\tuv run python scripts/wheel_smoke.py\n") == 2
    assert "$(" not in makefile
    assert "\tuv build --wheel\n" in makefile
    assert "dist/" in (_REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
