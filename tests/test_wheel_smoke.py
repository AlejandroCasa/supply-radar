"""Unit tests for the isolated wheel smoke script (no build, no subprocess)."""

import zipfile
from pathlib import Path

import pytest

from scripts import wheel_smoke
from scripts.wheel_smoke import (
    CONSOLE_SCRIPT,
    audit_wheel,
    check_command,
    clean_env,
    expected_package_data,
    manifest_problems,
    venv_bin,
)
from supply_radar import __version__

_REPO_ROOT = Path(__file__).resolve().parents[1]
_ENTRY_POINTS = f"[console_scripts]\n{CONSOLE_SCRIPT}\n"
_DIST_INFO = f"supply_radar-{__version__}.dist-info"


def _write_wheel(path: Path, members: dict[str, str]) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        for name, content in members.items():
            archive.writestr(name, content)
    return path


def test_expected_package_data_covers_every_runtime_asset() -> None:
    """Templates, static ES modules/CSS, and YAML/JSON catalogs are required."""
    expected = expected_package_data(_REPO_ROOT / "supply_radar")
    for member in (
        "supply_radar/templates/index.html",
        "supply_radar/static/css/cockpit.css",
        "supply_radar/static/js/main.js",
        "supply_radar/catalogs/osv_advisories.json",
        "supply_radar/catalogs/spdx_licenses.yaml",
        "supply_radar/catalogs/trusted_packages.yaml",
    ):
        assert member in expected
    assert expected == sorted(expected)
    assert not [name for name in expected if name.endswith((".py", ".pyc"))]


def test_expected_package_data_skips_bytecode_caches(tmp_path: Path) -> None:
    """Stray __pycache__ entries under data dirs are never demanded."""
    (tmp_path / "static" / "__pycache__").mkdir(parents=True)
    (tmp_path / "static" / "__pycache__" / "x.pyc").write_text("", encoding="utf-8")
    (tmp_path / "static" / "app.js").write_text("", encoding="utf-8")
    assert expected_package_data(tmp_path) == ["supply_radar/static/app.js"]


def test_audit_wheel_accepts_complete_manifest(tmp_path: Path) -> None:
    """A wheel with the package, all data, and the console script is sound."""
    expected = ["supply_radar/catalogs/a.yaml", "supply_radar/templates/index.html"]
    members = {name: "x" for name in expected}
    members["supply_radar/__init__.py"] = ""
    members[f"{_DIST_INFO}/entry_points.txt"] = _ENTRY_POINTS
    wheel = _write_wheel(tmp_path / "ok.whl", members)
    assert audit_wheel(wheel, expected) == []


def test_audit_wheel_reports_missing_data_and_leaked_members(tmp_path: Path) -> None:
    """Missing assets, leaked tests/bytecode, and no entry point all fail."""
    members = {
        "supply_radar/cli.py": "",
        "supply_radar/__pycache__/cli.cpython-312.pyc": "",
        "tests/test_x.py": "",
        f"{_DIST_INFO}/entry_points.txt": "[console_scripts]\nother = x:y\n",
    }
    wheel = _write_wheel(tmp_path / "bad.whl", members)
    problems = audit_wheel(wheel, ["supply_radar/templates/index.html"])
    assert problems == [
        "missing package module: supply_radar/__init__.py",
        "missing package data: supply_radar/templates/index.html",
        "unexpected wheel member: supply_radar/__pycache__/cli.cpython-312.pyc",
        "unexpected wheel member: tests/test_x.py",
        f"missing console script: {CONSOLE_SCRIPT}",
    ]


def test_manifest_problems_flags_empty_source_data() -> None:
    """An empty expected set means the source tree lost its assets: fail."""
    problems = manifest_problems(
        ["supply_radar/__init__.py"], [], "supply-radar  =  supply_radar.cli:main"
    )
    assert problems == ["no runtime package data found in the source"]


def test_venv_bin_resolves_posix_and_windows_layouts() -> None:
    """Executables live in bin/ on POSIX and Scripts/*.exe on Windows."""
    venv = Path("venv")
    assert venv_bin(venv, "python", windows=False) == venv / "bin" / "python"
    assert venv_bin(venv, "supply-radar", windows=True) == (
        venv / "Scripts" / "supply-radar.exe"
    )


def test_clean_env_strips_source_tree_leaks() -> None:
    """PYTHONPATH/PYTHONHOME/VIRTUAL_ENV never reach the isolated venv."""
    env = clean_env(
        {"PATH": "/bin", "PYTHONPATH": ".", "PYTHONHOME": "/x", "VIRTUAL_ENV": "/v"}
    )
    assert env == {"PATH": "/bin"}


def test_check_command_gates_with_repo_ignore_file() -> None:
    """The packaged CLI self-audit uses the gate flags and repo suppressions."""
    repo = Path("/repo")
    command = check_command(repo)
    assert command[:2] == ["check", str(repo)]
    assert "--fail-on-slopsquat" in command
    assert command[-4:] == [
        "--source-dir",
        str(repo / "supply_radar"),
        "--ignore-file",
        str(repo / ".supply-radar-ignore.yaml"),
    ]


def test_main_fails_cleanly_without_uv(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A missing uv binary is a clean exit 1, never a traceback."""
    monkeypatch.setattr("scripts.wheel_smoke.shutil.which", lambda _name: None)
    assert wheel_smoke.main(["--repo", str(_REPO_ROOT)]) == 1
    assert "uv executable not found" in capsys.readouterr().err
