"""Packaging, namespace, and OSI license contract tests for SupplyRadar."""

import tomllib
from importlib.metadata import distribution
from pathlib import Path
from typing import Any

import pytest

import supply_radar
from supply_radar.cli import main as cli_main

_REPO_ROOT = Path(__file__).resolve().parents[1]


def _pyproject() -> dict[str, Any]:
    """Load the repository pyproject.toml as a dictionary."""
    with (_REPO_ROOT / "pyproject.toml").open("rb") as handle:
        return tomllib.load(handle)


def test_license_file_is_apache_2() -> None:
    """Root LICENSE carries the Apache License 2.0 text and copyright owner."""
    text = (_REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in text
    assert "Version 2.0, January 2004" in text
    assert "Copyright 2026 AlejandroCasa" in text
    assert "[yyyy]" not in text


def test_package_namespace_is_supply_radar() -> None:
    """Top-level package is supply_radar and the legacy app/ package is gone."""
    assert supply_radar.__name__ == "supply_radar"
    assert isinstance(supply_radar.__version__, str)
    assert supply_radar.__version__
    assert (_REPO_ROOT / "supply_radar" / "__init__.py").is_file()
    assert not (_REPO_ROOT / "app").exists()


def test_pyproject_points_to_supply_radar() -> None:
    """Build backend, console script, and coverage target the new namespace."""
    data = _pyproject()
    project = data["project"]
    assert project["license"] == "Apache-2.0"
    assert project["scripts"]["supply-radar"] == "supply_radar.cli:main"
    assert data["tool"]["uv"]["build-backend"]["module-name"] == "supply_radar"
    assert data["tool"]["coverage"]["run"]["source"] == ["supply_radar"]
    assert "Topic :: Security" in project["classifiers"]
    assert "Programming Language :: Python :: 3.12" in project["classifiers"]
    assert project["version"] == supply_radar.__version__


def test_installed_console_script_entrypoint(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Installed supply-radar entry point resolves to the CLI and runs cleanly."""
    scripts = {
        ep.name: ep
        for ep in distribution("supply-radar").entry_points
        if ep.group == "console_scripts"
    }
    entry = scripts["supply-radar"]
    assert entry.value == "supply_radar.cli:main"
    loaded = entry.load()
    assert loaded is cli_main
    assert loaded(["--version"]) == 0
    assert f"supply-radar {supply_radar.__version__}" in capsys.readouterr().out
