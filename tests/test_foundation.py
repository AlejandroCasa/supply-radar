"""Foundation HTTP, CLI, and zero-emoji contract tests for SupplyRadar."""

import pytest
from fastapi.testclient import TestClient

from supply_radar import __version__
from supply_radar.cli import main as cli_main
from supply_radar.main import app


def test_healthz_returns_ok() -> None:
    """Health endpoint returns deterministic status and version."""
    client = TestClient(app)
    response = client.get("/healthz")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["service"] == "SupplyRadar"
    assert payload["version"] == __version__


def test_meta_lists_supported_inputs() -> None:
    """Metadata endpoint declares supported offline supply-chain formats."""
    client = TestClient(app)
    response = client.get("/api/v1/meta")
    assert response.status_code == 200
    payload = response.json()
    assert payload["mode"] == "offline-deterministic"
    assert "uv.lock" in payload["supported_inputs"]
    assert "cyclonedx-json" in payload["supported_inputs"]


def test_index_renders_editorial_cockpit() -> None:
    """Root HTML renders cleanly without inline errors."""
    client = TestClient(app)
    response = client.get("/")
    assert response.status_code == 200
    assert "SupplyRadar" in response.text
    assert "/static/js/main.js" in response.text


def test_cli_version_and_help(capsys: pytest.CaptureFixture[str]) -> None:
    """CLI prints version and help cleanly."""
    assert cli_main(["--version"]) == 0
    assert __version__ in capsys.readouterr().out
    assert cli_main([]) == 0
    assert "supply-radar" in capsys.readouterr().out
