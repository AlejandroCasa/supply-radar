"""Contract tests for the publishable ``plugins/supply-radar/`` companion bundle."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET  # noqa: S405 - parsing a trusted repo asset
from pathlib import Path
from typing import Any

import pytest
import yaml

from supply_radar import __version__
from supply_radar.exporters.policy import (
    build_policy_config,
    render_aegis_companion,
    render_ci_gates,
)
from supply_radar.mcp_tools import TOOLS

PLUGIN = Path(__file__).resolve().parents[1] / "plugins" / "supply-radar"
POLICIES = PLUGIN / "examples" / "policies"
TOOL_NAMES = [tool.name for tool in TOOLS]
EMOJI = re.compile(r"[\U0001F300-\U0001FAFF☀-➿]")
SVG_NS = "{http://www.w3.org/2000/svg}"


def load_json(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((PLUGIN / name).read_text(encoding="utf-8"))
    return data


def load_policy(name: str) -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load((POLICIES / name).read_text("utf-8"))
    return data


def test_plugin_manifest() -> None:
    manifest = load_json("plugin.json")
    assert manifest["name"] == "supply-radar"
    assert manifest["displayName"] == "SupplyRadar"
    assert manifest["version"] == __version__ == "0.1.0"
    assert manifest["author"] == {"name": "AlejandroCasa"}
    assert manifest["repository"].startswith("https://github.com/")
    assert manifest["description"]
    assert len(manifest["suggestedPrompts"]) >= 3
    assert (PLUGIN / manifest["logo"]).is_file()
    assert (PLUGIN / manifest["mcpServers"]).is_file()
    assert all((PLUGIN / skill).is_file() for skill in manifest["skills"])


def test_mcp_config_direct_server() -> None:
    servers = load_json("mcp_config.json")["mcpServers"]
    assert set(servers) == {"supply-radar", "supply-radar-aegis"}
    direct = servers["supply-radar"]
    assert direct["command"] == "uv"
    assert direct["args"] == [
        "run",
        "--directory",
        "${SUPPLY_RADAR_HOME}",
        "supply-radar",
        "mcp",
        "--db-path",
        "${SUPPLY_RADAR_DB_PATH}",
    ]


def test_mcp_config_aegis_wrapped_server() -> None:
    wrapped = load_json("mcp_config.json")["mcpServers"]["supply-radar-aegis"]
    assert wrapped["command"] == "uvx"
    args = wrapped["args"]
    assert args[:5] == [
        "--from",
        "aegis-mcp-gateway==1.0.0",
        "aegis-mcp-wrap",
        "--server-name",
        "supply-radar",
    ]
    policy = args[args.index("--policy") + 1]
    relative = policy.removeprefix("${SUPPLY_RADAR_HOME}/")
    assert (PLUGIN.parents[1] / relative).is_file()
    direct = load_json("mcp_config.json")["mcpServers"]["supply-radar"]
    assert args[args.index("--") + 1 :] == [direct["command"], *direct["args"]]


@pytest.mark.parametrize("path", sorted(POLICIES.glob("*.yaml")), ids=lambda p: p.name)
def test_policy_examples_are_valid_yaml(path: Path) -> None:
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(document, dict)
    assert document["version"] == 1


def test_policy_example_set_is_complete() -> None:
    names = {path.name for path in POLICIES.glob("*.yaml")}
    assert names == {
        "aegis-companion-prod.yaml",
        "aegis-companion-dev.yaml",
        "ci-gate-thresholds.yaml",
    }


@pytest.mark.parametrize(
    "name", ["aegis-companion-prod.yaml", "aegis-companion-dev.yaml"]
)
def test_aegis_policies_are_default_deny_read_only(name: str) -> None:
    policy = load_policy(name)
    assert policy["default_action"] == "deny"
    assert policy["mode"] == "read-only"
    assert policy["allow_tools"] == TOOL_NAMES
    assert policy["max_bytes"]["request"] > 0
    assert policy["taint_rules"]
    assert policy["rate_limits"]["requests_per_minute"] > 0


def test_policy_examples_match_export_policy() -> None:
    """The shipped examples are byte-identical to ``export_policy`` output."""
    config = build_policy_config()
    prod = render_aegis_companion(config)
    dev = render_aegis_companion(config, environment="dev", per_minute=600)
    ci = render_ci_gates(build_policy_config(60, True, ["AGPL-3.0", "SSPL-1.0"]))
    assert (POLICIES / "aegis-companion-prod.yaml").read_text("utf-8") == prod
    assert (POLICIES / "aegis-companion-dev.yaml").read_text("utf-8") == dev
    assert (POLICIES / "ci-gate-thresholds.yaml").read_text("utf-8") == ci


def test_logo_is_clean_svg() -> None:
    text = (PLUGIN / "assets" / "logo.svg").read_text(encoding="utf-8")
    root = ET.fromstring(text)  # noqa: S314 - trusted repo asset
    assert root.tag == f"{SVG_NS}svg"
    assert root.get("viewBox") == "0 0 128 128"
    tags = {element.tag.removeprefix(SVG_NS) for element in root.iter()}
    assert "script" not in tags
    assert "foreignObject" not in tags
    assert "<script" not in text.lower()
    assert not re.search(r"\son[a-z]+\s*=", text, re.IGNORECASE)
    assert "href" not in text


def test_bundle_has_zero_emojis() -> None:
    files = [p for p in PLUGIN.rglob("*") if p.is_file()]
    assert files
    for path in files:
        assert not EMOJI.search(path.read_text(encoding="utf-8")), path


def test_readme_documents_every_transport() -> None:
    readme = (PLUGIN / "README.md").read_text(encoding="utf-8")
    for needle in ("supply-radar mcp", "/mcp", "aegis-mcp-wrap", "Mcp-Session-Id"):
        assert needle in readme
    for name in TOOL_NAMES:
        assert f"`{name}`" in readme


def test_skill_manifest_frontmatter() -> None:
    text = (PLUGIN / "skills" / "supply-radar" / "SKILL.md").read_text("utf-8")
    _, frontmatter, body = text.split("---", 2)
    meta = yaml.safe_load(frontmatter)
    assert meta["name"] == "supply-radar"
    assert "slopsquatting" in meta["description"]
    assert all(name in body for name in TOOL_NAMES)
