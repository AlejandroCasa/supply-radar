"""Shared helpers for the offline supply-chain parsers."""

from __future__ import annotations

import json
from typing import Any

from supply_radar.engine.models import SupplyParseError


def optional_str(value: object) -> str | None:
    """Return ``value`` when it is a non-empty string, otherwise ``None``."""
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def load_json_object(content: str, label: str) -> dict[str, Any]:
    """Decode ``content`` as a JSON object or raise ``SupplyParseError``."""
    try:
        document = json.loads(content)
    except json.JSONDecodeError as exc:
        raise SupplyParseError(f"Invalid {label} JSON: {exc.msg}.") from exc
    except RecursionError as exc:
        raise SupplyParseError(f"{label} JSON is nested too deeply.") from exc
    if not isinstance(document, dict):
        raise SupplyParseError(f"{label} JSON must be an object at the top level.")
    return document
