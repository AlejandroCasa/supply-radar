"""Format auto-detection and dispatch for the offline supply-chain parsers."""

from __future__ import annotations

import posixpath
import re
from collections.abc import Callable

from supply_radar.engine.models import (
    MAX_INPUT_BYTES,
    InputFormat,
    ParsedGraph,
    SupplyInputTooLargeError,
    SupplyParseError,
)
from supply_radar.engine.parsers.cyclonedx import parse_cyclonedx
from supply_radar.engine.parsers.dockerfile import parse_dockerfile
from supply_radar.engine.parsers.package_lock import parse_package_lock
from supply_radar.engine.parsers.uv_lock import parse_uv_lock

__all__ = ["detect_format", "enforce_size_limit", "parse_supply_input"]

_PARSERS: dict[InputFormat, Callable[[str], ParsedGraph]] = {
    InputFormat.UV_LOCK: parse_uv_lock,
    InputFormat.PACKAGE_LOCK: parse_package_lock,
    InputFormat.CYCLONEDX_JSON: parse_cyclonedx,
    InputFormat.DOCKERFILE: parse_dockerfile,
}
_EXACT_FILENAMES: dict[str, InputFormat] = {
    "uv.lock": InputFormat.UV_LOCK,
    "package-lock.json": InputFormat.PACKAGE_LOCK,
    "npm-shrinkwrap.json": InputFormat.PACKAGE_LOCK,
    "bom.json": InputFormat.CYCLONEDX_JSON,
    "sbom.json": InputFormat.CYCLONEDX_JSON,
    "dockerfile": InputFormat.DOCKERFILE,
    "containerfile": InputFormat.DOCKERFILE,
}
_SUFFIXES: tuple[tuple[str, InputFormat], ...] = (
    (".cdx.json", InputFormat.CYCLONEDX_JSON),
    (".dockerfile", InputFormat.DOCKERFILE),
)
_DOCKER_FROM = re.compile(r"^[ \t]*FROM[ \t]+\S", re.IGNORECASE | re.MULTILINE)
_UV_PACKAGE = re.compile(r"^\[\[package\]\][ \t]*$", re.MULTILINE)


def enforce_size_limit(content: str, limit: int = MAX_INPUT_BYTES) -> None:
    """Reject inputs whose UTF-8 size exceeds ``limit`` bytes."""
    if len(content) > limit:
        raise SupplyInputTooLargeError(len(content), limit)
    size = len(content.encode("utf-8"))
    if size > limit:
        raise SupplyInputTooLargeError(size, limit)


def detect_format(content: str, filename: str | None = None) -> InputFormat:
    """Detect the input format from the filename first, then the content."""
    detected = _from_filename(filename) if filename else None
    detected = detected or _from_content(content)
    if detected is None:
        supported = ", ".join(fmt.value for fmt in InputFormat)
        raise SupplyParseError(
            f"Unable to detect input format; specify one of: {supported}."
        )
    return detected


def _from_filename(filename: str) -> InputFormat | None:
    base = posixpath.basename(filename.replace("\\", "/")).lower()
    if base in _EXACT_FILENAMES:
        return _EXACT_FILENAMES[base]
    if base.startswith("dockerfile."):
        return InputFormat.DOCKERFILE
    for suffix, input_format in _SUFFIXES:
        if base.endswith(suffix):
            return input_format
    return None


def _from_content(content: str) -> InputFormat | None:
    if content.lstrip().startswith("{"):
        if '"bomFormat"' in content:
            return InputFormat.CYCLONEDX_JSON
        if '"lockfileVersion"' in content:
            return InputFormat.PACKAGE_LOCK
        return None
    if _UV_PACKAGE.search(content):
        return InputFormat.UV_LOCK
    if _DOCKER_FROM.search(content):
        return InputFormat.DOCKERFILE
    return None


def parse_supply_input(
    content: str,
    input_format: InputFormat | None = None,
    filename: str | None = None,
) -> ParsedGraph:
    """Validate size, resolve the format, and parse ``content`` into a graph."""
    enforce_size_limit(content)
    if not content.strip():
        raise SupplyParseError("Input content is empty.")
    resolved = input_format or detect_format(content, filename)
    graph = _PARSERS[resolved](content)
    if not graph.packages:
        raise SupplyParseError(f"No packages found in {resolved.value} input.")
    return graph
