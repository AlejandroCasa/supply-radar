"""Offline static parser for ``Dockerfile`` / ``Containerfile`` build recipes.

Each build stage becomes a node that depends on its base image (or a prior
stage), on images referenced through ``COPY --from``, and on packages installed
by ``RUN`` package-manager commands. The final stage is the graph root.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field

from supply_radar.engine.models import (
    InputFormat,
    PackageRecord,
    ParsedGraph,
    SupplyParseError,
)
from supply_radar.engine.parsers.installers import packages_from_command
from supply_radar.engine.purl import oci_purl

_VARIABLE = re.compile(r"\$\{(\w+)(?::-([^}]*))?\}|\$(\w+)")
_SCRATCH = "scratch"


@dataclass(frozen=True, slots=True)
class ImageReference:
    """A parsed ``name[:tag][@digest]`` container image reference."""

    name: str
    tag: str | None
    digest: str | None


@dataclass(slots=True)
class _Stage:
    node_id: str
    alias: str | None


@dataclass(slots=True)
class _DockerState:
    graph: ParsedGraph
    args: dict[str, str] = field(default_factory=dict)
    stages: list[_Stage] = field(default_factory=list)

    def find_stage(self, reference: str) -> _Stage | None:
        lowered = reference.lower()
        for index, stage in enumerate(self.stages):
            if stage.alias == lowered or str(index) == reference:
                return stage
        return None


def parse_dockerfile(content: str) -> ParsedGraph:
    """Parse a Dockerfile into a directed stage/image/package graph."""
    state = _DockerState(ParsedGraph(InputFormat.DOCKERFILE))
    for keyword, argument in _instructions(content):
        handler = _HANDLERS.get(keyword)
        if handler is not None:
            handler(state, argument)
    if not state.stages:
        raise SupplyParseError("Dockerfile contains no FROM instruction.")
    state.graph.add_root(state.stages[-1].node_id)
    return state.graph


def _physical_lines(content: str) -> list[str]:
    stripped = (raw.strip() for raw in content.splitlines())
    return [line for line in stripped if line and not line.startswith("#")]


def logical_lines(content: str) -> list[str]:
    """Join ``\\`` line continuations and drop blank lines and comments."""
    lines: list[str] = []
    buffer: list[str] = []
    for line in _physical_lines(content):
        continued = line.endswith("\\")
        buffer.append(line.removesuffix("\\").strip())
        if not continued:
            lines.append(" ".join(filter(None, buffer)))
            buffer = []
    if buffer:
        lines.append(" ".join(filter(None, buffer)))
    return lines


def _instructions(content: str) -> list[tuple[str, str]]:
    result: list[tuple[str, str]] = []
    for line in logical_lines(content):
        keyword, _, argument = line.partition(" ")
        result.append((keyword.upper(), argument.strip()))
    return result


def expand_variables(text: str, args: dict[str, str]) -> str:
    """Substitute ``$NAME`` / ``${NAME}`` / ``${NAME:-default}`` from ``ARG``s."""

    def _replace(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(3)
        if name in args:
            return args[name]
        default = match.group(2)
        return default if default is not None else match.group(0)

    return _VARIABLE.sub(_replace, text)


def parse_image_reference(reference: str) -> ImageReference:
    """Split an image reference into name, tag, and digest."""
    name_part, _, digest = reference.partition("@")
    last_segment = name_part.rsplit("/", 1)[-1]
    if ":" in last_segment:
        name, tag = name_part.rsplit(":", 1)
        return ImageReference(name=name, tag=tag or None, digest=digest or None)
    return ImageReference(name=name_part, tag=None, digest=digest or None)


def image_record(reference: str) -> PackageRecord:
    """Build a container image node, flagging mutable (digest-less) references."""
    image = parse_image_reference(reference)
    tag = image.tag or (None if image.digest else "latest")
    node_id = f"oci:{image.name}:{tag}" if tag else f"oci:{image.name}"
    if image.digest:
        node_id = f"{node_id}@{image.digest}"
    return PackageRecord(
        id=node_id,
        name=image.name,
        version=tag or image.digest,
        ecosystem="oci",
        pinned=image.digest is not None and "$" not in reference,
        tag=tag,
        source=reference,
        purl=oci_purl(image.name, tag, image.digest),
    )


def _handle_arg(state: _DockerState, argument: str) -> None:
    name, separator, default = argument.partition("=")
    if separator and name.strip():
        state.args[name.strip()] = default.strip().strip("\"'")


def _image_or_stage(state: _DockerState, reference: str) -> str | None:
    stage = state.find_stage(reference)
    if stage is not None:
        return stage.node_id
    if reference.lower() == _SCRATCH:
        return None
    return state.graph.add_package(image_record(reference))


def _handle_from(state: _DockerState, argument: str) -> None:
    tokens = [
        token
        for token in expand_variables(argument, state.args).split()
        if not token.startswith("--")
    ]
    if not tokens:
        raise SupplyParseError("FROM instruction is missing an image reference.")
    has_alias = len(tokens) >= 3 and tokens[1].lower() == "as"
    alias = tokens[2].lower() if has_alias else None
    index = len(state.stages)
    stage_name = alias or f"stage-{index}"
    stage_id = state.graph.add_package(
        PackageRecord(
            id=f"dockerfile:{index}:{stage_name}",
            name=stage_name,
            version=None,
            ecosystem="dockerfile",
            source=tokens[0],
        )
    )
    target = _image_or_stage(state, tokens[0])
    if target is not None:
        state.graph.add_edge(stage_id, target)
    state.stages.append(_Stage(node_id=stage_id, alias=alias))


def _handle_copy(state: _DockerState, argument: str) -> None:
    if not state.stages:
        return
    for token in argument.split():
        if token.startswith("--from="):
            reference = expand_variables(token[len("--from=") :], state.args)
            target = _image_or_stage(state, reference)
            if target is not None:
                state.graph.add_edge(state.stages[-1].node_id, target)


def _exec_form(argument: str) -> str:
    try:
        parsed = json.loads(argument)
    except json.JSONDecodeError:
        return argument
    # A JSON document starting with "[" can only decode to a list.
    return " ".join(str(item) for item in parsed)


def _handle_run(state: _DockerState, argument: str) -> None:
    if not state.stages:
        return
    command = expand_variables(argument, state.args)
    if command.startswith("["):
        command = _exec_form(command)
    stage_id = state.stages[-1].node_id
    for record in packages_from_command(command):
        state.graph.add_edge(stage_id, state.graph.add_package(record))


_HANDLERS: dict[str, Callable[[_DockerState, str], None]] = {
    "ARG": _handle_arg,
    "FROM": _handle_from,
    "COPY": _handle_copy,
    "RUN": _handle_run,
}
