"""Offline parser for GitHub Actions workflows and composite ``action.yml`` files.

The workflow is the graph root; every job is a child node that depends on the
actions referenced by its ``uses:`` keys (job-level reusable workflows and
step-level actions), its ``container`` image, and its ``services`` images.

An action reference is immutable only when it is pinned to a full 40-character
commit SHA. Tags (``@v4``), branches (``@main``), and dynamic expressions stay
``pinned=False`` with ``tag`` set, so the mutable-reference SecOps detector
flags them automatically. ``docker://`` references become OCI image nodes.
"""

from __future__ import annotations

import re
from typing import Any

from supply_radar.engine.models import (
    InputFormat,
    PackageRecord,
    ParsedGraph,
    SupplyParseError,
)
from supply_radar.engine.parsers._common import (
    load_yaml_mapping,
    mapping,
    optional_str,
    table_list,
)
from supply_radar.engine.parsers.dockerfile import image_record
from supply_radar.engine.purl import purl_for

ECOSYSTEM = "github-actions"
_WORKFLOW_ECOSYSTEM = "github-workflow"
_COMMIT_SHA = re.compile(r"^[0-9a-f]{40}$")
_DOCKER_PREFIX = "docker://"
_LOCAL_PREFIXES = ("./", "../")
_NON_REMOTE_PREFIXES = (*_LOCAL_PREFIXES, _DOCKER_PREFIX)


def parse_github_actions(content: str) -> ParsedGraph:
    """Parse a workflow (``jobs``) or composite action (``runs.steps``)."""
    document = load_yaml_mapping(content, "GitHub Actions workflow")
    jobs = mapping(document.get("jobs"))
    runs = mapping(document.get("runs"))
    if not jobs and not runs:
        raise SupplyParseError("GitHub Actions workflow has no 'jobs' or 'runs'.")
    graph = ParsedGraph(InputFormat.GITHUB_ACTIONS)
    name = optional_str(document.get("name")) or "workflow"
    root = graph.add_package(_local_node(f"github-workflow:{name}", name))
    graph.add_root(root)
    for job_id, job in sorted(jobs.items(), key=lambda item: str(item[0])):
        if isinstance(job, dict):
            _add_job(graph, root, str(job_id), job)
    _add_steps(graph, root, runs.get("steps"))
    return graph


def is_commit_sha(reference: str) -> bool:
    """Return ``True`` only for a full 40-character lowercase hex commit SHA."""
    return _COMMIT_SHA.match(reference) is not None


def _local_node(node_id: str, name: str) -> PackageRecord:
    return PackageRecord(
        id=node_id, name=name, version=None, ecosystem=_WORKFLOW_ECOSYSTEM
    )


def _add_job(graph: ParsedGraph, root: str, job_id: str, job: dict[str, Any]) -> None:
    node = graph.add_package(_local_node(f"github-job:{job_id}", job_id))
    graph.add_edge(root, node)
    _add_uses(graph, node, job.get("uses"))
    _add_image(graph, node, job.get("container"))
    for service in mapping(job.get("services")).values():
        _add_image(graph, node, service)
    _add_steps(graph, node, job.get("steps"))


def _add_steps(graph: ParsedGraph, parent: str, steps: object) -> None:
    for step in table_list(steps):
        _add_uses(graph, parent, step.get("uses"))


def _add_image(graph: ParsedGraph, parent: str, value: object) -> None:
    reference = optional_str(
        mapping(value).get("image") if isinstance(value, dict) else value
    )
    if reference is None:
        return
    if "${{" in reference:
        graph.warn(f"Skipped dynamic container image '{reference}'.")
        return
    graph.add_edge(parent, graph.add_package(image_record(reference)))


def _add_uses(graph: ParsedGraph, parent: str, value: object) -> None:
    reference = optional_str(value)
    if reference is None:
        return
    if "${{" in reference:
        graph.warn(f"Action reference '{reference}' is a dynamic expression.")
    elif "@" not in reference and not reference.startswith(_NON_REMOTE_PREFIXES):
        graph.warn(f"Action reference '{reference}' has no '@ref'.")
    graph.add_edge(parent, graph.add_package(uses_record(reference)))


def uses_record(reference: str) -> PackageRecord:
    """Convert a ``uses:`` value into a package node."""
    if reference.startswith(_DOCKER_PREFIX):
        return image_record(reference.removeprefix(_DOCKER_PREFIX))
    if reference.startswith(_LOCAL_PREFIXES):
        return PackageRecord(
            id=f"{ECOSYSTEM}:{reference}",
            name=reference,
            version=None,
            ecosystem=ECOSYSTEM,
            source="local",
        )
    return action_record(reference)


def action_record(reference: str) -> PackageRecord:
    """Build a remote ``owner/repo[/path]@ref`` action node."""
    name, _, ref = reference.partition("@")
    version = optional_str(ref)
    pinned = version is not None and is_commit_sha(version)
    return PackageRecord(
        id=f"{ECOSYSTEM}:{name}@{version}" if version else f"{ECOSYSTEM}:{name}",
        name=name,
        version=version,
        ecosystem=ECOSYSTEM,
        pinned=pinned,
        tag=None if pinned else version,
        source=reference,
        purl=purl_for(ECOSYSTEM, name, version),
    )
