"""Cycle-safe transitive dependency graph and blast-radius engine."""

from __future__ import annotations

from collections import Counter, deque
from collections.abc import Sequence
from dataclasses import dataclass

from supply_radar.engine.models import ParsedGraph
from supply_radar.engine.purl import canonical_purl
from supply_radar.schemas import (
    AnalyzeResponse,
    CriticalHub,
    DependencyEdge,
    DependencyNode,
    GraphSummary,
)

_MAX_HUBS = 5
_DEPTH_SATURATION = 8
_WEIGHT_TRANSITIVE = 35.0
_WEIGHT_DEPTH = 20.0
_WEIGHT_HUB = 25.0
_WEIGHT_UNPINNED = 20.0


@dataclass(frozen=True, slots=True)
class _Topology:
    children: dict[str, list[str]]
    parents: dict[str, list[str]]
    edges: tuple[tuple[str, str], ...]


def analyze_graph(parsed: ParsedGraph, filename: str | None = None) -> AnalyzeResponse:
    """Compute per-node and graph-level blast-radius metrics for ``parsed``."""
    topology = _build_topology(parsed)
    roots, depths = resolve_depths(parsed.roots, topology.children, topology.parents)
    order = sorted(depths, key=lambda node: (depths[node], node))
    reach = ancestor_counts(order, topology.parents)
    nodes = tuple(
        _build_node(parsed, topology, node_id, depths[node_id], reach[node_id])
        for node_id in order
    )
    return AnalyzeResponse(
        input_format=parsed.input_format,
        filename=filename,
        roots=tuple(roots),
        nodes=nodes,
        edges=tuple(DependencyEdge(source=s, target=t) for s, t in topology.edges),
        summary=summarize(nodes, len(topology.edges)),
        warnings=tuple(parsed.warnings),
    )


def _valid_edges(parsed: ParsedGraph) -> tuple[tuple[str, str], ...]:
    known = parsed.packages
    valid = [edge for edge in parsed.edges if edge[0] in known and edge[1] in known]
    return tuple(sorted(edge for edge in valid if edge[0] != edge[1]))


def _build_topology(parsed: ParsedGraph) -> _Topology:
    children: dict[str, list[str]] = {node: [] for node in sorted(parsed.packages)}
    parents: dict[str, list[str]] = {node: [] for node in children}
    edges = _valid_edges(parsed)
    for source, target in edges:
        children[source].append(target)
        parents[target].append(source)
    return _Topology(children=children, parents=parents, edges=edges)


def _seed(sources: list[str], depths: dict[str, int]) -> deque[str]:
    fresh = [source for source in sources if source not in depths]
    depths.update(dict.fromkeys(fresh, 0))
    return deque(dict.fromkeys(fresh))


def _bfs(
    sources: list[str], children: dict[str, list[str]], depths: dict[str, int]
) -> None:
    queue = _seed(sources, depths)
    while queue:
        node = queue.popleft()
        for child in children[node]:
            if child not in depths:
                depths[child] = depths[node] + 1
                queue.append(child)


def _unvisited(depths: dict[str, int], parents: dict[str, list[str]]) -> list[str]:
    """Unreached nodes, entry points (no parents) first, then by id."""
    pending = [node for node in parents if node not in depths]
    return sorted(pending, key=lambda node: (bool(parents[node]), node))


def resolve_depths(
    explicit_roots: list[str],
    children: dict[str, list[str]],
    parents: dict[str, list[str]],
) -> tuple[list[str], dict[str, int]]:
    """Assign shortest-path depths from roots, promoting unreachable nodes.

    Nodes unreachable from the explicit roots become additional roots:
    entry points (no parents) first, then the lexicographically smallest
    member of any remaining pure cycle. Every node is visited exactly once.
    """
    roots = [root for root in dict.fromkeys(explicit_roots) if root in children]
    depths: dict[str, int] = {}
    _bfs(roots, children, depths)
    for node in _unvisited(depths, parents):
        if node not in depths:
            roots.append(node)
            _bfs([node], children, depths)
    return roots, depths


def _merged_ancestors(
    node: str, ancestors: dict[str, int], bit: dict[str, int], parents: list[str]
) -> int:
    merged = ancestors[node]
    for parent in parents:
        merged |= ancestors[parent] | bit[parent]
    return merged


def ancestor_counts(order: list[str], parents: dict[str, list[str]]) -> dict[str, int]:
    """Count distinct transitive dependents of every node (cycle-safe fixpoint).

    Ancestor sets are stored as integer bitsets and propagated until stable;
    the computation is monotone, so it terminates even on cyclic graphs.
    """
    bit = {node: 1 << index for index, node in enumerate(order)}
    ancestors = dict.fromkeys(order, 0)
    changed = True
    while changed:
        changed = False
        for node in order:
            merged = _merged_ancestors(node, ancestors, bit, parents[node])
            changed = changed or merged != ancestors[node]
            ancestors[node] = merged
    return {node: (mask & ~bit[node]).bit_count() for node, mask in ancestors.items()}


def _build_node(
    parsed: ParsedGraph, topology: _Topology, node_id: str, depth: int, reach: int
) -> DependencyNode:
    record = parsed.packages[node_id]
    return DependencyNode(
        id=node_id,
        name=record.name,
        version=record.version,
        ecosystem=record.ecosystem,
        depth=depth,
        direct=depth == 1,
        fan_in=len(topology.parents[node_id]),
        fan_out=len(topology.children[node_id]),
        transitive_reach=reach,
        license=record.license,
        pinned=record.pinned,
        tag=record.tag,
        purl=canonical_purl(record.ecosystem, record.name, record.version, record.purl),
        source=record.source,
        scope=record.scope,
        dependency_scope=record.classified_scope(parsed.input_format),
        has_integrity=record.has_integrity,
        direct_url=record.direct_url,
        sdist_only=record.sdist_only,
        install_scripts=record.install_scripts,
        artifacts=record.artifacts,
    )


def critical_hubs(nodes: tuple[DependencyNode, ...]) -> tuple[CriticalHub, ...]:
    """Return the most connected non-root nodes, ranked deterministically."""
    candidates = [n for n in nodes if n.depth > 0 and n.fan_in + n.fan_out >= 2]
    candidates.sort(key=lambda n: (-(n.fan_in + n.fan_out), -n.transitive_reach, n.id))
    return tuple(
        CriticalHub(
            id=n.id,
            name=n.name,
            fan_in=n.fan_in,
            fan_out=n.fan_out,
            transitive_reach=n.transitive_reach,
        )
        for n in candidates[:_MAX_HUBS]
    )


def _ratio(matches: int, total: int) -> float:
    return matches / total if total else 0.0


def blast_radius_score(nodes: tuple[DependencyNode, ...], max_depth: int) -> int:
    """Deterministic 0-100 score blending depth, hubs, and mutability."""
    dependencies = [n for n in nodes if n.depth > 0]
    total = len(dependencies)
    raw = (
        _WEIGHT_TRANSITIVE * _ratio(_count_transitive(dependencies), total)
        + _WEIGHT_DEPTH * min(max_depth, _DEPTH_SATURATION) / _DEPTH_SATURATION
        + _WEIGHT_HUB * _ratio(_max_reach(dependencies), len(nodes) - 1)
        + _WEIGHT_UNPINNED * _ratio(_count_unpinned(dependencies), total)
    )
    return max(0, min(100, round(raw)))


def _count_transitive(nodes: Sequence[DependencyNode]) -> int:
    return sum(n.depth >= 2 for n in nodes)


def _count_unpinned(nodes: Sequence[DependencyNode]) -> int:
    return sum(not n.pinned for n in nodes if n.depth > 0)


def _max_reach(nodes: Sequence[DependencyNode]) -> int:
    return max((n.transitive_reach for n in nodes), default=0)


def summarize(nodes: tuple[DependencyNode, ...], edge_count: int) -> GraphSummary:
    """Aggregate graph-level metrics from analyzed nodes."""
    depth_buckets = Counter(min(n.depth, 2) for n in nodes)
    max_depth = max((n.depth for n in nodes), default=0)
    return GraphSummary(
        total_nodes=len(nodes),
        total_edges=edge_count,
        root_count=depth_buckets[0],
        direct_count=depth_buckets[1],
        transitive_count=depth_buckets[2],
        max_depth=max_depth,
        unpinned_count=_count_unpinned(nodes),
        critical_hubs=critical_hubs(nodes),
        blast_radius_score=blast_radius_score(nodes, max_depth),
    )
