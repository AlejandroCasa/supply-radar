"""Cycle-safe transitive reachability tracing over the dependency graph.

Given ``roots`` and directed ``source depends on target`` edges, the tracer
explains *how* a vulnerable package is pulled in: a bounded, deterministic set
of shortest simple paths ``root -> direct -> ... -> vulnerable``, the shortest
path depth, and every root that can reach the package at all.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass

DEFAULT_MAX_PATHS = 5
# Upper bound on partial paths explored per target; keeps dense or adversarial
# graphs (many diamonds) linear in practice while staying deterministic.
MAX_EXPANSIONS = 20_000

Path = tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Reachability:
    """How a single node is reachable from the graph roots."""

    paths: tuple[Path, ...]
    shortest_depth: int | None
    exposed_roots: tuple[str, ...]


class ReachabilityGraph:
    """Adjacency index answering reachability questions for many targets."""

    def __init__(self, roots: Iterable[str], edges: Iterable[tuple[str, str]]):
        children: dict[str, set[str]] = {}
        parents: dict[str, set[str]] = {}
        for source, target in edges:
            children.setdefault(source, set()).add(target)
            parents.setdefault(target, set()).add(source)
        self.roots: tuple[str, ...] = tuple(sorted(set(roots)))
        self._children = {key: tuple(sorted(value)) for key, value in children.items()}
        self._parents = {key: tuple(sorted(value)) for key, value in parents.items()}

    def ancestors(self, target: str) -> frozenset[str]:
        """Return ``target`` plus every node that transitively depends on it."""
        seen = {target}
        queue = deque([target])
        while queue:
            for parent in self._parents.get(queue.popleft(), ()):
                if parent not in seen:
                    seen.add(parent)
                    queue.append(parent)
        return frozenset(seen)

    def trace(self, target: str, max_paths: int = DEFAULT_MAX_PATHS) -> Reachability:
        """Trace up to ``max_paths`` shortest simple root-to-``target`` paths."""
        relevant = self.ancestors(target)
        exposed = tuple(root for root in self.roots if root in relevant)
        paths = self._shortest_paths(exposed, target, relevant, max(max_paths, 0))
        ordered = tuple(sorted(paths, key=lambda path: (len(path), path)))
        depth = len(ordered[0]) - 1 if ordered else None
        return Reachability(paths=ordered, shortest_depth=depth, exposed_roots=exposed)

    def _shortest_paths(
        self,
        starts: tuple[str, ...],
        target: str,
        relevant: frozenset[str],
        limit: int,
    ) -> list[Path]:
        found: list[Path] = []
        queue: deque[Path] = deque((start,) for start in starts)
        budget = MAX_EXPANSIONS
        while queue and len(found) < limit and budget > 0:
            path = queue.popleft()
            budget -= 1
            if path[-1] == target:
                found.append(path)
                continue
            queue.extend(self._extensions(path, relevant))
        return found

    def _extensions(self, path: Path, relevant: frozenset[str]) -> list[Path]:
        return [
            (*path, child)
            for child in self._children.get(path[-1], ())
            if child in relevant and child not in path
        ]
