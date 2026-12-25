"""Length-bucketed SymSpell (symmetric-delete) index for near-miss name lookups.

The slopsquatting detector needs, for every untrusted package name, the
closest trusted name within a length-scaled Damerau-Levenshtein budget
(``<= 2``). A brute-force scan costs ``O(N x M)`` distance computations; this
index answers the same question with a handful of dictionary lookups and only
verifies the few true near neighbours with the exact distance.

Exactness argument: if ``dl(q, t) = d`` (unrestricted Damerau-Levenshtein),
then ``q`` and ``t`` share a common string reachable by at most ``d`` deletions
from *each* side. Insertions/deletions cost one deletion on one side,
substitutions one deletion per side, and a transposition with ``i``/``j``
intervening edits costs ``1 + i`` deletions on one side and ``1 + j`` on the
other, both ``<= 1 + i + j``. The common string therefore has a length
``m >= max(len(q), len(t)) - d``, which bounds the lookups per length bucket.
Every candidate is then re-scored with the exact distance, so results are
identical to the brute-force scan (see the parity tests).
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from itertools import combinations
from types import MappingProxyType

DistanceBudget = Callable[[int], int]
Match = tuple[int, str]
# (bucket variant keyset, bucket table, query deletion depth)
Probe = tuple[frozenset[str], Mapping[str, tuple[str, ...]], int]

MAX_INDEX_DISTANCE = 2


def damerau_levenshtein(source: str, target: str) -> int:
    """Return the unrestricted (true) Damerau-Levenshtein distance.

    Implements the Lowrance-Wagner algorithm: insertions, deletions,
    substitutions, and adjacent transpositions each cost 1, and unlike the
    restricted "optimal string alignment" variant a transposed pair may be
    edited again (``"ca" -> "abc"`` is 2, not 3).
    """
    if source == target:
        return 0
    if not source or not target:
        return len(source) + len(target)
    infinity = len(source) + len(target)
    width = len(target) + 2
    matrix: list[list[int]] = [
        [infinity] * width,
        [infinity, *range(len(target) + 1)],
    ]
    matrix.extend(
        [infinity, row] + [0] * len(target) for row in range(1, len(source) + 1)
    )
    last_row: dict[str, int] = {}
    for row in range(1, len(source) + 1):
        _fill_row(source, target, matrix, row, last_row)
        last_row[source[row - 1]] = row
    return matrix[-1][-1]


def _fill_row(
    source: str,
    target: str,
    matrix: list[list[int]],
    row: int,
    last_row: dict[str, int],
) -> None:
    last_match_col = 0
    for col in range(1, len(target) + 1):
        prev_row = last_row.get(target[col - 1], 0)
        prev_col = last_match_col
        cost = 1
        if source[row - 1] == target[col - 1]:
            cost = 0
            last_match_col = col
        matrix[row + 1][col + 1] = min(
            matrix[row][col] + cost,
            matrix[row + 1][col] + 1,
            matrix[row][col + 1] + 1,
            matrix[prev_row][prev_col] + (row - prev_row) + (col - prev_col) - 1,
        )


def common_prefix_length(left: str, right: str) -> int:
    """Length of the shared prefix (binary search over C-level slice compares)."""
    low, high = 0, min(len(left), len(right))
    while low < high:
        middle = (low + high + 1) // 2
        if left[:middle] == right[:middle]:
            low = middle
        else:
            high = middle - 1
    return low


def within_one_edit(source: str, target: str) -> bool:
    """Whether one insertion, deletion, substitution, or adjacent swap suffices.

    Distance 1 means exactly one edit, so this is an exact ``distance <= 1``
    test computed with slice comparisons instead of a DP matrix.
    """
    short, long = sorted((source, target), key=len)
    if len(long) - len(short) > 1:
        return False
    index = common_prefix_length(short, long)
    if len(short) != len(long):
        return short[index:] == long[index + 1 :]
    if short[index + 1 :] == long[index + 1 :]:
        return True
    swapped = short[index + 1 : index + 2] + short[index : index + 1]
    return (
        swapped == long[index : index + 2] and short[index + 2 :] == long[index + 2 :]
    )


def bounded_damerau_levenshtein(source: str, target: str, limit: int) -> int:
    """Exact unrestricted distance when it is ``<= limit``, else ``limit + 1``.

    Banded Lowrance-Wagner: a prefix cell ``(i, j)`` is at least ``|i - j|``,
    so cells outside the ``|i - j| <= limit`` band (and any transposition
    predecessor outside it) can only produce values above ``limit``. Rows are
    abandoned once their band minimum exceeds ``limit`` (row minima never
    decrease), which keeps verification ``O(limit x len)``.
    """
    if abs(len(source) - len(target)) > limit:
        return limit + 1
    if source == target or not source or not target:
        return damerau_levenshtein(source, target)
    if within_one_edit(source, target):
        return 1
    if limit <= 1:
        return limit + 1
    infinity = len(source) + len(target)
    matrix: list[list[int]] = [
        [infinity] * (len(target) + 2),
        [infinity, *range(len(target) + 1)],
    ]
    matrix.extend(
        [infinity, row] + [infinity] * len(target) for row in range(1, len(source) + 1)
    )
    last_row: dict[str, int] = {}
    for row in range(1, len(source) + 1):
        if _fill_band(source, target, matrix, row, last_row, limit) > limit:
            return limit + 1
        last_row[source[row - 1]] = row
    return min(matrix[-1][-1], limit + 1)


def _fill_band(
    source: str,
    target: str,
    matrix: list[list[int]],
    row: int,
    last_row: dict[str, int],
    limit: int,
) -> int:
    char = source[row - 1]
    current, above = matrix[row + 1], matrix[row]
    lowest = row
    last_match_col = 0
    for col in range(max(1, row - limit), min(len(target), row + limit) + 1):
        prev_row = last_row.get(target[col - 1], 0)
        prev_col = last_match_col
        cost = 1
        if char == target[col - 1]:
            cost = 0
            last_match_col = col
        value = min(
            above[col] + cost,
            current[col] + 1,
            above[col + 1] + 1,
            matrix[prev_row][prev_col] + (row - prev_row) + (col - prev_col) - 1,
        )
        current[col + 1] = value
        lowest = min(lowest, value)
    return lowest


def deletions_at(word: str, count: int) -> frozenset[str]:
    """Strings reachable by deleting exactly ``count`` characters of ``word``.

    Depths ``0..2`` (all the index needs) are generated directly from index
    positions; deeper levels fall back to :func:`deletion_levels`. Empty when
    ``count`` exceeds the word length.
    """
    if count > len(word):
        return frozenset()
    if count == 0:
        return frozenset({word})
    if count == 1:
        return frozenset({word[:i] + word[i + 1 :] for i in range(len(word))})
    if count == 2:
        return frozenset(
            {
                word[:i] + word[i + 1 : j] + word[j + 1 :]
                for i, j in combinations(range(len(word)), 2)
            }
        )
    return deletion_levels(word, count)[count]


def deletion_levels(word: str, depth: int) -> tuple[frozenset[str], ...]:
    """Return the strings reachable by exactly ``0..depth`` deletions.

    ``levels[k]`` holds every distinct string of length ``len(word) - k``
    obtained by deleting ``k`` characters from ``word``.
    """
    depth = min(depth, len(word))
    levels = [deletions_at(word, k) for k in range(min(depth, 2) + 1)]
    for _ in range(depth - len(levels) + 1):
        frontier = levels[-1]
        levels.append(
            frozenset({w[:i] + w[i + 1 :] for w in frontier for i in range(len(w))})
        )
    return tuple(levels)


def deletion_variants(word: str, depth: int) -> frozenset[str]:
    """Return ``word`` plus every string reachable by up to ``depth`` deletions."""
    return frozenset().union(*deletion_levels(word, depth))


@dataclass(frozen=True, slots=True)
class SymSpellIndex:
    """Immutable symmetric-delete index partitioned by trusted-name length.

    ``buckets[length][variant]`` lists (sorted) the trusted names of exactly
    ``length`` characters that reach ``variant`` within their own distance
    budget; ``keysets[length]`` freezes that bucket's variants for C-level set
    intersection, and ``budgets[length]`` caches the (clamped) budget.
    ``plans[(query_length, bound)]`` precomputes which buckets to probe, and
    at which query deletion depth, for each lower bound.
    """

    buckets: Mapping[int, Mapping[str, tuple[str, ...]]]
    keysets: Mapping[int, frozenset[str]]
    budgets: Mapping[int, int]
    size: int
    plans: Mapping[tuple[int, int], tuple[Probe, ...]] = MappingProxyType({})

    @classmethod
    def build(cls, names: Iterable[str], budget: DistanceBudget) -> SymSpellIndex:
        """Index ``names``; ``budget(len(name))`` caps each name's distance."""
        unique = sorted(set(names))
        raw: defaultdict[int, defaultdict[str, list[str]]] = defaultdict(
            lambda: defaultdict(list)
        )
        for name in unique:
            for variant in deletion_variants(name, clamp_budget(budget(len(name)))):
                raw[len(name)][variant].append(name)
        buckets = {
            length: MappingProxyType({k: tuple(v) for k, v in table.items()})
            for length, table in sorted(raw.items())
        }
        index = cls(
            buckets=MappingProxyType(buckets),
            keysets=MappingProxyType({n: frozenset(t) for n, t in buckets.items()}),
            budgets=MappingProxyType({n: clamp_budget(budget(n)) for n in buckets}),
            size=len(unique),
        )
        return replace(index, plans=MappingProxyType(index.probe_plans()))

    def probe_plans(self) -> dict[tuple[int, int], tuple[Probe, ...]]:
        """Precompute ``(query_length, bound) -> probes`` for every query length.

        For a bucket of ``length`` the only shared-variant length giving lower
        bound ``b`` is ``max(query_length, length) - b``, i.e. the query loses
        ``query_length - max(query_length, length) + b`` characters.
        """
        longest = max(self.buckets, default=0) + MAX_INDEX_DISTANCE
        plans: dict[tuple[int, int], tuple[Probe, ...]] = {}
        for size in range(longest + 1):
            for bound in range(MAX_INDEX_DISTANCE + 1):
                plans[(size, bound)] = tuple(self.probes_for(size, bound))
        return plans

    def probes_for(self, size: int, bound: int) -> list[Probe]:
        """Buckets reachable from a ``size``-character query at ``bound``."""
        probes: list[Probe] = []
        for length in candidate_lengths(size):
            budget = self.budgets.get(length, -1)
            if abs(size - length) <= bound <= budget:
                deletions = size - (max(size, length) - bound)
                probes.append((self.keysets[length], self.buckets[length], deletions))
        return probes

    def closest(self, query: str) -> Match | None:
        """Return the smallest ``(distance, name)`` within that name's budget.

        A name sharing a variant ``k`` deletions from ``query`` and ``j`` from
        itself has ``distance >= max(k, j)``. Candidates are therefore
        verified by increasing lower bound ``b`` (then by name), and the search
        stops once the best distance is ``<= b``: every remaining candidate is
        bounded below by ``b + 1``, so the result is unchanged while exact and
        single-edit hits never materialize the depth-2 deletion set.
        """
        levels = _LazyLevels(query)
        seen: set[str] = set()
        best: Match | None = None
        for bound in range(MAX_INDEX_DISTANCE + 1):
            for name in self.candidates_at(levels, bound, seen):
                if best is not None and (bound, name) > best:
                    break
                best = better_match(best, query, name, self.budgets[len(name)])
            if best is not None and best[0] <= bound:
                break
        return best

    def candidates_at(
        self, levels: _LazyLevels, bound: int, seen: set[str]
    ) -> list[str]:
        """Unseen names whose tightest distance lower bound is exactly ``bound``."""
        found: set[str] = set()
        for keyset, table, deletions in self.plans.get((len(levels.word), bound), ()):
            for variant in keyset & levels.at(deletions):
                found.update(table[variant])
        fresh = sorted(found - seen)
        seen.update(fresh)
        return fresh


class _LazyLevels:
    """Per-query deletion levels, materialized only when first needed."""

    __slots__ = ("_levels", "word")

    def __init__(self, word: str) -> None:
        self.word = word
        self._levels: dict[int, frozenset[str]] = {}

    def at(self, deletions: int) -> frozenset[str]:
        """Strings reachable from ``word`` by exactly ``deletions`` deletions.

        Empty when ``deletions`` exceeds the word length (nothing is reachable).
        """
        level = self._levels.get(deletions)
        if level is None:
            level = deletions_at(self.word, deletions)
            self._levels[deletions] = level
        return level


def clamp_budget(budget: int) -> int:
    """Clamp a per-name distance budget to ``0..MAX_INDEX_DISTANCE``."""
    return max(0, min(budget, MAX_INDEX_DISTANCE))


def candidate_lengths(length: int) -> range:
    """Trusted-name lengths that can lie within the maximum distance."""
    return range(max(length - MAX_INDEX_DISTANCE, 0), length + MAX_INDEX_DISTANCE + 1)


def better_match(
    best: Match | None, query: str, candidate: str, budget: int
) -> Match | None:
    """Return the smaller of ``best`` and ``candidate`` when within ``budget``."""
    distance = bounded_damerau_levenshtein(query, candidate, budget)
    return _smaller(best, distance, candidate, budget)


def _smaller(best: Match | None, distance: int, name: str, budget: int) -> Match | None:
    if distance > budget:
        return best
    match = (distance, name)
    return match if best is None or match < best else best


def brute_force_closest(
    query: str, names: Iterable[str], budget: DistanceBudget
) -> Match | None:
    """Reference ``O(N)`` full-matrix scan the index must match (parity oracle)."""
    best: Match | None = None
    for name in sorted(set(names)):
        distance = damerau_levenshtein(query, name)
        best = _smaller(best, distance, name, clamp_budget(budget(len(name))))
    return best
