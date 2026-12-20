"""Offline SPDX license expression auditor.

Compound expressions are evaluated conservatively: ``AND`` takes the strictest
category of its operands, ``OR`` takes the most permissive *known* category
(the licensee may choose), and ``WITH`` exceptions inherit the base license.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Sequence

from supply_radar.schemas import (
    DependencyNode,
    LicenseBreakdown,
    LicenseCategory,
    SecurityFinding,
    Severity,
)
from supply_radar.secops.catalog import spdx_catalog, spdx_index

_TOKEN = re.compile(r"\(|\)|[^\s()]+")
_MAX_TOKENS = 128
_MAX_NESTING = 16
_STRICTNESS: dict[LicenseCategory, int] = {
    "permissive": 0,
    "weak_copyleft": 1,
    "unknown": 2,
    "copyleft": 3,
    "source_available": 4,
}
_POLICY: dict[LicenseCategory, tuple[Severity, str, str, str]] = {
    "copyleft": (
        "high",
        "strong_copyleft",
        "Strong copyleft license",
        "Obtain legal review; isolate or replace the component if the product is "
        "distributed or offered over a network (AGPL).",
    ),
    "source_available": (
        "high",
        "source_available",
        "Source-available license",
        "Review commercial usage restrictions with legal before shipping, or "
        "replace the component with an OSI-approved alternative.",
    ),
    "weak_copyleft": (
        "info",
        "weak_copyleft",
        "Weak copyleft license",
        "Keep the component dynamically linked and unmodified, or publish "
        "modifications to the licensed files.",
    ),
    "unknown": (
        "low",
        "unrecognized_license",
        "Unrecognized license",
        "Confirm the license with the publisher and record a valid SPDX "
        "identifier in the SBOM or lockfile metadata.",
    ),
}


class MalformedExpressionError(ValueError):
    """Raised for syntactically invalid SPDX license expressions."""


def classify_identifier(identifier: str) -> LicenseCategory:
    """Classify a single SPDX identifier (case-insensitive, ``+`` aware)."""
    index = spdx_index()
    key = identifier.strip().lower()
    entry = index.get(key)
    if entry is None and key.endswith("+"):
        base = key[:-1]
        entry = index.get(f"{base}-or-later") or index.get(base)
    return "unknown" if entry is None else entry.category


def strictest(categories: Iterable[LicenseCategory]) -> LicenseCategory:
    """Combine ``AND`` operands: every obligation applies."""
    return max(categories, key=_STRICTNESS.__getitem__)


def most_permissive(categories: Iterable[LicenseCategory]) -> LicenseCategory:
    """Combine ``OR`` operands: the licensee may pick any known option."""
    known = [category for category in categories if category != "unknown"]
    return min(known, key=_STRICTNESS.__getitem__) if known else "unknown"


class _ExpressionParser:
    """Recursive-descent parser for the SPDX license expression grammar."""

    def __init__(self, tokens: Sequence[str]) -> None:
        self._tokens = tokens
        self._position = 0
        self._depth = 0

    def parse(self) -> LicenseCategory:
        category = self._or_expression()
        if self._position != len(self._tokens):
            raise MalformedExpressionError("Unexpected trailing tokens.")
        return category

    def _peek(self) -> str | None:
        if self._position < len(self._tokens):
            return self._tokens[self._position]
        return None

    def _take(self) -> str:
        token = self._peek()
        if token is None:
            raise MalformedExpressionError("Unexpected end of expression.")
        self._position += 1
        return token

    def _keyword(self, word: str) -> bool:
        token = self._peek()
        if token is not None and token.upper() == word:
            self._position += 1
            return True
        return False

    def _or_expression(self) -> LicenseCategory:
        categories = [self._and_expression()]
        while self._keyword("OR"):
            categories.append(self._and_expression())
        return most_permissive(categories)

    def _and_expression(self) -> LicenseCategory:
        categories = [self._atom()]
        while self._keyword("AND"):
            categories.append(self._atom())
        return strictest(categories)

    def _atom(self) -> LicenseCategory:
        lexeme = self._take()
        if lexeme == "(":
            return self._group()
        if lexeme == ")" or lexeme.upper() in {"AND", "OR", "WITH"}:
            raise MalformedExpressionError(f"Unexpected token '{lexeme}'.")
        if self._keyword("WITH"):
            self._take()
        return classify_identifier(lexeme)

    def _group(self) -> LicenseCategory:
        self._depth += 1
        if self._depth > _MAX_NESTING:
            raise MalformedExpressionError("Expression nesting is too deep.")
        category = self._or_expression()
        if self._take() != ")":
            raise MalformedExpressionError("Unbalanced parentheses.")
        self._depth -= 1
        return category


def classify_license(expression: str | None) -> LicenseCategory:
    """Classify a (possibly compound) SPDX license expression."""
    if expression is None or not expression.strip():
        return "unknown"
    tokens = _TOKEN.findall(expression)
    if len(tokens) > _MAX_TOKENS:
        return "unknown"
    try:
        return _ExpressionParser(tokens).parse()
    except MalformedExpressionError:
        return "unknown"


def license_finding(
    node: DependencyNode, category: LicenseCategory
) -> SecurityFinding | None:
    """Build a license risk finding for ``node`` (``None`` when permissive)."""
    policy = _POLICY.get(category)
    if policy is None:
        return None
    severity, signal, label, remediation = policy
    declared = node.license or "none"
    if node.license is None:
        signal, label = "missing_license", "Missing license"
    return SecurityFinding(
        id=f"license_risk:{node.id}",
        category="license_risk",
        severity=severity,
        signal=signal,
        package=node.name,
        ecosystem=node.ecosystem,
        node_id=node.id,
        title=f"{label}: {node.name} ({declared})",
        evidence=(
            f"Declared license: {declared}.",
            f"Classified as '{category}' by SPDX catalog {spdx_catalog().version}.",
        ),
        remediation=remediation,
        license_category=category,
    )


def audit_licenses(
    nodes: Sequence[DependencyNode],
) -> tuple[list[SecurityFinding], LicenseBreakdown]:
    """Classify every node's license and summarize the category breakdown."""
    counts: Counter[LicenseCategory] = Counter()
    findings: list[SecurityFinding] = []
    for node in nodes:
        category = classify_license(node.license)
        counts[category] += 1
        finding = license_finding(node, category)
        if finding is not None:
            findings.append(finding)
    breakdown = LicenseBreakdown(
        catalog_version=spdx_catalog().version,
        total=len(nodes),
        permissive=counts["permissive"],
        weak_copyleft=counts["weak_copyleft"],
        copyleft=counts["copyleft"],
        source_available=counts["source_available"],
        unknown=counts["unknown"],
    )
    return findings, breakdown
