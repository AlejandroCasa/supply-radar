"""Deterministic offline CI gate evaluation for ``supply-radar check``.

Gates are opt-in: an empty :class:`GateConfig` always passes. License deny terms
match either an exact :data:`LicenseCategory` (``copyleft``, ``unknown``, ...;
hyphens are accepted for underscores) or, otherwise, a case-insensitive
substring of the node's declared SPDX expression (``GPL-3.0``, ``AGPL``, ...).
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import get_args

from supply_radar.schemas import (
    AnalyzeResponse,
    DependencyNode,
    GateCheck,
    GateReport,
    LicenseCategory,
    SecurityFinding,
)
from supply_radar.secops.licenses import classify_license

SLOPSQUAT_CATEGORIES: frozenset[str] = frozenset({"ai_slopsquatting", "typosquatting"})
LICENSE_CATEGORIES: frozenset[str] = frozenset(get_args(LicenseCategory))


@dataclass(frozen=True, slots=True)
class GateConfig:
    """Configured CI gate thresholds; defaults disable every gate."""

    max_risk_score: int | None = None
    fail_on_slopsquat: bool = False
    deny_licenses: tuple[str, ...] = ()


def parse_deny_licenses(values: Iterable[str]) -> tuple[str, ...]:
    """Split comma-separated/repeated deny terms, dropping blanks and duplicates."""
    terms = (term.strip() for value in values for term in value.split(","))
    return tuple(dict.fromkeys(term for term in terms if term))


def _category_term(term: str) -> str | None:
    key = term.strip().lower().replace("-", "_")
    return key if key in LICENSE_CATEGORIES else None


def license_term_matches(
    license_expression: str | None, category: LicenseCategory, term: str
) -> bool:
    """Return whether ``term`` denies a node with this license and category."""
    category_term = _category_term(term)
    if category_term is not None:
        return category == category_term
    if license_expression is None:
        return False
    return term.strip().lower() in license_expression.lower()


def _non_root_nodes(analysis: AnalyzeResponse) -> list[DependencyNode]:
    roots = frozenset(analysis.roots)
    return [n for n in analysis.nodes if n.id not in roots and n.depth > 0]


def _node_label(node: DependencyNode) -> str:
    return node.name if node.version is None else f"{node.name}@{node.version}"


def _license_violation(node: DependencyNode, terms: tuple[str, ...]) -> str | None:
    category = classify_license(node.license)
    for term in terms:
        if license_term_matches(node.license, category, term):
            declared = node.license or "none"
            return f"{_node_label(node)} ({declared}; {category}) matches '{term}'"
    return None


def check_risk_score(analysis: AnalyzeResponse, maximum: int) -> GateCheck:
    """Fail when the blast-radius score exceeds ``maximum``."""
    score = analysis.summary.blast_radius_score
    passed = score <= maximum
    violations = () if passed else (f"Blast radius score {score} > {maximum}",)
    return GateCheck(
        name="max_risk_score",
        passed=passed,
        threshold=f"<= {maximum}",
        observed=str(score),
        violations=violations,
    )


def _slopsquat_violation(finding: SecurityFinding) -> str:
    imitates = (
        f", imitates {finding.matched_package}" if finding.matched_package else ""
    )
    return f"{finding.package} ({finding.category}{imitates})"


def check_slopsquat(analysis: AnalyzeResponse) -> GateCheck:
    """Fail on any AI slopsquatting or typosquatting finding."""
    hits = [f for f in analysis.findings if f.category in SLOPSQUAT_CATEGORIES]
    return GateCheck(
        name="fail_on_slopsquat",
        passed=not hits,
        threshold="0 slopsquatting/typosquatting findings",
        observed=str(len(hits)),
        violations=tuple(_slopsquat_violation(f) for f in hits),
    )


def check_licenses(analysis: AnalyzeResponse, terms: tuple[str, ...]) -> GateCheck:
    """Fail when any non-root node matches a denied license term or category."""
    candidates = (_license_violation(n, terms) for n in _non_root_nodes(analysis))
    violations = tuple(item for item in candidates if item is not None)
    return GateCheck(
        name="deny_licenses",
        passed=not violations,
        threshold=f"deny: {', '.join(terms)}",
        observed=f"{len(violations)} denied",
        violations=violations,
    )


def evaluate_gates(analysis: AnalyzeResponse, config: GateConfig) -> GateReport:
    """Evaluate every configured gate in a stable order."""
    checks: list[GateCheck] = []
    if config.max_risk_score is not None:
        checks.append(check_risk_score(analysis, config.max_risk_score))
    if config.fail_on_slopsquat:
        checks.append(check_slopsquat(analysis))
    if config.deny_licenses:
        checks.append(check_licenses(analysis, config.deny_licenses))
    passed = all(check.passed for check in checks)
    return GateReport(
        verdict="pass" if passed else "fail", passed=passed, checks=tuple(checks)
    )
