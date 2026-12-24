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
from supply_radar.secops.diff_gate import new_only_view
from supply_radar.secops.licenses import classify_license

SLOPSQUAT_CATEGORIES: frozenset[str] = frozenset({"ai_slopsquatting", "typosquatting"})
TTL_CATEGORIES: frozenset[str] = frozenset({"expired_suppression"})
NEW_RISK_SEVERITIES: frozenset[str] = frozenset({"critical", "high", "medium"})
NEW_RISK_EXCLUDED_CATEGORIES: frozenset[str] = TTL_CATEGORIES | {"license_risk"}
LICENSE_CATEGORIES: frozenset[str] = frozenset(get_args(LicenseCategory))


@dataclass(frozen=True, slots=True)
class GateConfig:
    """Configured CI gate thresholds; defaults disable every gate."""

    max_risk_score: int | None = None
    fail_on_slopsquat: bool = False
    deny_licenses: tuple[str, ...] = ()
    fail_on_new_only: bool = False
    enforce_suppression_ttl: bool = False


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


def check_risk_score(
    analysis: AnalyzeResponse, maximum: int, baseline_score: int | None = None
) -> GateCheck:
    """Fail when the blast-radius score exceeds ``maximum``.

    With a ``baseline_score`` (``--fail-on-new-only``) a score above
    ``maximum`` only fails when it also regressed above the baseline.
    """
    score = analysis.summary.blast_radius_score
    passed = score <= maximum or (
        baseline_score is not None and score <= baseline_score
    )
    threshold = f"<= {maximum}"
    message = f"Blast radius score {score} > {maximum}"
    if baseline_score is not None:
        threshold += f" or <= baseline {baseline_score}"
        message += f" and regressed above baseline {baseline_score}"
    violations = () if passed else (message,)
    return GateCheck(
        name="max_risk_score",
        passed=passed,
        threshold=threshold,
        observed=str(score),
        violations=violations,
    )


def _new_risk_violations(analysis: AnalyzeResponse) -> tuple[str, ...]:
    vulns = (
        f"{v.advisory_id} in {v.package_name}@{v.installed_version or 'unknown'}"
        for v in analysis.vulnerabilities
    )
    findings = (
        f"{f.package} ({f.category}/{f.signal}, {f.severity})"
        for f in analysis.findings
        if f.severity in NEW_RISK_SEVERITIES
        and f.category not in NEW_RISK_EXCLUDED_CATEGORIES
    )
    return (*vulns, *findings)


def check_new_risk(analysis: AnalyzeResponse) -> GateCheck:
    """Fail on any new unsuppressed CVE or medium+ finding (``new_only`` mode).

    License policy stays with ``--deny-licenses`` and TTLs with the
    ``expired_suppressions`` gate, so neither is double-counted here.
    """
    violations = _new_risk_violations(analysis)
    return GateCheck(
        name="new_risk",
        passed=not violations,
        threshold="0 new unsuppressed CVEs / medium+ findings vs baseline",
        observed=str(len(violations)),
        violations=violations,
    )


def check_expired_suppressions(analysis: AnalyzeResponse) -> GateCheck:
    """Fail closed on every suppression whose ``expires`` TTL has elapsed."""
    expired = [f for f in analysis.findings if f.category in TTL_CATEGORIES]
    return GateCheck(
        name="expired_suppressions",
        passed=not expired,
        threshold="0 expired suppressions",
        observed=str(len(expired)),
        violations=tuple(f.title for f in expired),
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


def _configured_checks(
    analysis: AnalyzeResponse, config: GateConfig, baseline_score: int | None
) -> list[GateCheck]:
    checks: list[GateCheck] = []
    if config.max_risk_score is not None:
        checks.append(check_risk_score(analysis, config.max_risk_score, baseline_score))
    if config.fail_on_slopsquat:
        checks.append(check_slopsquat(analysis))
    if config.deny_licenses:
        checks.append(check_licenses(analysis, config.deny_licenses))
    if baseline_score is not None:
        checks.append(check_new_risk(analysis))
    if config.enforce_suppression_ttl:
        checks.append(check_expired_suppressions(analysis))
    return checks


def evaluate_gates(
    analysis: AnalyzeResponse,
    config: GateConfig,
    baseline: AnalyzeResponse | None = None,
) -> GateReport:
    """Evaluate every configured gate in a stable order.

    ``analysis`` should already exclude suppressed risk. With
    ``config.fail_on_new_only`` and a ``baseline`` every gate only sees risk
    absent from the baseline, and the ``new_risk`` gate is added.
    """
    excluded = 0
    baseline_score: int | None = None
    if config.fail_on_new_only and baseline is not None:
        view = new_only_view(analysis, baseline)
        analysis, baseline_score, excluded = (
            view.analysis,
            view.baseline_score,
            view.excluded,
        )
    checks = _configured_checks(analysis, config, baseline_score)
    passed = all(check.passed for check in checks)
    return GateReport(
        verdict="pass" if passed else "fail",
        passed=passed,
        checks=tuple(checks),
        mode="full" if baseline_score is None else "new_only",
        baseline_excluded=excluded,
    )
