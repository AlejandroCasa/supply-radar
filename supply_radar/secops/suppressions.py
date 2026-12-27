"""Traceable, TTL-bound risk suppressions for ``supply-radar check``.

Two offline sources are supported and normalized into
:class:`~supply_radar.secops.suppression_rules.SuppressionRule` values:

``.supply-radar-ignore.yaml``
    A list of entries (top-level list or under a ``suppressions`` key)::

        suppressions:
          - id: SR-001                     # optional; defaults to <file>#<index>
            vulnerability: GHSA-xxxx-xxxx  # advisory id or alias (CVE-...)
            # ... or: finding: <finding id> and/or category: <finding category>
            package: jinja2                # optional narrowing selectors
            ecosystem: pypi
            version: 3.1.2
            justification: Template rendering never takes user input.
            expires: 2027-03-31            # mandatory ISO-8601 date/datetime

OpenVEX v0.2.0 JSON
    ``not_affected`` / ``fixed`` statements (see :mod:`.openvex`).

Semantics are fail-closed: malformed entries, unknown keys, a missing
``justification`` or a missing/malformed ``expires`` raise
:class:`SuppressionError`. Active rules mark matching CVEs, findings, and
license-gate packages as suppressed (with full traceability) so they no longer
fail CI gates. Expired rules suppress nothing and each emits an
``expired_suppression`` finding that fails the ``expired_suppressions`` gate.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path

import yaml

from supply_radar.engine.purl import PackageIdentity, node_identity
from supply_radar.schemas import (
    AnalyzeResponse,
    AppliedSuppression,
    DependencyNode,
    ExpiredSuppression,
    SecurityFinding,
    SuppressionReport,
    SuppressionTarget,
    VulnerabilityFinding,
)
from supply_radar.secops.audit import sort_findings
from supply_radar.secops.openvex import is_openvex, parse_openvex
from supply_radar.secops.suppression_rules import (
    SUPPRESSIBLE_CATEGORIES,
    ProductMatcher,
    SuppressionError,
    SuppressionRule,
    normalize_as_of,
    optional_text,
    parse_expires,
    require_text,
)

__all__ = [
    "DEFAULT_IGNORE_FILE",
    "SuppressionError",
    "SuppressionOutcome",
    "SuppressionRule",
    "apply_suppressions",
    "load_suppression_file",
    "load_suppressions",
    "parse_ignore_document",
]

DEFAULT_IGNORE_FILE = ".supply-radar-ignore.yaml"
MAX_SUPPRESSION_BYTES = 2 * 1024 * 1024
IGNORE_KEYS = frozenset(
    {
        "id",
        "vulnerability",
        "finding",
        "category",
        "package",
        "ecosystem",
        "version",
        "justification",
        "expires",
    }
)


# --------------------------------------------------------------------------- #
# .supply-radar-ignore.yaml
# --------------------------------------------------------------------------- #


def _entries(document: object, origin: str) -> list[object]:
    if isinstance(document, Mapping):
        document = document.get("suppressions")
    if not isinstance(document, list):
        raise SuppressionError(
            f"{origin}: expected a list of suppressions (or a 'suppressions' key)"
        )
    return document


def _check_keys(entry: Mapping[str, object], where: str) -> None:
    unknown = sorted(str(key) for key in entry.keys() - IGNORE_KEYS)
    if unknown:
        raise SuppressionError(f"{where}: unknown key(s) {', '.join(unknown)}")


def _category(entry: Mapping[str, object], where: str) -> str | None:
    category = optional_text(entry.get("category"), "category", where)
    if category is not None and category not in SUPPRESSIBLE_CATEGORIES:
        raise SuppressionError(f"{where}: category {category!r} cannot be suppressed")
    return category


def _scalar_text(value: object, field: str, where: str) -> str | None:
    if isinstance(value, int | float) and not isinstance(value, bool):
        return str(value)
    return optional_text(value, field, where)


def _entry_products(
    entry: Mapping[str, object], where: str
) -> tuple[ProductMatcher, ...]:
    package = optional_text(entry.get("package"), "package", where)
    ecosystem = optional_text(entry.get("ecosystem"), "ecosystem", where)
    version = _scalar_text(entry.get("version"), "version", where)
    if package is None:
        if ecosystem is not None or version is not None:
            raise SuppressionError(f"{where}: 'ecosystem'/'version' need 'package'")
        return ()
    return (ProductMatcher.create(package, ecosystem, version),)


def _selectors(
    entry: Mapping[str, object], where: str
) -> tuple[tuple[str, ...], str | None, str | None]:
    vulnerability = optional_text(entry.get("vulnerability"), "vulnerability", where)
    finding = optional_text(entry.get("finding"), "finding", where)
    category = _category(entry, where)
    if vulnerability is not None and (finding or category):
        raise SuppressionError(
            f"{where}: 'vulnerability' cannot be combined with 'finding'/'category'"
        )
    if vulnerability is None and finding is None and category is None:
        raise SuppressionError(
            f"{where}: needs a 'vulnerability', 'finding', or 'category' selector"
        )
    return (() if vulnerability is None else (vulnerability,)), finding, category


def parse_ignore_entry(entry: object, index: int, origin: str) -> SuppressionRule:
    """Normalize one ``.supply-radar-ignore.yaml`` entry (fail-closed)."""
    where = f"{origin}: suppression #{index}"
    if not isinstance(entry, Mapping):
        raise SuppressionError(f"{where}: must be a mapping")
    _check_keys(entry, where)
    vulnerabilities, finding, category = _selectors(entry, where)
    rule_id = _scalar_text(entry.get("id"), "id", where) or f"{origin}#{index}"
    return SuppressionRule(
        rule_id=rule_id,
        source="ignore_file",
        origin=origin,
        justification=require_text(entry.get("justification"), "justification", where),
        expires=parse_expires(entry.get("expires"), where),
        vulnerabilities=vulnerabilities,
        finding=finding,
        category=category,
        products=_entry_products(entry, where),
    )


def parse_ignore_document(document: object, origin: str) -> tuple[SuppressionRule, ...]:
    """Parse a decoded ``.supply-radar-ignore.yaml`` document (fail-closed)."""
    entries = _entries(document, origin)
    return tuple(
        parse_ignore_entry(entry, index, origin) for index, entry in enumerate(entries)
    )


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #


def _read(path: Path) -> str:
    try:
        if not path.is_file():
            raise SuppressionError(f"suppression file not found: {path}")
        if path.stat().st_size > MAX_SUPPRESSION_BYTES:
            raise SuppressionError(f"{path}: exceeds {MAX_SUPPRESSION_BYTES} bytes")
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise SuppressionError(f"cannot read {path}: {exc}") from exc


def _decode(text: str, path: Path) -> object:
    try:
        if path.suffix.lower() == ".json":
            return json.loads(text)
        return yaml.safe_load(text)
    except (ValueError, yaml.YAMLError) as exc:
        raise SuppressionError(f"{path}: cannot decode: {exc}") from exc


def load_suppression_file(path: Path) -> tuple[SuppressionRule, ...]:
    """Load an ignore file or OpenVEX document (detected by ``@context``)."""
    origin = path.as_posix()
    document = _decode(_read(path), path)
    if is_openvex(document):
        return parse_openvex(document, origin)
    return parse_ignore_document(document, origin)


def load_suppressions(paths: Iterable[Path]) -> tuple[SuppressionRule, ...]:
    """Load and concatenate every suppression file; rule ids must be unique."""
    rules = tuple(rule for path in paths for rule in load_suppression_file(path))
    seen: set[str] = set()
    for rule in rules:
        if rule.rule_id in seen:
            raise SuppressionError(f"duplicate suppression id {rule.rule_id!r}")
        seen.add(rule.rule_id)
    return rules


# --------------------------------------------------------------------------- #
# Application
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class SuppressionOutcome:
    """Result of applying suppressions to one analysis.

    ``audited`` is the full analysis plus ``expired_suppression`` findings (what
    reports show); ``effective`` additionally drops suppressed CVEs/findings and
    license-exempt nodes (what CI gates evaluate).
    """

    audited: AnalyzeResponse
    effective: AnalyzeResponse
    report: SuppressionReport


def _applied(
    rule: SuppressionRule,
    target: tuple[SuppressionTarget, str],
    package: tuple[str, str],
    node_id: str | None,
) -> AppliedSuppression:
    return AppliedSuppression(
        rule_id=rule.rule_id,
        source=rule.source,
        origin=rule.origin,
        target_kind=target[0],
        target_id=target[1],
        package=package[0],
        ecosystem=package[1],
        node_id=node_id,
        justification=rule.justification,
        status=rule.status,
        expires=rule.expires_iso,
    )


def _vulnerability_rule(
    item: VulnerabilityFinding,
    rules: Sequence[SuppressionRule],
    identity: PackageIdentity,
) -> SuppressionRule | None:
    ids = (item.advisory_id, *item.aliases)
    ecosystem, name = identity
    for rule in rules:
        if rule.matches_vulnerability(ids) and rule.matches_package(
            name, ecosystem, item.installed_version
        ):
            return rule
    return None


def _finding_rule(
    finding: SecurityFinding,
    rules: Sequence[SuppressionRule],
    identity: PackageIdentity,
    version: str | None,
) -> SuppressionRule | None:
    ecosystem, name = identity
    for rule in rules:
        if rule.matches_finding(finding.id, finding.category) and rule.matches_package(
            name, ecosystem, version
        ):
            return rule
    return None


def _license_rule(
    node: DependencyNode, rules: Sequence[SuppressionRule]
) -> SuppressionRule | None:
    ecosystem, name = node_identity(node.ecosystem, node.name, node.purl)
    for rule in rules:
        if rule.exempts_licenses and rule.matches_package(
            name, ecosystem, node.version
        ):
            return rule
    return None


class _Collector:
    """Accumulates kept items and suppression records in a single pass.

    Products match a finding's graph node by its canonical purl identity, so
    ``pkg:golang/golang.org/x/text`` also selects an SPDX node named ``text``.
    """

    def __init__(
        self, analysis: AnalyzeResponse, rules: Sequence[SuppressionRule]
    ) -> None:
        self.analysis = analysis
        self.rules = rules
        self.applied: list[AppliedSuppression] = []
        self.nodes_by_id: Mapping[str, DependencyNode] = {
            node.id: node for node in analysis.nodes
        }

    def _identity(
        self, node_id: str | None, ecosystem: str, name: str
    ) -> PackageIdentity:
        node = self.nodes_by_id.get(node_id or "")
        purl = node.purl if node is not None else None
        return node_identity(ecosystem, name, purl)

    def _version(self, node_id: str | None) -> str | None:
        node = self.nodes_by_id.get(node_id or "")
        return node.version if node is not None else None

    def vulnerabilities(self) -> tuple[VulnerabilityFinding, ...]:
        kept: list[VulnerabilityFinding] = []
        for item in self.analysis.vulnerabilities:
            identity = self._identity(item.node_id, item.ecosystem, item.package_name)
            rule = _vulnerability_rule(item, self.rules, identity)
            if rule is None:
                kept.append(item)
                continue
            self.applied.append(
                _applied(
                    rule,
                    ("vulnerability", item.advisory_id),
                    (item.package_name, item.ecosystem),
                    item.node_id,
                )
            )
        return tuple(kept)

    def findings(self) -> tuple[SecurityFinding, ...]:
        kept: list[SecurityFinding] = []
        for finding in self.analysis.findings:
            identity = self._identity(
                finding.node_id, finding.ecosystem, finding.package
            )
            version = self._version(finding.node_id)
            rule = _finding_rule(finding, self.rules, identity, version)
            if rule is None:
                kept.append(finding)
                continue
            self.applied.append(
                _applied(
                    rule,
                    ("finding", finding.id),
                    (finding.package, finding.ecosystem),
                    finding.node_id,
                )
            )
        return tuple(kept)

    def nodes(self) -> tuple[DependencyNode, ...]:
        kept: list[DependencyNode] = []
        for node in self.analysis.nodes:
            rule = _license_rule(node, self.rules) if node.depth > 0 else None
            if rule is None:
                kept.append(node)
                continue
            subject = f"license:{node.license or 'none'}"
            self.applied.append(
                _applied(
                    rule, ("license", subject), (node.name, node.ecosystem), node.id
                )
            )
        return tuple(kept)


def expired_finding(rule: SuppressionRule) -> SecurityFinding:
    """Build the fail-closed ``expired_suppression`` finding of a stale rule."""
    product = rule.products[0] if rule.products else None
    return SecurityFinding(
        id=f"expired_suppression:{rule.rule_id}",
        category="expired_suppression",
        severity="high",
        signal="ttl_expired",
        package=product.name if product else "*",
        ecosystem=(product.ecosystem if product else None) or "any",
        title=f"Risk suppression '{rule.rule_id}' expired on {rule.expires_iso}",
        evidence=(
            f"Source: {rule.source} ({rule.origin})",
            f"Justification: {rule.justification}",
        ),
        remediation=(
            "Re-triage the suppressed risk: fix it, or renew the suppression "
            "with a fresh justification and a new 'expires' TTL."
        ),
    )


def _expired_record(rule: SuppressionRule) -> ExpiredSuppression:
    return ExpiredSuppression(
        rule_id=rule.rule_id,
        source=rule.source,
        origin=rule.origin,
        justification=rule.justification,
        expires=rule.expires_iso,
    )


def _report(
    rules: Sequence[SuppressionRule],
    as_of: datetime,
    applied: Sequence[AppliedSuppression],
) -> SuppressionReport:
    active = [rule for rule in rules if rule.is_active(as_of)]
    used = {item.rule_id for item in applied}
    return SuppressionReport(
        as_of=as_of.isoformat().replace("+00:00", "Z"),
        origins=tuple(dict.fromkeys(rule.origin for rule in rules)),
        total_rules=len(rules),
        active_rules=len(active),
        suppressed=tuple(applied),
        expired=tuple(_expired_record(r) for r in rules if not r.is_active(as_of)),
        unused_rules=tuple(r.rule_id for r in active if r.rule_id not in used),
    )


def apply_suppressions(
    analysis: AnalyzeResponse,
    rules: Sequence[SuppressionRule],
    as_of: date | datetime,
) -> SuppressionOutcome:
    """Apply ``rules`` at the deterministic instant ``as_of`` (fail-closed TTL)."""
    instant = normalize_as_of(as_of)
    active = [rule for rule in rules if rule.is_active(instant)]
    expired = [expired_finding(r) for r in rules if not r.is_active(instant)]
    collector = _Collector(analysis, active)
    effective_vulns = collector.vulnerabilities()
    effective_findings = collector.findings()
    effective_nodes = collector.nodes()
    audited = analysis.model_copy(
        update={"findings": sort_findings([*analysis.findings, *expired])}
    )
    effective = analysis.model_copy(
        update={
            "vulnerabilities": effective_vulns,
            "findings": sort_findings([*effective_findings, *expired]),
            "nodes": effective_nodes,
        }
    )
    report = _report(rules, instant, collector.applied)
    return SuppressionOutcome(audited=audited, effective=effective, report=report)
