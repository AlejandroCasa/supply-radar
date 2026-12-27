"""SARIF 2.1.0 exporter for GitHub Code Scanning.

Every :class:`VulnerabilityFinding` becomes a result of the rule named after its
advisory id; every :class:`SecurityFinding` becomes a result of the rule
``supply-radar/<category>/<signal>``. Rules are deduplicated by id and sorted,
and all results point at the analyzed lockfile/SBOM (``artifact_uri``).
"""

from __future__ import annotations

import hashlib
import json
import posixpath
from collections.abc import Callable
from typing import Any

from supply_radar import __version__
from supply_radar.engine.diff import finding_key, vulnerability_key
from supply_radar.schemas import (
    AnalyzeResponse,
    AppliedSuppression,
    SecurityFinding,
    Severity,
    SupplyDiffResponse,
    SuppressionReport,
    VulnerabilityFinding,
)

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
    "Schemata/sarif-schema-2.1.0.json"
)
TOOL_NAME = "SupplyRadar"
FINGERPRINT_KEY = "supplyRadarFingerprint/v1"

SARIF_LEVELS: dict[Severity, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}
# GitHub maps ``security-severity`` onto its critical/high/medium/low buckets.
_SECURITY_SEVERITY: dict[Severity, str] = {
    "critical": "9.5",
    "high": "8.0",
    "medium": "5.5",
    "low": "3.0",
    "info": "0.0",
}
_CATEGORY_LABELS: dict[str, str] = {
    "typosquatting": "Typosquatted package name",
    "ai_slopsquatting": "AI-hallucinated (slopsquatted) package",
    "mutable_reference": "Mutable dependency reference",
    "license_risk": "License compliance risk",
    "lockfile_signal": "Hard lockfile supply-chain signal",
    "registry_verification": "Registry verification mismatch",
    "expired_suppression": "Expired risk suppression (TTL elapsed)",
}
# Categories produced only by explicit opt-in network checks (--verify-registry).
_ONLINE_CATEGORIES = frozenset({"registry_verification"})

Json = dict[str, Any]
Locator = Callable[[str | None], str]


def sarif_level(severity: Severity) -> str:
    """Map a SupplyRadar severity onto a SARIF result level."""
    return SARIF_LEVELS[severity]


def finding_rule_id(finding: SecurityFinding) -> str:
    """Return the deduplicated SARIF rule id of a security finding."""
    return f"supply-radar/{finding.category}/{finding.signal}"


def _posix(uri: str) -> str:
    return uri.replace("\\", "/")


def _compact(values: Json) -> Json:
    return {key: value for key, value in values.items() if value is not None}


def _fingerprint(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def _sentence(text: str) -> str:
    stripped = text.strip()
    return stripped if stripped.endswith((".", "!", "?")) else f"{stripped}."


# --------------------------------------------------------------------------- #
# Rules
# --------------------------------------------------------------------------- #


def _vulnerability_security_severity(item: VulnerabilityFinding) -> str:
    if item.cvss_score is None:
        return _SECURITY_SEVERITY[item.severity]
    return f"{item.cvss_score:.1f}"


def pin_text(item: VulnerabilityFinding) -> str:
    """Describe the recommended remediation pin of a vulnerability."""
    if item.recommended_pin:
        return f"Recommended pin: {item.recommended_pin}."
    return "No fixed release is available yet; consider removing or isolating it."


def _vulnerability_rule(item: VulnerabilityFinding) -> Json:
    rule: Json = {
        "id": item.advisory_id,
        "name": item.advisory_id.replace("-", ""),
        "shortDescription": {"text": f"{item.advisory_id}: {item.summary}"},
        "fullDescription": {"text": _sentence(item.summary)},
        "help": {"text": item.remediation or pin_text(item)},
        "defaultConfiguration": {"level": sarif_level(item.severity)},
        "properties": {
            "tags": ["security", "supply-chain", "vulnerability", item.ecosystem],
            "security-severity": _vulnerability_security_severity(item),
            "precision": "high",
        },
    }
    web_refs = [ref for ref in item.references if ref.startswith("https://")]
    if web_refs:
        rule["helpUri"] = web_refs[0]
    return rule


def _finding_rule(finding: SecurityFinding) -> Json:
    label = _CATEGORY_LABELS.get(finding.category, finding.category)
    mode = "online (opt-in)" if finding.category in _ONLINE_CATEGORIES else "offline"
    return {
        "id": finding_rule_id(finding),
        "name": f"{finding.category}.{finding.signal}",
        "shortDescription": {"text": f"{label} ({finding.signal})"},
        "fullDescription": {
            "text": f"{label} detected {mode} by the '{finding.signal}' signal."
        },
        "help": {"text": finding.remediation},
        "defaultConfiguration": {"level": sarif_level(finding.severity)},
        "properties": {
            "tags": ["security", "supply-chain", finding.category],
            "security-severity": _SECURITY_SEVERITY[finding.severity],
            "precision": "high",
        },
    }


def build_rules(analysis: AnalyzeResponse) -> list[Json]:
    """Return deduplicated rules (first occurrence wins), sorted by id."""
    rules: dict[str, Json] = {}
    for item in analysis.vulnerabilities:
        rules.setdefault(item.advisory_id, _vulnerability_rule(item))
    for finding in analysis.findings:
        rules.setdefault(finding_rule_id(finding), _finding_rule(finding))
    return [rules[rule_id] for rule_id in sorted(rules)]


# --------------------------------------------------------------------------- #
# Messages
# --------------------------------------------------------------------------- #


def reachability_text(item: VulnerabilityFinding) -> str:
    """Describe the shortest ``root -> ... -> package`` reachability path."""
    if not item.reachability_paths:
        return "No reachability path from a project root was resolved."
    path = " -> ".join(item.reachability_paths[0])
    depth = "" if item.shortest_depth is None else f" (depth {item.shortest_depth})"
    extra = len(item.reachability_paths) - 1
    more = f"; {extra} more path(s)" if extra > 0 else ""
    return f"Reachable via {path}{depth}{more}."


def vulnerability_message(item: VulnerabilityFinding) -> str:
    """Build the human-readable SARIF message of a vulnerability."""
    aliases = f" ({', '.join(item.aliases)})" if item.aliases else ""
    scope = "direct" if item.direct else "transitive"
    version = item.installed_version or "unknown"
    head = (
        f"{item.advisory_id}{aliases} [{item.severity}] affects {scope} "
        f"dependency {item.package_name}@{version}: {_sentence(item.summary)}"
    )
    return " ".join((head, reachability_text(item), pin_text(item)))


def imitation_text(finding: SecurityFinding) -> str | None:
    """Describe the trusted package a slopsquatted name imitates, if any."""
    if finding.matched_package is None:
        return None
    distance = "" if finding.distance is None else f" (distance {finding.distance})"
    return f"Imitates trusted package '{finding.matched_package}'{distance}."


def finding_message(finding: SecurityFinding) -> str:
    """Build the human-readable SARIF message of a security finding."""
    parts = [f"{_sentence(finding.title)} [{finding.severity}]"]
    imitation = imitation_text(finding)
    if imitation is not None:
        parts.append(imitation)
    parts.extend(_sentence(item) for item in finding.evidence)
    parts.append(f"Remediation: {_sentence(finding.remediation)}")
    return " ".join(parts)


# --------------------------------------------------------------------------- #
# Results
# --------------------------------------------------------------------------- #


def _location(uri: str, name: str, qualified_name: str) -> Json:
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": uri},
            "region": {"startLine": 1},
        },
        "logicalLocations": [
            {"name": name, "fullyQualifiedName": qualified_name, "kind": "module"}
        ],
    }


def _result(rule_id: str, rule_index: int, level: str, message: str) -> Json:
    return {
        "ruleId": rule_id,
        "ruleIndex": rule_index,
        "level": level,
        "message": {"text": message},
    }


def _vulnerability_result(
    item: VulnerabilityFinding, locate: Locator, rule_index: dict[str, int]
) -> Json:
    result = _result(
        item.advisory_id,
        rule_index[item.advisory_id],
        sarif_level(item.severity),
        vulnerability_message(item),
    )
    result["locations"] = [
        _location(locate(item.node_id), item.package_name, item.node_id)
    ]
    result["partialFingerprints"] = {
        FINGERPRINT_KEY: _fingerprint(item.advisory_id, item.node_id)
    }
    result["properties"] = _compact(
        {
            "ecosystem": item.ecosystem,
            "package": item.package_name,
            "installed_version": item.installed_version,
            "severity": item.severity,
            "cvss_score": item.cvss_score,
            "direct": item.direct,
            "shortest_depth": item.shortest_depth,
            "recommended_pin": item.recommended_pin,
            "aliases": list(item.aliases),
        }
    )
    return result


def _finding_result(
    finding: SecurityFinding,
    locate: Locator,
    rule_index: dict[str, int],
    direct_by_node: dict[str, bool],
) -> Json:
    rule_id = finding_rule_id(finding)
    qualified = finding.node_id or f"{finding.ecosystem}:{finding.package}"
    result = _result(
        rule_id,
        rule_index[rule_id],
        sarif_level(finding.severity),
        finding_message(finding),
    )
    result["locations"] = [
        _location(locate(finding.node_id), finding.package, qualified)
    ]
    result["partialFingerprints"] = {FINGERPRINT_KEY: _fingerprint(rule_id, qualified)}
    result["properties"] = _compact(
        {
            "ecosystem": finding.ecosystem,
            "package": finding.package,
            "severity": finding.severity,
            "category": finding.category,
            "signal": finding.signal,
            "direct": direct_by_node.get(finding.node_id or ""),
            "matched_package": finding.matched_package,
            "distance": finding.distance,
            "license_category": finding.license_category,
        }
    )
    return result


def _baseline_state(is_new: bool) -> str:
    return "new" if is_new else "unchanged"


def _vulnerability_results(
    analysis: AnalyzeResponse,
    locate: Locator,
    rule_index: dict[str, int],
    diff: SupplyDiffResponse | None,
) -> list[Json]:
    results = [
        _vulnerability_result(item, locate, rule_index)
        for item in analysis.vulnerabilities
    ]
    if diff is not None:
        new = {vulnerability_key(v) for v in diff.introduced_vulnerabilities}
        for item, result in zip(analysis.vulnerabilities, results, strict=True):
            result["baselineState"] = _baseline_state(vulnerability_key(item) in new)
    return results


def _finding_results(
    analysis: AnalyzeResponse,
    locate: Locator,
    rule_index: dict[str, int],
    diff: SupplyDiffResponse | None,
) -> list[Json]:
    direct_by_node = {node.id: node.direct for node in analysis.nodes}
    results = [
        _finding_result(finding, locate, rule_index, direct_by_node)
        for finding in analysis.findings
    ]
    if diff is not None:
        new = {finding_key(f) for f in diff.introduced_findings}
        for finding, result in zip(analysis.findings, results, strict=True):
            result["baselineState"] = _baseline_state(finding_key(finding) in new)
    return results


SuppressionKey = tuple[str, str, str | None]


def sarif_suppression(item: AppliedSuppression) -> Json:
    """Map an applied suppression onto a SARIF 2.1.0 ``suppression`` object."""
    return {
        "kind": "external",
        "status": "accepted",
        "justification": item.justification,
        "properties": _compact(
            {
                "ruleId": item.rule_id,
                "source": item.source,
                "origin": item.origin,
                "expires": item.expires,
                "vexStatus": item.status,
            }
        ),
    }


def _suppression_index(report: SuppressionReport | None) -> dict[SuppressionKey, Json]:
    if report is None:
        return {}
    return {
        (item.target_kind, item.target_id, item.node_id): sarif_suppression(item)
        for item in report.suppressed
    }


def _attach_suppressions(
    keys: list[SuppressionKey], results: list[Json], index: dict[SuppressionKey, Json]
) -> None:
    for key, result in zip(keys, results, strict=True):
        if key in index:
            result["suppressions"] = [index[key]]


def artifact_path(base_uri: str, relpath: str) -> str:
    """Join a repository-relative artifact path onto the scanned directory URI."""
    return posixpath.normpath(posixpath.join(base_uri, relpath))


def artifact_uris(analysis: AnalyzeResponse, uri: str) -> list[str]:
    """Every analyzed artifact URI (one per merged artifact for directories)."""
    if not analysis.artifacts:
        return [uri]
    return [artifact_path(uri, item.path) for item in analysis.artifacts]


def artifact_locator(analysis: AnalyzeResponse, uri: str) -> Locator:
    """Map a node id to the first artifact declaring it (else ``uri``)."""
    by_node = {
        node.id: artifact_path(uri, node.artifacts[0])
        for node in analysis.nodes
        if node.artifacts
    }

    def locate(node_id: str | None) -> str:
        return by_node.get(node_id or "", uri)

    return locate


def _run_properties(
    analysis: AnalyzeResponse,
    diff: SupplyDiffResponse | None,
    suppressions: SuppressionReport | None,
) -> Json:
    properties: Json = {
        "input_format": analysis.input_format.value,
        "blast_radius_score": analysis.summary.blast_radius_score,
        "total_nodes": analysis.summary.total_nodes,
    }
    if analysis.artifacts:
        properties["artifacts"] = [item.path for item in analysis.artifacts]
    if diff is not None:
        properties["diff_verdict"] = diff.blast_radius_delta.verdict
        properties["score_delta"] = diff.blast_radius_delta.score_delta
    if suppressions is not None:
        properties["suppressed_count"] = len(suppressions.suppressed)
        properties["expired_suppression_count"] = len(suppressions.expired)
        properties["suppressions_as_of"] = suppressions.as_of
    return properties


def to_sarif(
    analysis: AnalyzeResponse,
    artifact_uri: str,
    diff: SupplyDiffResponse | None = None,
    suppressions: SuppressionReport | None = None,
) -> dict[str, Any]:
    """Convert an analysis (optional PR diff and suppressions) into SARIF 2.1.0.

    Suppressed results stay in the log (auditable) with a SARIF ``suppressions``
    entry carrying the justification, rule id, source, and ``expires`` TTL.
    """
    uri = _posix(artifact_uri)
    rules = build_rules(analysis)
    rule_index = {rule["id"]: index for index, rule in enumerate(rules)}
    index = _suppression_index(suppressions)
    locate = artifact_locator(analysis, uri)
    results = _vulnerability_results(analysis, locate, rule_index, diff)
    _attach_suppressions(
        [("vulnerability", v.advisory_id, v.node_id) for v in analysis.vulnerabilities],
        results,
        index,
    )
    finding_results = _finding_results(analysis, locate, rule_index, diff)
    _attach_suppressions(
        [("finding", f.id, f.node_id) for f in analysis.findings],
        finding_results,
        index,
    )
    results.extend(finding_results)
    driver: Json = {
        "name": TOOL_NAME,
        "semanticVersion": __version__,
        "version": __version__,
        "rules": rules,
    }
    run: Json = {
        "tool": {"driver": driver},
        "artifacts": [
            {"location": {"uri": item}} for item in artifact_uris(analysis, uri)
        ],
        "results": results,
        "properties": _run_properties(analysis, diff, suppressions),
    }
    return {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": [run]}


def to_sarif_json(
    analysis: AnalyzeResponse,
    artifact_uri: str,
    diff: SupplyDiffResponse | None = None,
    suppressions: SuppressionReport | None = None,
) -> str:
    """Serialize :func:`to_sarif` as stable, indented JSON with a trailing newline."""
    log = to_sarif(analysis, artifact_uri, diff, suppressions)
    return json.dumps(log, indent=2) + "\n"
