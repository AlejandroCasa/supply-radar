"""Zero-server CLI entrypoint for SupplyRadar.

``supply-radar check <target>`` analyzes a lockfile/SBOM/Dockerfile fully
offline, evaluates opt-in CI gates, and emits text/JSON/SARIF/Markdown output.
A directory target (``supply-radar check .``) discovers every supported
artifact in the repository and merges them into one unified graph; a
directory with no supported artifact exits ``2``.
``--osv-bundle`` / ``--trusted-catalog`` (or ``SUPPLY_OSV_BUNDLE`` /
``SUPPLY_TRUSTED_CATALOG``) swap in local custom catalogs; ``check`` never
touches the network.

Risk suppressions: ``--ignore-file`` (default: ``./.supply-radar-ignore.yaml``
when present) and ``--vex`` (OpenVEX v0.2.0 JSON) load TTL-bound suppressions
that require a ``justification`` and an ``expires`` date. Active suppressions
hide matching risk from CI gates while staying visible in every output;
expired ones fail the ``expired_suppressions`` gate; malformed ones exit ``2``.
``--as-of`` pins the TTL evaluation instant for reproducible runs.

Differential PR gate: ``--fail-on-new-only --base <lockfile|check-json>`` gates
only risk absent from the baseline, so legacy debt does not block a PR.

``supply-radar catalog sync`` is the explicit, opt-in way to refresh those local
catalogs from an HTTPS (SSRF-guarded) or ``file://`` source. It is never run
implicitly.

Exit codes: ``0`` analysis succeeded and every gate passed; ``1`` one or more
gates failed (``--sarif-out``/``--brief-out`` are still written first); ``2``
invalid usage, unreadable input, or a parse/size error.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from pydantic import ValidationError

from supply_radar import __version__, mcp_stdio
from supply_radar.config import get_settings
from supply_radar.engine.diff import diff_analyses
from supply_radar.engine.models import MAX_INPUT_BYTES, InputFormat, SupplyParseError
from supply_radar.engine.service import analyze_content, analyze_directory
from supply_radar.exporters.brief import render_pr_brief
from supply_radar.exporters.sarif import to_sarif_json
from supply_radar.schemas import (
    AnalyzeResponse,
    GateReport,
    ImportStatus,
    SupplyDiffResponse,
    SuppressionReport,
)
from supply_radar.secops.audit import (
    DEFAULT_CATALOGS,
    AuditCatalogs,
    load_audit_catalogs,
)
from supply_radar.secops.catalog import CatalogError
from supply_radar.secops.gates import GateConfig, evaluate_gates, parse_deny_licenses
from supply_radar.secops.import_reachability import (
    SourceImports,
    SourceScanError,
    scan_source_dir,
)
from supply_radar.secops.lockfile_signals import signal_summary
from supply_radar.secops.suppressions import (
    DEFAULT_IGNORE_FILE,
    SuppressionError,
    SuppressionOutcome,
    apply_suppressions,
    load_suppressions,
)

if TYPE_CHECKING:
    from supply_radar.secops.catalog_sync import SyncReport

EXIT_OK = 0
EXIT_GATE_FAILED = 1
EXIT_USAGE = 2
FORMAT_CHOICES: tuple[str, ...] = ("auto", *(fmt.value for fmt in InputFormat))
OUTPUT_CHOICES: tuple[str, ...] = ("text", "json", "sarif", "brief")
IMPORT_STATUSES: tuple[ImportStatus, ...] = (
    "IMPORTED_IN_PROD",
    "LOCKFILE_ONLY",
    "DEV_ONLY",
)


class CheckInputError(Exception):
    """Raised when a check input cannot be read or analyzed (exit code 2)."""


@dataclass(frozen=True, slots=True)
class CheckResult:
    """Everything produced by one ``supply-radar check`` run."""

    analysis: AnalyzeResponse
    gate_report: GateReport
    artifact_uri: str
    diff: SupplyDiffResponse | None
    suppressions: SuppressionReport | None = None


# --------------------------------------------------------------------------- #
# Argument parsing
# --------------------------------------------------------------------------- #


def as_of_instant(value: str) -> datetime:
    """argparse type for ``--as-of`` (ISO-8601 date or datetime; naive -> UTC)."""
    text = value.strip()
    try:
        if len(text) == 10:
            return datetime.combine(date.fromisoformat(text), datetime.min.time(), UTC)
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"invalid ISO-8601 date/datetime: '{value}'"
        ) from None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def risk_score(value: str) -> int:
    """argparse type for ``--max-risk-score`` (an integer in ``0..100``)."""
    try:
        score = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid integer: '{value}'") from None
    if not 0 <= score <= 100:
        raise argparse.ArgumentTypeError(f"must be between 0 and 100, got {score}")
    return score


def _add_check_parser(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    check = subparsers.add_parser(
        "check",
        help="Analyze a lockfile/SBOM offline and enforce CI gates.",
        description="Analyze a lockfile/SBOM offline and enforce CI gates.",
    )
    check.add_argument(
        "target",
        type=Path,
        help="Lockfile/SBOM/Dockerfile/workflow path, or a repository directory "
        "(e.g. '.') whose supported artifacts are merged into one graph.",
    )
    check.add_argument("--format", choices=FORMAT_CHOICES, default="auto")
    check.add_argument(
        "--base", type=Path, help="Base lockfile/SBOM to diff the target against."
    )
    check.add_argument(
        "--max-risk-score",
        type=risk_score,
        metavar="0..100",
        help="Fail when the blast-radius score exceeds this value.",
    )
    check.add_argument(
        "--fail-on-slopsquat",
        action="store_true",
        help="Fail on any AI slopsquatting or typosquatting finding.",
    )
    check.add_argument(
        "--deny-licenses",
        action="append",
        default=[],
        metavar="LIST",
        help="Comma-separated/repeatable SPDX terms or license categories to deny.",
    )
    check.add_argument("--sarif-out", type=Path, help="Write SARIF 2.1.0 JSON here.")
    check.add_argument("--brief-out", type=Path, help="Write the Markdown brief here.")
    check.add_argument("--output", choices=OUTPUT_CHOICES, default="text")
    check.add_argument(
        "--osv-bundle",
        type=Path,
        metavar="PATH",
        help="Local OSV bundle (.json, .zip, or directory of OSV JSON) replacing "
        "the bundled advisories (default: SUPPLY_OSV_BUNDLE).",
    )
    check.add_argument(
        "--trusted-catalog",
        type=Path,
        metavar="PATH",
        help="Local trusted-package catalog YAML replacing the bundled one "
        "(default: SUPPLY_TRUSTED_CATALOG).",
    )
    check.add_argument(
        "--source-dir",
        type=Path,
        metavar="PATH",
        help="Scan local Python/JS/TS sources offline (AST/token imports) and tag "
        "findings IMPORTED_IN_PROD / LOCKFILE_ONLY / DEV_ONLY.",
    )
    check.add_argument(
        "--verify-registry",
        action="store_true",
        help="Opt-in NETWORK check: confirm each locked PyPI/npm package and "
        "version exists (not yanked/unpublished) on its public registry over "
        "HTTPS. Off by default; check is otherwise fully offline.",
    )
    _add_suppression_arguments(check)


def _add_suppression_arguments(check: argparse.ArgumentParser) -> None:
    check.add_argument(
        "--ignore-file",
        action="append",
        default=[],
        type=Path,
        metavar="PATH",
        help="TTL-bound suppressions YAML (repeatable; each entry needs "
        f"'justification' and 'expires'). Default: {DEFAULT_IGNORE_FILE} in "
        "the target directory (or the target file's directory) when it exists.",
    )
    check.add_argument(
        "--vex",
        action="append",
        default=[],
        type=Path,
        metavar="PATH",
        help="OpenVEX v0.2.0 JSON document (repeatable); not_affected/fixed "
        "statements need a justification and an 'expires' TTL.",
    )
    check.add_argument(
        "--as-of",
        type=as_of_instant,
        metavar="ISO-8601",
        help="Evaluate suppression TTLs at this instant (default: now, UTC).",
    )
    check.add_argument(
        "--fail-on-new-only",
        action="store_true",
        help="With --base, gate only risk absent from the baseline (new CVEs, "
        "findings, license drift, score regressions, expired suppressions). "
        "--base may also be a 'check --output json' document.",
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="supply-radar",
        description="Offline SBOM, CVE reachability, and slopsquatting CLI.",
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="Print the SupplyRadar version and exit.",
    )
    subparsers = parser.add_subparsers(dest="command", metavar="<command>")
    _add_check_parser(subparsers)
    _add_mcp_parser(subparsers)
    _add_catalog_parser(subparsers)
    return parser


def _add_catalog_parser(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    catalog = subparsers.add_parser(
        "catalog",
        help="Manage local offline catalogs.",
        description="Manage local offline OSV bundles and trusted catalogs.",
    )
    actions = catalog.add_subparsers(dest="catalog_command", metavar="<action>")
    sync = actions.add_parser(
        "sync",
        help="Explicitly refresh a local catalog (the only networked command).",
        description=(
            "Opt-in manual refresh: download an OSV dump or trusted catalog over "
            "HTTPS (SSRF-guarded) or read a file:// mirror, validate it, and write "
            "it atomically. Never runs during check, API startup, or tests."
        ),
    )
    sync.add_argument("--kind", choices=("osv", "trusted"), default="osv")
    sync.add_argument(
        "--ecosystem",
        action="append",
        default=[],
        metavar="NAME",
        help="OSV ecosystem to mirror (repeatable): PyPI, npm, Go, crates.io, ...",
    )
    sync.add_argument(
        "--source-url",
        action="append",
        default=[],
        metavar="URL",
        help="https:// or file:// source (repeatable for osv; required for trusted).",
    )
    sync.add_argument(
        "--output-dir",
        type=Path,
        default=Path(".supply-radar") / "catalogs",
        help="Directory for osv_bundle.json / trusted_catalog.yaml.",
    )
    sync.add_argument(
        "--dry-run",
        action="store_true",
        help="Fetch and validate without writing any file.",
    )


def command_catalog(args: argparse.Namespace) -> int:
    """Run ``supply-radar catalog sync`` (explicit opt-in network refresh)."""
    # Imported lazily: the networked sync code is never loaded by ``check``.
    from supply_radar.secops import catalog_sync

    if args.catalog_command != "sync":
        sys.stderr.write("supply-radar catalog: error: expected 'sync'\n")
        return EXIT_USAGE
    try:
        if args.kind == "osv":
            report = catalog_sync.sync_osv(
                ecosystems=args.ecosystem,
                source_urls=args.source_url,
                output_dir=args.output_dir,
                dry_run=args.dry_run,
            )
        else:
            report = catalog_sync.sync_trusted(
                source_urls=args.source_url,
                output_dir=args.output_dir,
                dry_run=args.dry_run,
            )
    except CatalogError as exc:
        sys.stderr.write(f"supply-radar catalog sync: error: {exc}\n")
        return EXIT_USAGE
    sys.stdout.write(render_sync_report(report))
    return EXIT_OK


def render_sync_report(report: SyncReport) -> str:
    """Render a concise, human-readable sync summary."""
    action = "Wrote" if report.written else "Validated (dry run, nothing written)"
    lines = [
        f"{action}: {report.kind} catalog {report.catalog_version}",
        f"Entries: {report.entries}  Skipped invalid documents: {len(report.skipped)}",
        f"Output: {report.output.as_posix()}",
        *(f"Source: {source}" for source in report.sources),
    ]
    return "\n".join(lines) + "\n"


def _add_mcp_parser(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    mcp = subparsers.add_parser(
        "mcp",
        help="Serve the read-only MCP server over stdio.",
        description="Serve the read-only MCP server over stdio (JSON-RPC 2.0).",
    )
    mcp.add_argument(
        "--db-path",
        help="SQLite snapshot DB for read-only lookups (default: SUPPLY_DB_PATH).",
    )


def command_mcp(args: argparse.Namespace) -> int:
    """Run ``supply-radar mcp`` (newline-delimited JSON-RPC over stdio)."""
    return mcp_stdio.serve(args.db_path)


# --------------------------------------------------------------------------- #
# Analysis
# --------------------------------------------------------------------------- #


def _input_format(value: str) -> InputFormat | None:
    return None if value == "auto" else InputFormat(value)


def _read_input(path: Path) -> str:
    try:
        if not path.is_file():
            raise CheckInputError(f"input file not found: {path}")
        size = path.stat().st_size
        if size > MAX_INPUT_BYTES:
            raise CheckInputError(
                f"{path}: input of {size} bytes exceeds the "
                f"{MAX_INPUT_BYTES}-byte limit"
            )
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise CheckInputError(f"cannot read {path}: {exc}") from exc


def load_directory(
    path: Path,
    input_format: InputFormat | None,
    catalogs: AuditCatalogs = DEFAULT_CATALOGS,
    source_imports: SourceImports | None = None,
) -> AnalyzeResponse:
    """Discover and merge every artifact under directory ``path`` offline."""
    if input_format is not None:
        raise CheckInputError(
            f"{path}: --format cannot be combined with a directory target "
            "(formats are detected per artifact)"
        )
    try:
        return analyze_directory(path, catalogs, source_imports)
    except SupplyParseError as exc:
        raise CheckInputError(str(exc)) from exc


def load_analysis(
    path: Path,
    input_format: InputFormat | None,
    catalogs: AuditCatalogs = DEFAULT_CATALOGS,
    source_imports: SourceImports | None = None,
) -> AnalyzeResponse:
    """Read and analyze ``path`` offline; failures raise :class:`CheckInputError`.

    A directory ``path`` is scanned as a repository: every supported artifact
    is discovered and merged into one unified graph.
    """
    if path.is_dir():
        return load_directory(path, input_format, catalogs, source_imports)
    content = _read_input(path)
    try:
        return analyze_content(
            content, input_format, path.name, catalogs, source_imports
        )
    except SupplyParseError as exc:
        raise CheckInputError(f"{path}: {exc}") from exc


def load_source_imports(source_dir: Path | None) -> SourceImports | None:
    """Scan ``--source-dir`` offline (``None`` when the flag is absent)."""
    if source_dir is None:
        return None
    try:
        return scan_source_dir(source_dir)
    except SourceScanError as exc:
        raise CheckInputError(str(exc)) from exc


def artifact_uri(path: Path) -> str:
    """Return a POSIX path relative to the working directory when possible."""
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def gate_config(args: argparse.Namespace, enforce_ttl: bool = False) -> GateConfig:
    """Translate parsed ``check`` arguments into a :class:`GateConfig`."""
    return GateConfig(
        max_risk_score=args.max_risk_score,
        fail_on_slopsquat=args.fail_on_slopsquat,
        deny_licenses=parse_deny_licenses(args.deny_licenses),
        fail_on_new_only=bool(getattr(args, "fail_on_new_only", False)),
        enforce_suppression_ttl=enforce_ttl,
    )


def default_ignore_path(target: Path) -> Path:
    """Locate the default ignore file next to the scanned target, not the CWD.

    A directory target owns ``<target>/.supply-radar-ignore.yaml``; a single
    artifact file uses the ignore file in its parent directory. This keeps a
    scan of an external repository from inheriting the caller's suppressions.
    """
    root = target if target.is_dir() else target.parent
    return root / DEFAULT_IGNORE_FILE


def suppression_paths(args: argparse.Namespace) -> list[Path]:
    """Explicit ``--ignore-file``/``--vex`` paths, else the auto-detected file."""
    ignore_files: list[Path] = list(getattr(args, "ignore_file", []))
    if not ignore_files:
        default = default_ignore_path(Path(getattr(args, "target", ".")))
        ignore_files = [default] if default.is_file() else []
    return [*ignore_files, *getattr(args, "vex", [])]


def apply_check_suppressions(
    args: argparse.Namespace, analysis: AnalyzeResponse
) -> SuppressionOutcome | None:
    """Load and apply suppressions (``None`` when no suppression file is used)."""
    paths = suppression_paths(args)
    if not paths:
        return None
    as_of = getattr(args, "as_of", None) or datetime.now(UTC)
    try:
        return apply_suppressions(analysis, load_suppressions(paths), as_of)
    except SuppressionError as exc:
        raise CheckInputError(f"invalid suppression: {exc}") from exc


def baseline_snapshot(content: str, path: Path) -> AnalyzeResponse | None:
    """Decode a ``check --output json`` baseline (``None`` for other inputs)."""
    try:
        document = json.loads(content)
    except ValueError:
        return None
    if not isinstance(document, dict) or "analysis" not in document:
        return None
    if document.get("tool", {}).get("name") != "SupplyRadar":
        return None
    try:
        snapshot = AnalyzeResponse.model_validate(document["analysis"])
    except ValidationError as exc:
        raise CheckInputError(f"{path}: invalid SupplyRadar snapshot: {exc}") from exc
    live = tuple(f for f in snapshot.findings if f.category != "expired_suppression")
    return snapshot.model_copy(update={"findings": live})


def load_baseline(
    path: Path,
    input_format: InputFormat | None,
    catalogs: AuditCatalogs,
    source_imports: SourceImports | None,
) -> AnalyzeResponse:
    """Load ``--base`` as a JSON snapshot, an input file, or a directory scan."""
    if path.is_dir():
        return load_directory(path, input_format, catalogs, source_imports)
    snapshot = baseline_snapshot(_read_input(path), path)
    if snapshot is not None:
        return snapshot
    return load_analysis(path, input_format, catalogs, source_imports)


def _optional_path(flag: Path | None, env_value: str | None) -> Path | None:
    if flag is not None:
        return flag
    return Path(env_value) if env_value else None


def load_check_catalogs(args: argparse.Namespace) -> AuditCatalogs:
    """Load ``--osv-bundle`` / ``--trusted-catalog`` (flags beat env defaults)."""
    settings = get_settings()
    osv_bundle = _optional_path(args.osv_bundle, settings.osv_bundle)
    trusted = _optional_path(args.trusted_catalog, settings.trusted_catalog)
    if osv_bundle is None and trusted is None:
        return DEFAULT_CATALOGS
    try:
        return load_audit_catalogs(osv_bundle, trusted)
    except CatalogError as exc:
        raise CheckInputError(f"invalid custom catalog: {exc}") from exc


def verify_registry_if_requested(
    analysis: AnalyzeResponse, enabled: bool
) -> AnalyzeResponse:
    """Run the opt-in live registry check only when ``--verify-registry`` is set."""
    if not enabled:
        return analysis
    # Imported lazily: networked verification code is never loaded by default.
    from supply_radar.secops import registry_verify

    return registry_verify.verify_registry(analysis)


def run_check(args: argparse.Namespace) -> CheckResult:
    """Analyze the target (and optional base) and evaluate the configured gates.

    Gates see the suppression-filtered analysis (and, with
    ``--fail-on-new-only``, only risk new versus the base); outputs keep the
    full audited analysis plus the suppression report.
    """
    if getattr(args, "fail_on_new_only", False) and args.base is None:
        raise CheckInputError("--fail-on-new-only requires --base")
    input_format = _input_format(args.format)
    catalogs = load_check_catalogs(args)
    source_imports = load_source_imports(getattr(args, "source_dir", None))
    analysis = load_analysis(args.target, input_format, catalogs, source_imports)
    analysis = verify_registry_if_requested(
        analysis, bool(getattr(args, "verify_registry", False))
    )
    outcome = apply_check_suppressions(args, analysis)
    base = None
    if args.base is not None:
        base = load_baseline(args.base, input_format, catalogs, source_imports)
    effective = analysis if outcome is None else outcome.effective
    gate_report = evaluate_gates(
        effective, gate_config(args, outcome is not None), base
    )
    return CheckResult(
        analysis=analysis if outcome is None else outcome.audited,
        gate_report=gate_report,
        artifact_uri=artifact_uri(args.target),
        diff=None if base is None else diff_analyses(base, analysis),
        suppressions=None if outcome is None else outcome.report,
    )


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #


def render_sarif(result: CheckResult) -> str:
    """Render a check result as SARIF 2.1.0 JSON."""
    return to_sarif_json(
        result.analysis, result.artifact_uri, result.diff, result.suppressions
    )


def render_brief(result: CheckResult) -> str:
    """Render a check result as the Markdown + SVG PR brief."""
    return render_pr_brief(
        result.analysis,
        result.gate_report,
        result.artifact_uri,
        result.diff,
        result.suppressions,
    )


def render_json(result: CheckResult) -> str:
    """Render a check result as a single stable JSON document."""
    diff = None if result.diff is None else result.diff.model_dump(mode="json")
    suppressions = result.suppressions
    document = {
        "tool": {"name": "SupplyRadar", "version": __version__},
        "artifact_uri": result.artifact_uri,
        "gates": result.gate_report.model_dump(mode="json"),
        "analysis": result.analysis.model_dump(mode="json"),
        "diff": diff,
        "suppressions": None
        if suppressions is None
        else suppressions.model_dump(mode="json"),
    }
    return json.dumps(document, indent=2) + "\n"


def _diff_line(diff: SupplyDiffResponse) -> str:
    delta = diff.blast_radius_delta
    return (
        f"PR diff vs base: {delta.verdict} (score {delta.score_delta:+d}, "
        f"+{len(diff.added_packages)}/-{len(diff.removed_packages)} packages, "
        f"{len(diff.introduced_vulnerabilities)} new CVEs, "
        f"{len(diff.introduced_findings)} new findings)"
    )


def suppression_lines(report: SuppressionReport) -> list[str]:
    """Summarize suppressions: counts, expired TTLs, and the audit trail."""
    lines = [
        f"Suppressions: {len(report.suppressed)} suppressed by "
        f"{report.active_rules}/{report.total_rules} active rule(s), "
        f"{len(report.expired)} expired, {len(report.unused_rules)} unused "
        f"(as of {report.as_of})"
    ]
    lines.extend(
        f"  - EXPIRED {item.rule_id} on {item.expires}: {item.justification}"
        for item in report.expired
    )
    lines.extend(
        f"  - suppressed {item.target_kind} {item.target_id} ({item.package}) by "
        f"{item.rule_id} until {item.expires}"
        for item in report.suppressed
    )
    return lines


def _gate_lines(report: GateReport) -> list[str]:
    lines: list[str] = []
    if report.mode == "new_only":
        lines.append(
            "Gate mode: new-only vs base "
            f"({report.baseline_excluded} pre-existing CVEs/findings excluded)"
        )
    if not report.checks:
        return [*lines, "Gates: none configured"]
    for check in report.checks:
        status = "PASS" if check.passed else "FAIL"
        lines.append(
            f"Gate {check.name}: {status} "
            f"(observed {check.observed}; threshold {check.threshold})"
        )
        lines.extend(f"  - {violation}" for violation in check.violations)
    return lines


def scope_line(analysis: AnalyzeResponse) -> str:
    """Summarize classified dependency scopes of non-root nodes."""
    counts = Counter(n.dependency_scope for n in analysis.nodes if n.depth > 0)
    return (
        f"Dependency scope: {counts['prod']} prod, {counts['dev']} dev, "
        f"{counts['unknown']} unknown"
    )


def import_status_line(analysis: AnalyzeResponse) -> str | None:
    """Summarize vulnerability import statuses (``None`` when none is tagged)."""
    counts = Counter(
        v.import_status for v in analysis.vulnerabilities if v.import_status
    )
    if not counts:
        return None
    return "Vulnerability import status: " + ", ".join(
        f"{counts[status]} {status}" for status in IMPORT_STATUSES
    )


def lockfile_signal_line(analysis: AnalyzeResponse) -> str | None:
    """Summarize hard lockfile signals (``None`` when none fired)."""
    summary = signal_summary(analysis.findings)
    return None if summary is None else f"Lockfile signals: {summary}"


def registry_line(analysis: AnalyzeResponse) -> str | None:
    """Summarize ``--verify-registry`` findings (``None`` when it did not run)."""
    ran = any(w.startswith("Registry verification:") for w in analysis.warnings)
    if not ran:
        return None
    counts = Counter(
        f.signal for f in analysis.findings if f.category == "registry_verification"
    )
    detail = ", ".join(f"{counts[k]} {k}" for k in sorted(counts)) or "no mismatches"
    return f"Registry verification: {detail}"


def format_label(analysis: AnalyzeResponse) -> str:
    """Input format label, or the artifact count of a repository scan."""
    if not analysis.artifacts:
        return analysis.input_format.value
    return f"repository: {len(analysis.artifacts)} artifacts"


def artifact_lines(analysis: AnalyzeResponse) -> list[str]:
    """One line per artifact merged by a directory scan (empty otherwise)."""
    return [
        f"  - {item.path} ({item.input_format.value}, {item.package_count} nodes)"
        for item in analysis.artifacts
    ]


def render_text(result: CheckResult) -> str:
    """Render a concise human-readable check summary."""
    analysis = result.analysis
    summary = analysis.summary
    lines = [
        f"SupplyRadar {__version__} check: {result.artifact_uri} "
        f"({format_label(analysis)})",
        *artifact_lines(analysis),
        f"Blast radius score: {summary.blast_radius_score}/100",
        f"Nodes: {summary.total_nodes} total, {summary.direct_count} direct, "
        f"{summary.transitive_count} transitive, {summary.unpinned_count} unpinned",
        scope_line(analysis),
        f"Vulnerabilities: {len(analysis.vulnerabilities)}  "
        f"Findings: {len(analysis.findings)}",
    ]
    for extra in (
        import_status_line(analysis),
        lockfile_signal_line(analysis),
        registry_line(analysis),
    ):
        if extra is not None:
            lines.append(extra)
    if result.diff is not None:
        lines.append(_diff_line(result.diff))
    if result.suppressions is not None:
        lines.extend(suppression_lines(result.suppressions))
    lines.extend(_gate_lines(result.gate_report))
    lines.append(f"Verdict: {result.gate_report.verdict.upper()}")
    return "\n".join(lines) + "\n"


RENDERERS: dict[str, Callable[[CheckResult], str]] = {
    "text": render_text,
    "json": render_json,
    "sarif": render_sarif,
    "brief": render_brief,
}


def write_artifact(path: Path, content: str) -> None:
    """Write ``content`` to ``path`` with LF newlines, creating parent dirs."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
    except OSError as exc:
        raise CheckInputError(f"cannot write {path}: {exc}") from exc


def _write_artifacts(args: argparse.Namespace, result: CheckResult) -> None:
    if args.sarif_out is not None:
        write_artifact(args.sarif_out, render_sarif(result))
    if args.brief_out is not None:
        write_artifact(args.brief_out, render_brief(result))


def command_check(args: argparse.Namespace) -> int:
    """Run ``supply-radar check`` and return its deterministic exit code."""
    try:
        result = run_check(args)
        _write_artifacts(args, result)
    except CheckInputError as exc:
        sys.stderr.write(f"supply-radar check: error: {exc}\n")
        return EXIT_USAGE
    sys.stdout.write(RENDERERS[args.output](result))
    return EXIT_OK if result.gate_report.passed else EXIT_GATE_FAILED


def main(argv: list[str] | None = None) -> int:
    """Run the SupplyRadar CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.version:
        sys.stdout.write(f"supply-radar {__version__}\n")
        return EXIT_OK
    if args.command == "check":
        return command_check(args)
    if args.command == "mcp":
        return command_mcp(args)
    if args.command == "catalog":
        return command_catalog(args)
    parser.print_help()
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
