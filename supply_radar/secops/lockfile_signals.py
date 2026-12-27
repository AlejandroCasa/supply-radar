"""Deterministic hard supply-chain risk signals read straight from lockfiles.

Parsers record per-package integrity, source, distribution, and install-hook
metadata on each node; this module turns it into ``lockfile_signal`` findings:

* ``missing_integrity_hash`` -- the format supports a content digest but the
  entry carries none, so a tampered artifact would install unnoticed.
* ``direct_url_dependency`` -- the package bypasses the registry (git,
  GitHub shorthand, non-registry tarball, or plain ``http://`` URL).
* ``sdist_only_package`` -- a Python package locked to a source
  distribution without wheels runs arbitrary build code at install time.
* ``npm_lifecycle_script`` -- an npm package runs ``preinstall`` /
  ``install`` / ``postinstall`` hooks (or ``hasInstallScript`` /
  pnpm ``requiresBuild`` markers).

Everything is computed offline from the parsed graph; nothing is executed.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from typing import Final

from supply_radar.schemas import DependencyNode, SecurityFinding, Severity

MISSING_INTEGRITY = "missing_integrity_hash"
DIRECT_URL = "direct_url_dependency"
SDIST_ONLY = "sdist_only_package"
INSTALL_SCRIPT = "npm_lifecycle_script"
LOCKFILE_SIGNALS: tuple[str, ...] = (
    MISSING_INTEGRITY,
    DIRECT_URL,
    SDIST_ONLY,
    INSTALL_SCRIPT,
)
_CATEGORY: Final = "lockfile_signal"


def _finding(
    node: DependencyNode,
    signal: str,
    severity: Severity,
    title: str,
    evidence: tuple[str, ...],
    remediation: str,
) -> SecurityFinding:
    return SecurityFinding(
        id=f"{_CATEGORY}:{signal}:{node.id}",
        category=_CATEGORY,
        severity=severity,
        signal=signal,
        package=node.name,
        ecosystem=node.ecosystem,
        node_id=node.id,
        title=title,
        evidence=evidence,
        remediation=remediation,
    )


def _label(node: DependencyNode) -> str:
    return f"{node.name}@{node.version}" if node.version else node.name


def missing_integrity_finding(node: DependencyNode) -> SecurityFinding | None:
    """Flag entries of digest-capable formats that record no integrity hash."""
    if node.has_integrity is not False:
        return None
    return _finding(
        node,
        MISSING_INTEGRITY,
        "medium",
        f"Missing integrity hash: {_label(node)}",
        ("Lockfile entry has no SHA-256/SHA-512 integrity digest.",),
        f"Regenerate the lockfile so '{node.name}' records a content hash, and "
        "install with hash verification enabled (npm ci, uv sync --locked, "
        "pip --require-hashes).",
    )


def direct_url_finding(node: DependencyNode) -> SecurityFinding | None:
    """Flag packages fetched from git, GitHub shorthand, or non-registry URLs."""
    url = node.direct_url
    if url is None:
        return None
    insecure = url.lower().startswith("http://")
    evidence = [f"Resolved from direct source: {url}"]
    if insecure:
        evidence.append("Plain http:// transport has no TLS integrity protection.")
    return _finding(
        node,
        DIRECT_URL,
        "high" if insecure else "medium",
        f"Direct VCS/tarball dependency: {_label(node)}",
        tuple(evidence),
        f"Depend on a published registry release of '{node.name}' or pin the "
        "source to an immutable commit/digest over HTTPS and review it.",
    )


def sdist_only_finding(node: DependencyNode) -> SecurityFinding | None:
    """Flag Python packages that can only be installed by building an sdist."""
    if not node.sdist_only:
        return None
    return _finding(
        node,
        SDIST_ONLY,
        "low",
        f"Source-only Python package: {_label(node)}",
        (
            "Locked with an sdist and no prebuilt wheels; setup.py/build backend "
            "code runs at install time.",
        ),
        f"Prefer a release of '{node.name}' that ships wheels, or build it in an "
        "isolated sandbox and install with --only-binary where possible.",
    )


def install_script_finding(node: DependencyNode) -> SecurityFinding | None:
    """Flag npm packages that run lifecycle install hooks."""
    if not node.install_scripts:
        return None
    hooks = ", ".join(node.install_scripts)
    return _finding(
        node,
        INSTALL_SCRIPT,
        "medium",
        f"npm install script: {_label(node)}",
        (f"Lifecycle install hooks: {hooks}.",),
        f"Review the install scripts of '{node.name}'; install with "
        "--ignore-scripts and allow-list the packages that genuinely need them.",
    )


DETECTORS: tuple[Callable[[DependencyNode], SecurityFinding | None], ...] = (
    missing_integrity_finding,
    direct_url_finding,
    sdist_only_finding,
    install_script_finding,
)


def lockfile_signal_findings(node: DependencyNode) -> list[SecurityFinding]:
    """Return every hard lockfile signal raised by ``node``."""
    findings = (detector(node) for detector in DETECTORS)
    return [finding for finding in findings if finding is not None]


def signal_counts(findings: Iterable[SecurityFinding]) -> Counter[str]:
    """Count ``lockfile_signal`` findings per signal name."""
    return Counter(f.signal for f in findings if f.category == _CATEGORY)


def signal_summary(findings: Sequence[SecurityFinding]) -> str | None:
    """One-line ``count signal`` summary of fired signals (``None`` when none)."""
    counts = signal_counts(findings)
    parts = [f"{counts[name]} {name}" for name in LOCKFILE_SIGNALS if counts[name]]
    return ", ".join(parts) or None
