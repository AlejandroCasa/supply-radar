"""Opt-in live registry verification for ``supply-radar check --verify-registry``.

This is the only analysis step that touches the network, and it never runs
unless explicitly requested: the default ``check``, the HTTP API, and the test
suite stay fully offline. Each locked PyPI / npm package is looked up once on
its public registry (``https://pypi.org/pypi/<name>/json`` and
``https://registry.npmjs.org/<name>``) over HTTPS only, with the SSRF guard and
pinned TLS connection of :mod:`catalog_sync`, a strict timeout, and a response
size cap. The fetcher is injectable so tests use an in-memory transport.

Findings (category ``registry_verification``):

* ``unregistered_package`` -- the registry has no such package (a hallucinated
  / slopsquatted name, or a private name exposed to dependency confusion).
* ``version_not_published`` -- the locked version does not exist upstream.
* ``registry_name_mismatch`` -- the registry returned a different project.
* ``yanked_release`` -- every PyPI file of the locked version is yanked.
* ``deprecated_release`` -- the locked npm version is deprecated.
"""

from __future__ import annotations

import http.client
import json
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Final
from urllib.parse import quote

from supply_radar.schemas import AnalyzeResponse, DependencyNode, SecurityFinding
from supply_radar.schemas import Severity as SeverityLevel
from supply_radar.secops.audit import sort_findings
from supply_radar.secops.catalog import CatalogError
from supply_radar.secops.catalog_sync import (
    ConnectionFactory,
    PinnedHTTPSConnection,
    Resolver,
    system_resolver,
    validate_source_url,
)

PYPI_URL = "https://pypi.org/pypi/{name}/json"
NPM_URL = "https://registry.npmjs.org/{name}"
REGISTRY_TIMEOUT_SECONDS = 10.0
MAX_REGISTRY_BYTES = 32 * 1024 * 1024
MAX_VERIFIED_PACKAGES = 500
_NPM_ACCEPT = "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8"
_PUBLIC_HOST_MARKERS = (
    "pypi.org",
    "pythonhosted.org",
    "registry.npmjs.org",
    "registry.yarnpkg.com",
)
_PYPI_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
_NPM_NAME = re.compile(r"^(?:@[a-z0-9~][a-z0-9._~-]*/)?[a-z0-9~][a-z0-9._~-]*$", re.I)
_SEPARATORS = re.compile(r"[-_.]+")
_CATEGORY: Final = "registry_verification"


class RegistryError(Exception):
    """Raised when a registry lookup fails (network, TLS, size, or SSRF guard)."""


@dataclass(frozen=True, slots=True)
class RegistryReply:
    """HTTP status and raw body of one registry metadata request."""

    status: int
    body: bytes = b""


RegistryFetcher = Callable[[str], RegistryReply]


# --------------------------------------------------------------------------- #
# Transport
# --------------------------------------------------------------------------- #


def https_registry_get(
    url: str,
    *,
    resolver: Resolver = system_resolver,
    connection_factory: ConnectionFactory = PinnedHTTPSConnection,
    timeout: float = REGISTRY_TIMEOUT_SECONDS,
) -> RegistryReply:
    """GET ``url`` over a pinned HTTPS connection (no redirects, bounded body)."""
    if not url.startswith("https://"):
        raise RegistryError(f"registry URL must use https://: {url}")
    try:
        source = validate_source_url(url, resolver)
    except CatalogError as exc:
        raise RegistryError(str(exc)) from exc
    connection = connection_factory(
        source.host, source.port, source.addresses[0], timeout
    )
    headers = {"User-Agent": "supply-radar-verify-registry", "Accept": _NPM_ACCEPT}
    try:
        connection.request("GET", source.target, headers=headers)
        response = connection.getresponse()
        body = response.read(MAX_REGISTRY_BYTES + 1)
        status = response.status
    except (OSError, http.client.HTTPException) as exc:
        raise RegistryError(f"{url}: request failed: {exc}") from exc
    finally:
        connection.close()
    if len(body) > MAX_REGISTRY_BYTES:
        raise RegistryError(f"{url}: response exceeds {MAX_REGISTRY_BYTES} bytes")
    return RegistryReply(status, body)


# --------------------------------------------------------------------------- #
# Candidate selection
# --------------------------------------------------------------------------- #


def registry_url(ecosystem: str, name: str) -> str | None:
    """Return the metadata URL of ``name``, or ``None`` for unsafe names."""
    if ecosystem == "pypi" and _PYPI_NAME.match(name):
        return PYPI_URL.format(name=name)
    if ecosystem == "npm" and _NPM_NAME.match(name):
        return NPM_URL.format(name=quote(name, safe="@"))
    return None


def _custom_index(node: DependencyNode) -> bool:
    """``True`` when the node resolves from a non-public (private) index."""
    source = (node.source or "").lower()
    return "://" in source and not any(m in source for m in _PUBLIC_HOST_MARKERS)


def verifiable(node: DependencyNode, roots: frozenset[str]) -> bool:
    """Registry-sourced, non-root PyPI/npm package with a safe name."""
    return (
        node.id not in roots
        and node.depth > 0
        and node.direct_url is None
        and not _custom_index(node)
        and registry_url(node.ecosystem, node.name) is not None
    )


# --------------------------------------------------------------------------- #
# Verdicts
# --------------------------------------------------------------------------- #

Verdict = tuple[str, SeverityLevel, str]


def _normalize(name: str) -> str:
    return _SEPARATORS.sub("-", name).lower()


def _mapping(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def pypi_verdict(node: DependencyNode, payload: dict[str, Any]) -> Verdict | None:
    """Compare a locked PyPI package against its ``/pypi/<name>/json`` metadata."""
    upstream = str(_mapping(payload.get("info")).get("name") or node.name)
    if _normalize(upstream) != _normalize(node.name):
        return ("registry_name_mismatch", "high", f"PyPI returned '{upstream}'.")
    if node.version is None:
        return None
    files = _mapping(payload.get("releases")).get(node.version)
    if not isinstance(files, list):
        return (
            "version_not_published",
            "high",
            f"PyPI has no release {node.version} of '{node.name}'.",
        )
    return _yanked_verdict(files)


def _yanked_verdict(files: list[Any]) -> Verdict | None:
    """``yanked_release`` when every distribution file of a release is yanked."""
    yanked = [f for f in files if isinstance(f, dict) and f.get("yanked") is True]
    if not files or len(yanked) != len(files):
        return None
    reason = str(yanked[0].get("yanked_reason") or "no reason given")
    return ("yanked_release", "medium", f"Release yanked on PyPI: {reason}.")


def npm_verdict(node: DependencyNode, payload: dict[str, Any]) -> Verdict | None:
    """Compare a locked npm package against its registry packument."""
    upstream = str(payload.get("name") or node.name)
    if upstream.lower() != node.name.lower():
        return ("registry_name_mismatch", "high", f"npm returned '{upstream}'.")
    if "unpublished" in _mapping(payload.get("time")):
        return ("unregistered_package", "high", "Package was unpublished from npm.")
    if node.version is None:
        return None
    manifest = _mapping(payload.get("versions")).get(node.version)
    if not isinstance(manifest, dict):
        return (
            "version_not_published",
            "high",
            f"npm has no version {node.version} of '{node.name}'.",
        )
    deprecated = manifest.get("deprecated")
    if isinstance(deprecated, str) and deprecated.strip():
        return ("deprecated_release", "low", f"Deprecated: {deprecated.strip()}")
    return None


_VERDICTS: dict[str, Callable[[DependencyNode, dict[str, Any]], Verdict | None]] = {
    "pypi": pypi_verdict,
    "npm": npm_verdict,
}


def _finding(node: DependencyNode, verdict: Verdict, url: str) -> SecurityFinding:
    signal, severity, detail = verdict
    label = f"{node.name}@{node.version}" if node.version else node.name
    return SecurityFinding(
        id=f"{_CATEGORY}:{node.id}",
        category=_CATEGORY,
        severity=severity,
        signal=signal,
        package=node.name,
        ecosystem=node.ecosystem,
        node_id=node.id,
        title=f"Registry verification: {label} ({signal.replace('_', ' ')})",
        evidence=(detail, f"Checked {url}"),
        remediation=(
            f"Confirm '{node.name}' is the intended public package and version; "
            "remove hallucinated or unpublished names and re-lock against "
            "published, non-yanked releases."
        ),
    )


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class _Lookup:
    fetcher: RegistryFetcher
    cache: dict[str, RegistryReply | str]

    def get(self, url: str) -> RegistryReply | str:
        """Fetch ``url`` once; failures are cached as an error message."""
        if url not in self.cache:
            try:
                self.cache[url] = self.fetcher(url)
            except RegistryError as exc:
                self.cache[url] = str(exc)
        return self.cache[url]


def _decode(reply: RegistryReply) -> dict[str, Any] | None:
    try:
        payload = json.loads(reply.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return None
    return payload if isinstance(payload, dict) else None


def verify_node(
    node: DependencyNode, lookup: _Lookup
) -> tuple[SecurityFinding | None, str | None]:
    """Return ``(finding, warning)`` for one verifiable node."""
    url = str(registry_url(node.ecosystem, node.name))
    reply = lookup.get(url)
    if isinstance(reply, str):
        return None, f"Registry verification skipped for {node.id}: {reply}"
    if reply.status == 404:
        detail = f"{node.ecosystem} registry has no package '{node.name}' (HTTP 404)."
        return _finding(node, ("unregistered_package", "high", detail), url), None
    payload = _decode(reply) if reply.status == 200 else None
    if payload is None:
        return None, f"Registry verification inconclusive for {node.id}: " + (
            f"HTTP {reply.status}" if reply.status != 200 else "invalid JSON"
        )
    verdict = _VERDICTS[node.ecosystem](node, payload)
    return (None if verdict is None else _finding(node, verdict, url)), None


def verify_registry(
    analysis: AnalyzeResponse,
    fetcher: RegistryFetcher | None = None,
    max_packages: int = MAX_VERIFIED_PACKAGES,
) -> AnalyzeResponse:
    """Return ``analysis`` with ``registry_verification`` findings merged in.

    Only called for ``--verify-registry``. ``fetcher`` defaults to
    :func:`https_registry_get`; tests inject an in-memory fake.
    """
    lookup = _Lookup(fetcher or https_registry_get, {})
    roots = frozenset(analysis.roots)
    candidates = [node for node in analysis.nodes if verifiable(node, roots)]
    findings: list[SecurityFinding] = []
    warnings: list[str] = []
    for node in candidates[:max_packages]:
        finding, warning = verify_node(node, lookup)
        findings.extend([finding] if finding else [])
        warnings.extend([warning] if warning else [])
    warnings.append(_summary(len(candidates), max_packages, len(lookup.cache)))
    return _merge(analysis, findings, warnings)


def _summary(candidates: int, max_packages: int, requests: int) -> str:
    checked = min(candidates, max_packages)
    skipped = candidates - checked
    note = f"; {skipped} over the {max_packages}-package cap skipped" if skipped else ""
    return (
        f"Registry verification: checked {checked} PyPI/npm package(s) with "
        f"{requests} registry request(s){note}."
    )


def _merge(
    analysis: AnalyzeResponse,
    findings: Sequence[SecurityFinding],
    warnings: Sequence[str],
) -> AnalyzeResponse:
    return analysis.model_copy(
        update={
            "findings": sort_findings([*analysis.findings, *findings]),
            "warnings": (*analysis.warnings, *warnings),
        }
    )
