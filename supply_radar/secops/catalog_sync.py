"""Explicit, opt-in refresh of offline OSV bundles and trusted catalogs.

This module backs ``supply-radar catalog sync`` and is the *only* code path in
SupplyRadar that may touch the network. It is never imported or invoked by
``supply-radar check``, the HTTP API, the MCP server, or application startup.

Safety properties:

* Remote sources must be ``https://`` URLs without credentials. Every resolved
  address must be globally routable: private, loopback, link-local (including
  the ``169.254.169.254`` cloud metadata endpoint), CGNAT, multicast, reserved,
  and unspecified addresses are rejected (SSRF guard). The connection is pinned
  to the validated address (TLS still verifies the hostname), so a DNS rebind
  between validation and connect cannot redirect it. Redirects are refused.
* ``file://`` URLs read local mirrors/fixtures for air-gapped use and tests.
* Downloads are size-bounded; ZIP archives are read in memory, never extracted.
* Payloads are validated with Pydantic v2 *before* the target file is replaced
  atomically (temp file in the same directory, ``fsync``, ``os.replace``).
* The transport (resolver and fetcher) is injectable for offline tests.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import socket
import ssl
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote, urlsplit

import yaml

from supply_radar.secops.catalog import (
    MAX_CUSTOM_CATALOG_BYTES,
    CatalogError,
    TrustedCatalog,
    parse_trusted_catalog,
)
from supply_radar.secops.ecosystems import canonical_ecosystem
from supply_radar.secops.osv import OsvAdvisory, OsvCatalog, parse_osv_catalog
from supply_radar.secops.osv_bundle import (
    Document,
    build_catalog,
    collect_advisories,
    iter_zip_documents,
    merge_advisories,
)

OSV_DUMP_URL = "https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/all.zip"
OSV_ECOSYSTEMS: tuple[str, ...] = (
    "PyPI",
    "npm",
    "Go",
    "crates.io",
    "Maven",
    "NuGet",
    "RubyGems",
    "Packagist",
    "Pub",
    "Hex",
    "GitHub Actions",
)
OSV_BUNDLE_FILE = "osv_bundle.json"
TRUSTED_CATALOG_FILE = "trusted_catalog.yaml"
DEFAULT_OUTPUT_DIR = Path(".supply-radar") / "catalogs"
MAX_DOWNLOAD_BYTES = 512 * 1024 * 1024
DEFAULT_TIMEOUT_SECONDS = 60.0

Resolver = Callable[[str, int], Sequence[str]]


class SyncError(CatalogError):
    """Raised when a sync source is disallowed, unreachable, or invalid."""


@dataclass(frozen=True, slots=True)
class SourceUrl:
    """A validated sync source: a local ``file://`` path or a pinned HTTPS URL."""

    url: str
    scheme: str
    host: str = ""
    port: int = 443
    target: str = "/"
    addresses: tuple[str, ...] = ()
    local_path: Path | None = None


Fetcher = Callable[[SourceUrl, int], bytes]


# --------------------------------------------------------------------------- #
# SSRF validation
# --------------------------------------------------------------------------- #


def is_public_address(address: str) -> bool:
    """Return ``True`` only for globally routable unicast IP addresses."""
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def system_resolver(host: str, port: int) -> Sequence[str]:
    """Resolve ``host`` to its IP addresses with the system resolver."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SyncError(f"cannot resolve {host}: {exc}") from exc
    return sorted({str(info[4][0]) for info in infos})


def _host_and_port(url: str) -> tuple[str, int]:
    parts = urlsplit(url)
    if parts.username is not None or parts.password is not None:
        raise SyncError("source URL must not embed credentials")
    if not parts.hostname:
        raise SyncError(f"source URL has no host: {url}")
    try:
        return parts.hostname, parts.port or 443
    except ValueError as exc:
        raise SyncError(f"invalid port in source URL: {url}") from exc


def public_addresses(host: str, port: int, resolver: Resolver) -> tuple[str, ...]:
    """Resolve ``host`` and require every address to be public (SSRF guard)."""
    addresses = tuple(resolver(host, port))
    blocked = [address for address in addresses if not is_public_address(address)]
    if not addresses or blocked:
        raise SyncError(
            f"source host {host} resolves to non-public address(es) "
            f"{blocked or ['<none>']}; refusing request (SSRF guard)"
        )
    return addresses


def _https_source(url: str, resolver: Resolver) -> SourceUrl:
    host, port = _host_and_port(url)
    addresses = public_addresses(host, port, resolver)
    parts = urlsplit(url)
    target = parts.path or "/"
    if parts.query:
        target = f"{target}?{parts.query}"
    return SourceUrl(url, "https", host, port, target, addresses)


def validate_source_url(url: str, resolver: Resolver = system_resolver) -> SourceUrl:
    """Validate a sync source URL (``https://`` remote or ``file://`` local)."""
    scheme = urlsplit(url).scheme.lower()
    if scheme == "https":
        return _https_source(url, resolver)
    if scheme == "file":
        path = Path(unquote(urlsplit(url).path))
        return SourceUrl(url, "file", local_path=path)
    raise SyncError(f"source URL must use https:// (or file:// locally): {url}")


# --------------------------------------------------------------------------- #
# Transport
# --------------------------------------------------------------------------- #


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection to a pre-validated IP that still verifies the hostname."""

    def __init__(self, host: str, port: int, address: str, timeout: float) -> None:
        self._pinned_context = ssl.create_default_context()
        super().__init__(host, port, timeout=timeout, context=self._pinned_context)
        self._pinned_address = address

    def connect(self) -> None:  # pragma: no cover - requires a live socket
        """Open the TCP socket to the pinned address and wrap it with TLS."""
        raw = socket.create_connection((self._pinned_address, self.port), self.timeout)
        self.sock = self._pinned_context.wrap_socket(raw, server_hostname=self.host)


ConnectionFactory = Callable[[str, int, str, float], http.client.HTTPSConnection]


def https_fetch(
    source: SourceUrl,
    max_bytes: int,
    *,
    connection_factory: ConnectionFactory = PinnedHTTPSConnection,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> bytes:
    """GET a validated HTTPS source over a pinned connection (no redirects)."""
    connection = connection_factory(
        source.host, source.port, source.addresses[0], timeout
    )
    try:
        connection.request(
            "GET", source.target, headers={"User-Agent": "supply-radar-catalog-sync"}
        )
        response = connection.getresponse()
        if response.status != 200:
            raise SyncError(f"{source.url}: HTTP {response.status} {response.reason}")
        data = response.read(max_bytes + 1)
    except (OSError, http.client.HTTPException) as exc:
        raise SyncError(f"{source.url}: request failed: {exc}") from exc
    finally:
        connection.close()
    if len(data) > max_bytes:
        raise SyncError(f"{source.url}: response exceeds {max_bytes} bytes")
    return data


def _read_local(path: Path, max_bytes: int) -> bytes:
    try:
        size = path.stat().st_size
        if size > max_bytes:
            raise SyncError(f"{path}: {size} bytes exceeds {max_bytes} bytes")
        return path.read_bytes()
    except OSError as exc:
        raise SyncError(f"cannot read {path}: {exc}") from exc


@dataclass(frozen=True, slots=True)
class Transport:
    """Resolver and fetcher used by sync; both are injectable for tests."""

    resolver: Resolver = system_resolver
    fetch: Fetcher = https_fetch


def fetch_source(url: str, transport: Transport, max_bytes: int) -> bytes:
    """Validate ``url`` (SSRF guard) and return its bytes."""
    source = validate_source_url(url, transport.resolver)
    if source.local_path is not None:
        return _read_local(source.local_path, max_bytes)
    return transport.fetch(source, max_bytes)


# --------------------------------------------------------------------------- #
# Atomic write
# --------------------------------------------------------------------------- #


def atomic_write(path: Path, data: bytes) -> None:
    """Replace ``path`` atomically with ``data`` (same-directory temp file)."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(
            dir=path.parent, prefix=f".{path.name}.", suffix=".tmp"
        )
    except OSError as exc:
        raise SyncError(f"cannot write {path}: {exc}") from exc
    temp = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    except OSError as exc:
        temp.unlink(missing_ok=True)
        raise SyncError(f"cannot write {path}: {exc}") from exc


# --------------------------------------------------------------------------- #
# Sync operations
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class SyncReport:
    """Outcome of one sync run (``written`` is ``False`` on ``--dry-run``)."""

    kind: str
    output: Path
    sources: tuple[str, ...]
    catalog_version: str
    entries: int
    skipped: tuple[str, ...] = field(default=())
    written: bool = False


def resolve_ecosystems(names: Sequence[str]) -> tuple[str, ...]:
    """Map user input onto canonical OSV dump names (``pypi`` -> ``PyPI``)."""
    known = {canonical_ecosystem(name): name for name in OSV_ECOSYSTEMS}
    resolved: list[str] = []
    for name in names:
        match = known.get(canonical_ecosystem(name))
        if match is None:
            choices = ", ".join(OSV_ECOSYSTEMS)
            raise SyncError(f"unsupported OSV ecosystem {name!r}; choose: {choices}")
        resolved.append(match)
    return tuple(dict.fromkeys(resolved))


def osv_source_urls(ecosystems: Sequence[str], urls: Sequence[str]) -> tuple[str, ...]:
    """Explicit ``urls`` win; otherwise derive the public OSV dump per ecosystem."""
    if urls:
        return tuple(urls)
    if not ecosystems:
        raise SyncError("osv sync needs --ecosystem or --source-url")
    return tuple(
        OSV_DUMP_URL.format(ecosystem=name.replace(" ", "%20")) for name in ecosystems
    )


def _payload_documents(url: str, data: bytes) -> list[Document]:
    if data[:4] == b"PK\x03\x04":
        return list(iter_zip_documents(data, url))
    return [Document(url, data)]


def _in_ecosystems(advisory: OsvAdvisory, wanted: frozenset[str]) -> bool:
    return any(
        canonical_ecosystem(item.package.ecosystem) in wanted
        for item in advisory.affected
    )


def _mirror_version(advisories: Sequence[OsvAdvisory]) -> str:
    latest = max((a.modified or "" for a in advisories), default="")
    return f"osv-mirror:{latest or 'unknown'}"


def build_osv_mirror(
    payloads: Sequence[tuple[str, bytes]], ecosystems: Sequence[str]
) -> tuple[OsvCatalog, tuple[str, ...]]:
    """Validate downloaded payloads into one bundle; skip invalid records."""
    documents = [doc for url, data in payloads for doc in _payload_documents(url, data)]
    collected = collect_advisories(documents, strict=False)
    advisories = collected.advisories
    if ecosystems:
        wanted = frozenset(canonical_ecosystem(name) for name in ecosystems)
        advisories = tuple(a for a in advisories if _in_ecosystems(a, wanted))
    label = ", ".join(ecosystems) or "custom sources"
    catalog = build_catalog(
        merge_advisories(advisories),
        _mirror_version(advisories),
        f"Offline OSV mirror ({label})",
    )
    return catalog, collected.skipped


def serialize_osv_catalog(catalog: OsvCatalog) -> bytes:
    """Serialize deterministically and prove the bytes re-validate."""
    document = catalog.model_dump(mode="json", exclude_none=True)
    data = (json.dumps(document, indent=1, sort_keys=True) + "\n").encode("utf-8")
    parse_osv_catalog(json.loads(data))
    return data


def sync_osv(
    *,
    ecosystems: Sequence[str],
    source_urls: Sequence[str],
    output_dir: Path,
    dry_run: bool = False,
    transport: Transport | None = None,
) -> SyncReport:
    """Download, validate, and atomically write an offline OSV bundle."""
    active = transport or Transport()
    names = resolve_ecosystems(ecosystems)
    urls = osv_source_urls(names, source_urls)
    payloads = [(url, fetch_source(url, active, MAX_DOWNLOAD_BYTES)) for url in urls]
    catalog, skipped = build_osv_mirror(payloads, names)
    data = serialize_osv_catalog(catalog)
    output = output_dir / OSV_BUNDLE_FILE
    if not dry_run:
        atomic_write(output, data)
    return SyncReport(
        "osv",
        output,
        urls,
        catalog.catalog_version,
        len(catalog.advisories),
        skipped,
        written=not dry_run,
    )


def parse_trusted_payload(url: str, data: bytes) -> TrustedCatalog:
    """Validate downloaded YAML as a :class:`TrustedCatalog` (safe_load only)."""
    try:
        document = yaml.safe_load(data.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise SyncError(f"{url}: invalid YAML: {exc}") from exc
    try:
        return parse_trusted_catalog(document)
    except CatalogError as exc:
        raise SyncError(f"{url}: {exc}") from exc


def sync_trusted(
    *,
    source_urls: Sequence[str],
    output_dir: Path,
    dry_run: bool = False,
    transport: Transport | None = None,
) -> SyncReport:
    """Download, validate, and atomically write a trusted-package catalog."""
    if len(source_urls) != 1:
        raise SyncError("trusted sync needs exactly one --source-url")
    url = source_urls[0]
    data = fetch_source(url, transport or Transport(), MAX_CUSTOM_CATALOG_BYTES)
    catalog = parse_trusted_payload(url, data)
    output = output_dir / TRUSTED_CATALOG_FILE
    if not dry_run:
        atomic_write(output, data)
    entries = sum(len(entry.packages) for entry in catalog.ecosystems.values())
    return SyncReport(
        "trusted", output, (url,), catalog.version, entries, written=not dry_run
    )
