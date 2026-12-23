"""Offline tests for custom OSV bundles, trusted catalogs, and ``catalog sync``.

No test performs real network access: remote fetches go through injected
resolvers/fetchers, and ``check`` runs with sockets disabled.
"""

from __future__ import annotations

import http.client
import io
import json
import os
import socket
import zipfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
import yaml

from supply_radar.cli import EXIT_OK, EXIT_USAGE, main
from supply_radar.engine.scenarios import get_scenario
from supply_radar.engine.service import analyze_content
from supply_radar.schemas import AnalyzeResponse
from supply_radar.secops import catalog as catalog_module
from supply_radar.secops import catalog_sync, osv_bundle
from supply_radar.secops.audit import (
    DEFAULT_CATALOGS,
    AuditCatalogs,
    load_audit_catalogs,
)
from supply_radar.secops.catalog import (
    CATALOG_DIR,
    TRUSTED_PACKAGES_FILE,
    CatalogError,
    load_trusted_catalog,
    trusted_catalog,
)
from supply_radar.secops.catalog_sync import (
    OSV_BUNDLE_FILE,
    TRUSTED_CATALOG_FILE,
    PinnedHTTPSConnection,
    SourceUrl,
    SyncError,
    Transport,
    atomic_write,
    https_fetch,
    is_public_address,
    sync_osv,
    sync_trusted,
    system_resolver,
    validate_source_url,
)
from supply_radar.secops.osv import advisory_database
from supply_radar.secops.osv_bundle import (
    Document,
    collect_advisories,
    load_osv_bundle,
    load_osv_catalog,
)
from supply_radar.secops.slopsquatting import assess_name, check_packages

CaptureFixture = pytest.CaptureFixture[str]
PUBLIC_IP = "93.184.215.14"


# --------------------------------------------------------------------------- #
# Fixtures and helpers
# --------------------------------------------------------------------------- #


@pytest.fixture(autouse=True)
def _no_env_overrides(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("SUPPLY_OSV_BUNDLE", raising=False)
    monkeypatch.delenv("SUPPLY_TRUSTED_CATALOG", raising=False)
    monkeypatch.chdir(tmp_path)


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make any socket creation or DNS lookup fail loudly."""

    def _blocked(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)


def _record(
    advisory_id: str,
    name: str,
    ecosystem: str = "npm",
    fixed: str = "4.7.7",
    modified: str = "2026-01-01T00:00:00Z",
) -> dict[str, Any]:
    return {
        "id": advisory_id,
        "modified": modified,
        "summary": f"{advisory_id} summary",
        "affected": [
            {
                "package": {"ecosystem": ecosystem, "name": name},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": fixed}],
                    }
                ],
            }
        ],
        "database_specific": {"severity": "HIGH"},
    }


def _write_json(path: Path, data: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _zip_bytes(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def _bundled_trusted_data() -> dict[str, Any]:
    raw = (CATALOG_DIR / TRUSTED_PACKAGES_FILE).read_text(encoding="utf-8")
    data: dict[str, Any] = yaml.safe_load(raw)
    return data


def _custom_trusted(path: Path, extra_pypi: Sequence[str], version: str) -> Path:
    data = _bundled_trusted_data()
    data["version"] = version
    pypi = data["ecosystems"]["pypi"]
    pypi["packages"] = [*pypi["packages"], *extra_pypi]
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def _scenario(scenario_id: str, catalogs: AuditCatalogs) -> AnalyzeResponse:
    scenario = get_scenario(scenario_id)
    assert scenario is not None
    return analyze_content(
        scenario.content, scenario.input_format, scenario.filename, catalogs
    )


def _write_scenario(scenario_id: str, directory: Path) -> Path:
    scenario = get_scenario(scenario_id)
    assert scenario is not None
    path = directory / scenario.filename
    path.write_text(scenario.content, encoding="utf-8")
    return path


def _name_findings(analysis: AnalyzeResponse) -> set[str]:
    return {
        finding.package
        for finding in analysis.findings
        if finding.category in {"typosquatting", "ai_slopsquatting"}
    }


def _advisories(analysis: AnalyzeResponse) -> set[str]:
    return {v.advisory_id for v in analysis.vulnerabilities}


# --------------------------------------------------------------------------- #
# Custom trusted catalog
# --------------------------------------------------------------------------- #


def test_custom_trusted_catalog_overrides_without_mutating_default(
    tmp_path: Path,
) -> None:
    path = _custom_trusted(tmp_path / "t.yaml", ["reqeusts"], "custom-1")
    custom = load_trusted_catalog(path)
    catalogs = load_audit_catalogs(trusted_catalog=path)
    assert catalogs.trusted == custom and catalogs.advisories is None

    customized = _scenario("ai-slopsquatting-python", catalogs)
    default = _scenario("ai-slopsquatting-python", DEFAULT_CATALOGS)
    assert "reqeusts" not in _name_findings(customized)
    assert "reqeusts" in _name_findings(default)
    assert "fastapi-jwt-helper" in _name_findings(customized)

    assert assess_name("pypi", "reqeusts", custom).trusted
    assert not assess_name("pypi", "reqeusts").trusted
    assert check_packages("pypi", ["reqeusts"], custom).catalog_version == "custom-1"
    assert check_packages("pypi", ["reqeusts"]).catalog_version == (
        trusted_catalog().version
    )


def test_trusted_catalog_hash_is_content_based(tmp_path: Path) -> None:
    first = load_trusted_catalog(_custom_trusted(tmp_path / "a.yaml", [], "v"))
    second = load_trusted_catalog(_custom_trusted(tmp_path / "b.yaml", [], "v"))
    other = load_trusted_catalog(_custom_trusted(tmp_path / "c.yaml", ["x"], "v"))
    assert first is not second
    assert first == second and hash(first) == hash(second)
    assert first.fingerprint != other.fingerprint


def test_invalid_trusted_catalogs_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(CatalogError, match="not found"):
        load_trusted_catalog(tmp_path / "missing.yaml")
    bad_schema = tmp_path / "schema.yaml"
    bad_schema.write_text("version: '1'\n", encoding="utf-8")
    with pytest.raises(CatalogError, match="Invalid trusted package catalog"):
        load_trusted_catalog(bad_schema)
    bad_yaml = tmp_path / "syntax.yaml"
    bad_yaml.write_text("a: [unclosed\n", encoding="utf-8")
    with pytest.raises(CatalogError, match="Cannot read catalog"):
        load_trusted_catalog(bad_yaml)
    monkeypatch.setattr(catalog_module, "MAX_CUSTOM_CATALOG_BYTES", 4)
    with pytest.raises(CatalogError, match="limit is 4 bytes"):
        load_trusted_catalog(bad_schema)


def test_trusted_catalog_stat_error_is_catalog_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _custom_trusted(tmp_path / "t.yaml", [], "v")

    def _boom(_self: Path, **_kwargs: object) -> object:
        raise PermissionError("denied")

    monkeypatch.setattr(Path, "stat", _boom)
    with pytest.raises(CatalogError, match="denied"):
        load_trusted_catalog(path)


# --------------------------------------------------------------------------- #
# Custom OSV bundles
# --------------------------------------------------------------------------- #


def test_osv_bundle_file_in_catalog_format_keeps_version(tmp_path: Path) -> None:
    path = _write_json(
        tmp_path / "bundle.json",
        {
            "catalog_version": "mirror-7",
            "advisories": [_record("TEST-0001", "handlebars")],
        },
    )
    database = load_osv_bundle(path)
    assert database.catalog.catalog_version == "mirror-7"
    assert database is load_osv_bundle(path)
    assert database is not advisory_database()

    analysis = _scenario("npm-transitive-pollution", AuditCatalogs(advisories=database))
    assert _advisories(analysis) == {"TEST-0001"}
    default = _scenario("npm-transitive-pollution", DEFAULT_CATALOGS)
    assert "GHSA-f2jv-r9rf-7988" in _advisories(default)


def test_osv_bundle_single_record_and_list_files(tmp_path: Path) -> None:
    single = _write_json(tmp_path / "one.json", _record("TEST-0001", "handlebars"))
    listed = _write_json(
        tmp_path / "many.json",
        [_record("TEST-0002", "minimist"), _record("TEST-0003", "async")],
    )
    assert load_osv_catalog(single).catalog_version == "custom:one.json"
    ids = [a.id for a in load_osv_catalog(listed).advisories]
    assert ids == ["TEST-0002", "TEST-0003"]


def test_osv_bundle_directory_merges_and_dedupes(tmp_path: Path) -> None:
    root = tmp_path / "osv"
    _write_json(root / "a.json", _record("TEST-1", "handlebars", fixed="4.7.0"))
    _write_json(
        root / "nested" / "b.json",
        _record("TEST-1", "handlebars", modified="2026-06-01T00:00:00Z"),
    )
    _write_json(root / "nested" / "c.json", _record("TEST-2", "minimist", fixed="9"))
    (root / "notes.txt").write_text("ignored", encoding="utf-8")
    catalog = load_osv_catalog(root)
    assert catalog.catalog_version == "custom:osv"
    assert [a.id for a in catalog.advisories] == ["TEST-1", "TEST-2"]
    assert catalog.advisories[0].modified == "2026-06-01T00:00:00Z"

    analysis = _scenario(
        "npm-transitive-pollution", AuditCatalogs(advisories=load_osv_bundle(root))
    )
    assert _advisories(analysis) == {"TEST-1", "TEST-2"}


def test_osv_bundle_zip_archive(tmp_path: Path) -> None:
    path = tmp_path / "all.zip"
    path.write_bytes(
        _zip_bytes(
            {
                "TEST-9.json": json.dumps(_record("TEST-9", "handlebars")).encode(),
                "README.md": b"skip me",
            }
        )
    )
    catalog = load_osv_catalog(path)
    assert [a.id for a in catalog.advisories] == ["TEST-9"]


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        (b"{not json", "invalid JSON"),
        (b"42", "expected an OSV record"),
        (json.dumps({"id": "X", "affected": []}).encode(), "invalid OSV advisory"),
        (
            json.dumps({"catalog_version": "", "advisories": []}).encode(),
            "Invalid OSV advisory catalog",
        ),
    ],
)
def test_invalid_osv_documents_fail_closed(
    tmp_path: Path, payload: bytes, message: str
) -> None:
    path = tmp_path / "bad.json"
    path.write_bytes(payload)
    with pytest.raises(CatalogError, match=message):
        load_osv_bundle(path)


def test_osv_bundle_path_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(CatalogError, match="not found"):
        load_osv_catalog(tmp_path / "missing.json")
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(CatalogError, match="no valid advisories"):
        load_osv_catalog(empty)
    bad_zip = tmp_path / "bad.zip"
    bad_zip.write_bytes(b"not a zip")
    with pytest.raises(CatalogError, match="invalid ZIP"):
        load_osv_catalog(bad_zip)
    duplicate = _write_json(
        tmp_path / "dup.json",
        {
            "catalog_version": "1",
            "advisories": [_record("D", "a"), _record("D", "b")],
        },
    )
    with pytest.raises(CatalogError, match="Duplicate OSV advisory id"):
        load_osv_catalog(duplicate)
    big = _write_json(tmp_path / "big.json", _record("B", "handlebars"))
    monkeypatch.setattr(osv_bundle, "MAX_DOCUMENT_BYTES", 8)
    with pytest.raises(CatalogError, match="limit is 8 bytes"):
        load_osv_catalog(big)


def test_osv_bundle_archive_limits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = _zip_bytes({"a.json": b"[]", "b.json": b"[]"})
    monkeypatch.setattr(osv_bundle, "MAX_ARCHIVE_MEMBERS", 1)
    with pytest.raises(CatalogError, match="more than 1 JSON members"):
        list(osv_bundle.iter_zip_documents(data, "x.zip"))
    monkeypatch.setattr(osv_bundle, "MAX_ARCHIVE_MEMBERS", 10)
    monkeypatch.setattr(osv_bundle, "MAX_ARCHIVE_UNCOMPRESSED_BYTES", 1)
    with pytest.raises(CatalogError, match="archive expands"):
        list(osv_bundle.iter_zip_documents(data, "x.zip"))
    monkeypatch.setattr(osv_bundle, "MAX_ARCHIVE_UNCOMPRESSED_BYTES", 1 << 20)
    monkeypatch.setattr(osv_bundle, "MAX_DOCUMENT_BYTES", 1)
    with pytest.raises(CatalogError, match="member exceeds size limit"):
        list(osv_bundle.iter_zip_documents(data, "x.zip"))
    monkeypatch.setattr(osv_bundle, "MAX_DIRECTORY_FILES", 0)
    _write_json(tmp_path / "d" / "a.json", [])
    with pytest.raises(CatalogError, match="more than 0 JSON files"):
        load_osv_catalog(tmp_path / "d")


def test_osv_bundle_unreadable_file_and_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _write_json(tmp_path / "x.json", [])

    def _deny(_self: Path) -> bytes:
        raise PermissionError("denied")

    monkeypatch.setattr(Path, "read_bytes", _deny)
    with pytest.raises(CatalogError, match="Cannot read OSV bundle"):
        load_osv_catalog(path)

    def _scan_fails(_self: Path, _pattern: str) -> object:
        raise PermissionError("no scan")

    monkeypatch.setattr(Path, "rglob", _scan_fails)
    with pytest.raises(CatalogError, match="Cannot scan"):
        load_osv_catalog(tmp_path)


def test_collect_advisories_lenient_mode_skips_invalid_documents() -> None:
    good = Document("good", json.dumps(_record("G", "a")).encode())
    bad = Document("bad", b"{")
    bundle = Document(
        "bundle", json.dumps({"catalog_version": "v2", "advisories": []}).encode()
    )
    collected = collect_advisories([good, bad, bundle], strict=False)
    assert [a.id for a in collected.advisories] == ["G"]
    assert collected.skipped == ("bad", "bundle")
    assert collected.bundle_version is None
    with pytest.raises(CatalogError):
        collect_advisories([good, bad])


# --------------------------------------------------------------------------- #
# supply-radar check --osv-bundle / --trusted-catalog
# --------------------------------------------------------------------------- #


def _check_json(capsys: CaptureFixture, *args: str) -> tuple[int, dict[str, Any]]:
    code = main(["check", *args, "--output", "json"])
    out = capsys.readouterr().out
    return code, json.loads(out) if out else {}


@pytest.mark.usefixtures("no_network")
def test_cli_check_uses_custom_osv_bundle_file_and_directory(
    tmp_path: Path, capsys: CaptureFixture
) -> None:
    lock = _write_scenario("npm-transitive-pollution", tmp_path)
    bundle = _write_json(tmp_path / "osv.json", [_record("TEST-CLI", "handlebars")])
    directory = tmp_path / "osvdir"
    _write_json(directory / "r.json", _record("TEST-DIR", "minimist", fixed="9"))

    _, document = _check_json(capsys, str(lock), "--osv-bundle", str(bundle))
    ids = {v["advisory_id"] for v in document["analysis"]["vulnerabilities"]}
    assert ids == {"TEST-CLI"}

    _, document = _check_json(capsys, str(lock), "--osv-bundle", str(directory))
    ids = {v["advisory_id"] for v in document["analysis"]["vulnerabilities"]}
    assert ids == {"TEST-DIR"}


@pytest.mark.usefixtures("no_network")
def test_cli_check_uses_custom_trusted_catalog_with_base(
    tmp_path: Path, capsys: CaptureFixture
) -> None:
    lock = _write_scenario("ai-slopsquatting-python", tmp_path)
    trusted = _custom_trusted(
        tmp_path / "trusted.yaml", ["reqeusts", "fastapi-jwt-helper"], "custom-2"
    )
    code, document = _check_json(
        capsys,
        str(lock),
        "--base",
        str(lock),
        "--trusted-catalog",
        str(trusted),
        "--fail-on-slopsquat",
    )
    assert code == EXIT_OK
    name_categories = {"typosquatting", "ai_slopsquatting"}
    flagged = {
        f["package"]
        for f in document["analysis"]["findings"]
        if f["category"] in name_categories
    }
    assert not flagged & {"reqeusts", "fastapi-jwt-helper"}


def test_cli_check_env_defaults_and_flag_precedence(
    tmp_path: Path, capsys: CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock = _write_scenario("npm-transitive-pollution", tmp_path)
    env_bundle = _write_json(tmp_path / "env.json", [_record("TEST-ENV", "handlebars")])
    flag_bundle = _write_json(
        tmp_path / "flag.json", [_record("TEST-FLAG", "handlebars")]
    )
    monkeypatch.setenv("SUPPLY_OSV_BUNDLE", str(env_bundle))
    _, document = _check_json(capsys, str(lock))
    assert {v["advisory_id"] for v in document["analysis"]["vulnerabilities"]} == {
        "TEST-ENV"
    }
    _, document = _check_json(capsys, str(lock), "--osv-bundle", str(flag_bundle))
    assert {v["advisory_id"] for v in document["analysis"]["vulnerabilities"]} == {
        "TEST-FLAG"
    }
    monkeypatch.setenv("SUPPLY_TRUSTED_CATALOG", str(tmp_path / "missing.yaml"))
    assert main(["check", str(lock)]) == EXIT_USAGE
    assert "invalid custom catalog" in capsys.readouterr().err


@pytest.mark.parametrize("flag", ["--osv-bundle", "--trusted-catalog"])
def test_cli_check_invalid_custom_catalog_exits_2(
    tmp_path: Path, capsys: CaptureFixture, flag: str
) -> None:
    lock = _write_scenario("npm-transitive-pollution", tmp_path)
    bad = tmp_path / "bad.json"
    bad.write_text("{oops", encoding="utf-8")
    assert main(["check", str(lock), flag, str(bad)]) == EXIT_USAGE
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "supply-radar check: error: invalid custom catalog" in captured.err


@pytest.mark.usefixtures("no_network")
def test_default_check_stays_offline(tmp_path: Path, capsys: CaptureFixture) -> None:
    lock = _write_scenario("npm-transitive-pollution", tmp_path)
    code, document = _check_json(capsys, str(lock))
    assert code == EXIT_OK
    assert "GHSA-f2jv-r9rf-7988" in {
        v["advisory_id"] for v in document["analysis"]["vulnerabilities"]
    }


# --------------------------------------------------------------------------- #
# SSRF validation and transport
# --------------------------------------------------------------------------- #


def _resolver(*addresses: str) -> catalog_sync.Resolver:
    def _resolve(_host: str, _port: int) -> Sequence[str]:
        return addresses

    return _resolve


@pytest.mark.parametrize(
    ("address", "public"),
    [
        (PUBLIC_IP, True),
        ("2606:4700::6810:84e5", True),
        ("10.0.0.5", False),
        ("172.16.0.1", False),
        ("192.168.1.1", False),
        ("127.0.0.1", False),
        ("169.254.169.254", False),
        ("100.64.0.1", False),
        ("0.0.0.0", False),  # noqa: S104 - asserting it is rejected
        ("224.0.0.1", False),
        ("::1", False),
        ("fe80::1%eth0", False),
        ("fd00::1", False),
        ("::ffff:127.0.0.1", False),
        ("::ffff:169.254.169.254", False),
        ("not-an-ip", False),
    ],
)
def test_is_public_address(address: str, public: bool) -> None:
    assert is_public_address(address) is public


@pytest.mark.parametrize(
    ("url", "message"),
    [
        ("http://example.com/all.zip", "must use https"),
        ("ftp://example.com/all.zip", "must use https"),
        ("https://user:pw@example.com/x", "credentials"),
        ("https:///nohost", "no host"),
        ("https://example.com:99999/x", "invalid port"),
    ],
)
def test_validate_source_url_rejects_unsafe_urls(url: str, message: str) -> None:
    with pytest.raises(SyncError, match=message):
        validate_source_url(url, _resolver(PUBLIC_IP))


@pytest.mark.parametrize(
    "addresses",
    [("169.254.169.254",), ("127.0.0.1",), (PUBLIC_IP, "10.0.0.1"), ()],
)
def test_validate_source_url_blocks_private_resolution(
    addresses: tuple[str, ...],
) -> None:
    with pytest.raises(SyncError, match="SSRF guard"):
        validate_source_url("https://mirror.example/all.zip", _resolver(*addresses))


def test_validate_source_url_accepts_public_https_and_file() -> None:
    source = validate_source_url(
        "https://mirror.example:8443/osv/all.zip?v=1", _resolver(PUBLIC_IP)
    )
    assert (source.host, source.port, source.target) == (
        "mirror.example",
        8443,
        "/osv/all.zip?v=1",
    )
    assert source.addresses == (PUBLIC_IP,)
    local = validate_source_url("file:///tmp/my%20mirror/all.zip")
    assert local.local_path == Path("/tmp/my mirror/all.zip")  # noqa: S108


def test_system_resolver(monkeypatch: pytest.MonkeyPatch) -> None:
    infos = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC_IP, 443)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC_IP, 443)),
    ]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_k: infos)
    assert list(system_resolver("mirror.example", 443)) == [PUBLIC_IP]

    def _fail(*_args: object, **_kwargs: object) -> object:
        raise socket.gaierror("no such host")

    monkeypatch.setattr(socket, "getaddrinfo", _fail)
    with pytest.raises(SyncError, match="cannot resolve"):
        system_resolver("missing.example", 443)


class _FakeResponse:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self.reason = "OK" if status == 200 else "Nope"
        self._body = body

    def read(self, amount: int) -> bytes:
        return self._body[:amount]


class _FakeConnection:
    instances: list[_FakeConnection] = []

    def __init__(self, host: str, port: int, address: str, timeout: float) -> None:
        self.args = (host, port, address, timeout)
        self.requests: list[tuple[str, str]] = []
        self.closed = False
        self.status = 200
        self.body = b"payload"
        self.error: Exception | None = None
        _FakeConnection.instances.append(self)

    def request(self, method: str, target: str, headers: dict[str, str]) -> None:
        if self.error is not None:
            raise self.error
        self.requests.append((method, target))

    def getresponse(self) -> _FakeResponse:
        return _FakeResponse(self.status, self.body)

    def close(self) -> None:
        self.closed = True


def _factory(
    status: int = 200, body: bytes = b"payload", error: Exception | None = None
) -> Any:
    def _make(host: str, port: int, address: str, timeout: float) -> _FakeConnection:
        connection = _FakeConnection(host, port, address, timeout)
        connection.status, connection.body, connection.error = status, body, error
        return connection

    return _make


def _source() -> SourceUrl:
    return validate_source_url("https://mirror.example/a.zip", _resolver(PUBLIC_IP))


def test_https_fetch_pins_validated_address() -> None:
    _FakeConnection.instances.clear()
    data = https_fetch(_source(), 100, connection_factory=_factory(), timeout=5.0)
    assert data == b"payload"
    connection = _FakeConnection.instances[-1]
    assert connection.args == ("mirror.example", 443, PUBLIC_IP, 5.0)
    assert connection.requests == [("GET", "/a.zip")]
    assert connection.closed


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"status": 302}, "HTTP 302"),
        ({"body": b"x" * 11}, "exceeds 10 bytes"),
        ({"error": OSError("reset")}, "request failed"),
        ({"error": http.client.BadStatusLine("bad")}, "request failed"),
    ],
)
def test_https_fetch_errors(kwargs: dict[str, Any], message: str) -> None:
    with pytest.raises(SyncError, match=message):
        https_fetch(_source(), 10, connection_factory=_factory(**kwargs))


def test_pinned_connection_keeps_hostname_for_tls() -> None:
    connection = PinnedHTTPSConnection("mirror.example", 443, PUBLIC_IP, 3.0)
    assert connection.host == "mirror.example"
    assert connection.timeout == 3.0
    connection.close()


# --------------------------------------------------------------------------- #
# catalog sync
# --------------------------------------------------------------------------- #


class _RecordingFetch:
    def __init__(self, payload: bytes) -> None:
        self.payload = payload
        self.urls: list[str] = []

    def __call__(self, source: SourceUrl, max_bytes: int) -> bytes:
        self.urls.append(source.url)
        return self.payload


def _osv_zip() -> bytes:
    return _zip_bytes(
        {
            "PYSEC-1.json": json.dumps(
                _record("PYSEC-1", "Requests", "PyPI", fixed="2.0")
            ).encode(),
            "GHSA-npm.json": json.dumps(_record("GHSA-npm", "handlebars")).encode(),
            "broken.json": b"{",
        }
    )


def test_sync_osv_validates_filters_and_writes_atomically(tmp_path: Path) -> None:
    fetch = _RecordingFetch(_osv_zip())
    transport = Transport(resolver=_resolver(PUBLIC_IP), fetch=fetch)
    report = sync_osv(
        ecosystems=["pypi"],
        source_urls=[],
        output_dir=tmp_path / "out",
        transport=transport,
    )
    assert fetch.urls == [
        "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
    ]
    assert report.written and report.entries == 1
    assert report.catalog_version == "osv-mirror:2026-01-01T00:00:00Z"
    assert report.skipped == (f"{fetch.urls[0]}!broken.json",)
    output = tmp_path / "out" / OSV_BUNDLE_FILE
    assert report.output == output
    assert [a.id for a in load_osv_catalog(output).advisories] == ["PYSEC-1"]
    assert list((tmp_path / "out").iterdir()) == [output]


def test_sync_osv_dry_run_and_plain_json_source(tmp_path: Path) -> None:
    payload = json.dumps([_record("A-1", "handlebars")]).encode()
    transport = Transport(resolver=_resolver(PUBLIC_IP), fetch=_RecordingFetch(payload))
    report = sync_osv(
        ecosystems=[],
        source_urls=["https://mirror.example/osv.json"],
        output_dir=tmp_path / "out",
        dry_run=True,
        transport=transport,
    )
    assert not report.written and report.entries == 1
    assert not (tmp_path / "out").exists()


def test_sync_osv_blocks_ssrf_before_fetching(tmp_path: Path) -> None:
    fetch = _RecordingFetch(b"")
    transport = Transport(resolver=_resolver("169.254.169.254"), fetch=fetch)
    with pytest.raises(SyncError, match="SSRF guard"):
        sync_osv(
            ecosystems=["npm"],
            source_urls=["https://metadata.example/latest"],
            output_dir=tmp_path,
            transport=transport,
        )
    assert fetch.urls == []


def test_sync_osv_argument_errors(tmp_path: Path) -> None:
    transport = Transport(resolver=_resolver(PUBLIC_IP), fetch=_RecordingFetch(b"[]"))
    with pytest.raises(SyncError, match="unsupported OSV ecosystem"):
        sync_osv(
            ecosystems=["cobol"],
            source_urls=[],
            output_dir=tmp_path,
            transport=transport,
        )
    with pytest.raises(SyncError, match="needs --ecosystem or --source-url"):
        sync_osv(
            ecosystems=[], source_urls=[], output_dir=tmp_path, transport=transport
        )
    with pytest.raises(CatalogError, match="no valid advisories"):
        sync_osv(
            ecosystems=["Go"], source_urls=[], output_dir=tmp_path, transport=transport
        )


def test_osv_source_urls_encode_ecosystem_names() -> None:
    names = catalog_sync.resolve_ecosystems(["github-actions", "cargo", "PyPI", "pypi"])
    assert names == ("GitHub Actions", "crates.io", "PyPI")
    urls = catalog_sync.osv_source_urls(names, [])
    assert urls[0].endswith("/GitHub%20Actions/all.zip")


def test_sync_trusted_validates_before_writing(tmp_path: Path) -> None:
    good = _custom_trusted(tmp_path / "src.yaml", ["internal-lib"], "remote-1")
    payload = good.read_bytes()
    transport = Transport(resolver=_resolver(PUBLIC_IP), fetch=_RecordingFetch(payload))
    report = sync_trusted(
        source_urls=["https://mirror.example/trusted.yaml"],
        output_dir=tmp_path / "out",
        transport=transport,
    )
    output = tmp_path / "out" / TRUSTED_CATALOG_FILE
    assert report.written and report.catalog_version == "remote-1"
    assert output.read_bytes() == payload
    assert load_trusted_catalog(output).version == "remote-1"
    assert report.entries > 0


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        (b"\xff\xfe", "invalid YAML"),
        (b"a: [unclosed", "invalid YAML"),
        (b"version: '1'\n", "Invalid trusted package catalog"),
    ],
)
def test_sync_trusted_rejects_invalid_payload(
    tmp_path: Path, payload: bytes, message: str
) -> None:
    target = tmp_path / "out" / TRUSTED_CATALOG_FILE
    target.parent.mkdir()
    target.write_text("previous", encoding="utf-8")
    transport = Transport(resolver=_resolver(PUBLIC_IP), fetch=_RecordingFetch(payload))
    with pytest.raises(SyncError, match=message):
        sync_trusted(
            source_urls=["https://mirror.example/t.yaml"],
            output_dir=tmp_path / "out",
            transport=transport,
        )
    assert target.read_text(encoding="utf-8") == "previous"


def test_sync_trusted_requires_exactly_one_source(tmp_path: Path) -> None:
    with pytest.raises(SyncError, match="exactly one"):
        sync_trusted(source_urls=[], output_dir=tmp_path)


def test_atomic_write_failures_leave_no_temp_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    with pytest.raises(SyncError, match="cannot write"):
        atomic_write(blocker / "child.json", b"{}")

    def _replace_fails(_src: object, _dst: object) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr(os, "replace", _replace_fails)
    with pytest.raises(SyncError, match="replace failed"):
        atomic_write(tmp_path / "out" / "a.json", b"{}")
    assert list((tmp_path / "out").iterdir()) == []


def test_local_source_errors(tmp_path: Path) -> None:
    transport = Transport(resolver=_resolver(PUBLIC_IP))
    with pytest.raises(SyncError, match="cannot read"):
        catalog_sync.fetch_source((tmp_path / "missing.zip").as_uri(), transport, 1024)
    big = tmp_path / "big.json"
    big.write_bytes(b"x" * 20)
    with pytest.raises(SyncError, match="exceeds 10 bytes"):
        catalog_sync.fetch_source(big.as_uri(), transport, 10)


# --------------------------------------------------------------------------- #
# supply-radar catalog sync (CLI)
# --------------------------------------------------------------------------- #


@pytest.mark.usefixtures("no_network")
def test_cli_catalog_sync_file_source_round_trips_into_check(
    tmp_path: Path, capsys: CaptureFixture
) -> None:
    mirror = tmp_path / "mirror.zip"
    mirror.write_bytes(_osv_zip())
    out = tmp_path / "catalogs"
    code = main(
        [
            "catalog",
            "sync",
            "--ecosystem",
            "npm",
            "--source-url",
            mirror.as_uri(),
            "--output-dir",
            str(out),
        ]
    )
    stdout = capsys.readouterr().out
    assert code == EXIT_OK
    assert "Wrote: osv catalog osv-mirror:" in stdout
    assert "Skipped invalid documents: 1" in stdout

    lock = _write_scenario("npm-transitive-pollution", tmp_path)
    _, document = _check_json(
        capsys, str(lock), "--osv-bundle", str(out / OSV_BUNDLE_FILE)
    )
    ids = {v["advisory_id"] for v in document["analysis"]["vulnerabilities"]}
    assert ids == {"GHSA-npm"}


@pytest.mark.usefixtures("no_network")
def test_cli_catalog_sync_trusted_dry_run(
    tmp_path: Path, capsys: CaptureFixture
) -> None:
    source = _custom_trusted(tmp_path / "t.yaml", [], "cli-1")
    out = tmp_path / "catalogs"
    code = main(
        [
            "catalog",
            "sync",
            "--kind",
            "trusted",
            "--source-url",
            source.as_uri(),
            "--output-dir",
            str(out),
            "--dry-run",
        ]
    )
    assert code == EXIT_OK
    assert "dry run, nothing written" in capsys.readouterr().out
    assert not out.exists()


@pytest.mark.parametrize(
    "argv",
    [
        ["catalog", "sync", "--source-url", "http://example.com/all.zip"],
        ["catalog", "sync", "--kind", "trusted"],
        ["catalog"],
    ],
)
def test_cli_catalog_sync_usage_errors(argv: list[str], capsys: CaptureFixture) -> None:
    assert main(argv) == EXIT_USAGE
    assert "error" in capsys.readouterr().err
