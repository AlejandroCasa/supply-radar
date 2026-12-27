"""Tests for the opt-in ``--verify-registry`` check (fully offline: fake transport)."""

from __future__ import annotations

import http.client
import json
import socket
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import pytest

from supply_radar.cli import (
    EXIT_OK,
    build_parser,
    main,
    registry_line,
    verify_registry_if_requested,
)
from supply_radar.engine.models import InputFormat
from supply_radar.engine.service import analyze_content
from supply_radar.exporters.sarif import to_sarif
from supply_radar.schemas import AnalyzeResponse, DependencyNode
from supply_radar.secops import registry_verify
from supply_radar.secops.registry_verify import (
    RegistryError,
    RegistryReply,
    https_registry_get,
    npm_verdict,
    pypi_verdict,
    registry_url,
    verifiable,
    verify_registry,
)

PUBLIC_IP = "151.101.0.223"


@pytest.fixture(autouse=True)
def _no_live_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail loudly if anything in this module tries to open a real socket."""

    def _blocked(*_args: object, **_kwargs: object) -> Any:
        raise AssertionError("live network access attempted during tests")

    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)


# ------------------------------------------------------------- fixtures

NPM_LOCK = {
    "name": "web",
    "version": "1.0.0",
    "lockfileVersion": 3,
    "requires": True,
    "packages": {
        "": {
            "name": "web",
            "version": "1.0.0",
            "dependencies": {
                "left-pad": "1.3.0",
                "ghost-pkg": "1.0.0",
                "@scope/util": "1.0.0",
                "private": "1.0.0",
                "gitdep": "github:acme/gitdep",
            },
        },
        "node_modules/left-pad": {
            "version": "1.3.0",
            "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
            "integrity": "sha512-a",
        },
        "node_modules/ghost-pkg": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/ghost-pkg/-/ghost-pkg-1.0.0.tgz",
            "integrity": "sha512-b",
        },
        "node_modules/@scope/util": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/@scope/util/-/util-1.0.0.tgz",
            "integrity": "sha512-c",
        },
        "node_modules/private": {
            "version": "1.0.0",
            "resolved": "https://npm.corp.example/private/-/private-1.0.0.tgz",
            "integrity": "sha512-d",
        },
        "node_modules/gitdep": {
            "version": "2.0.0",
            "resolved": "git+ssh://git@github.com/acme/gitdep.git#abc123",
        },
    },
}

LEFT_PAD = "https://registry.npmjs.org/left-pad"
GHOST = "https://registry.npmjs.org/ghost-pkg"
SCOPED = "https://registry.npmjs.org/@scope%2Futil"


def _json(payload: object, status: int = 200) -> RegistryReply:
    return RegistryReply(status, json.dumps(payload).encode("utf-8"))


def _packument(name: str, *versions: str) -> RegistryReply:
    return _json({"name": name, "versions": {v: {} for v in versions}})


class FakeRegistry:
    """In-memory registry: URL -> reply (or ``RegistryError`` to raise)."""

    def __init__(self, replies: dict[str, RegistryReply | RegistryError]) -> None:
        self.replies = replies
        self.calls: list[str] = []

    def __call__(self, url: str) -> RegistryReply:
        self.calls.append(url)
        reply = self.replies.get(url, RegistryReply(404))
        if isinstance(reply, RegistryError):
            raise reply
        return reply


def _npm_analysis() -> AnalyzeResponse:
    return analyze_content(json.dumps(NPM_LOCK), InputFormat.PACKAGE_LOCK)


def _node(**fields: object) -> DependencyNode:
    base: dict[str, object] = {
        "id": "pypi:demo@1.0.0",
        "name": "demo",
        "version": "1.0.0",
        "ecosystem": "pypi",
        "depth": 1,
        "direct": True,
        "fan_in": 1,
        "fan_out": 0,
        "transitive_reach": 1,
        "pinned": True,
    }
    base.update(fields)
    return DependencyNode.model_validate(base)


# ------------------------------------------------------ candidate selection


@pytest.mark.parametrize(
    ("ecosystem", "name", "expected"),
    [
        ("pypi", "requests", "https://pypi.org/pypi/requests/json"),
        ("pypi", "zope.interface", "https://pypi.org/pypi/zope.interface/json"),
        ("npm", "left-pad", LEFT_PAD),
        ("npm", "@scope/util", SCOPED),
        ("pypi", "../../admin", None),
        ("pypi", "a b", None),
        ("npm", "@scope/../x", None),
        ("npm", "evil?x=1", None),
        ("cargo", "serde", None),
        ("docker", "python", None),
    ],
)
def test_registry_url(ecosystem: str, name: str, expected: str | None) -> None:
    assert registry_url(ecosystem, name) == expected


def test_verifiable_skips_roots_direct_urls_private_and_other_ecosystems() -> None:
    analysis = _npm_analysis()
    roots = frozenset(analysis.roots)
    picked = {n.name for n in analysis.nodes if verifiable(n, roots)}
    assert picked == {"left-pad", "ghost-pkg", "@scope/util"}
    assert not verifiable(_node(ecosystem="cargo"), frozenset())
    assert not verifiable(_node(depth=0), frozenset())
    assert not verifiable(_node(source="https://pypi.corp.example/simple"), frozenset())
    assert verifiable(_node(source="registry+https://pypi.org/simple"), frozenset())


# ---------------------------------------------------------------- verdicts


def test_pypi_verdicts() -> None:
    node = _node(name="Demo_Pkg")
    ok = {"info": {"name": "demo-pkg"}, "releases": {"1.0.0": [{"yanked": False}]}}
    assert pypi_verdict(node, ok) is None
    assert pypi_verdict(node, {"info": {"name": "other"}}) == (
        "registry_name_mismatch",
        "high",
        "PyPI returned 'other'.",
    )
    missing = pypi_verdict(node, {"releases": {"0.9": []}})
    assert missing is not None and missing[0] == "version_not_published"
    yanked = pypi_verdict(
        node,
        {"releases": {"1.0.0": [{"yanked": True, "yanked_reason": "broken"}] * 2}},
    )
    assert yanked == ("yanked_release", "medium", "Release yanked on PyPI: broken.")
    no_reason = pypi_verdict(node, {"releases": {"1.0.0": [{"yanked": True}]}})
    assert no_reason is not None and "no reason given" in no_reason[2]
    partial = {"releases": {"1.0.0": [{"yanked": True}, {"yanked": False}]}}
    assert pypi_verdict(node, partial) is None
    assert pypi_verdict(node, {"releases": {"1.0.0": []}}) is None
    assert pypi_verdict(_node(version=None), {"releases": {}}) is None


def test_npm_verdicts() -> None:
    node = _node(name="Left-Pad", ecosystem="npm", version="1.3.0")
    assert npm_verdict(node, {"name": "left-pad", "versions": {"1.3.0": {}}}) is None
    mismatch = npm_verdict(node, {"name": "right-pad"})
    assert mismatch is not None and mismatch[0] == "registry_name_mismatch"
    gone = npm_verdict(node, {"time": {"unpublished": {"time": "2024-01-01"}}})
    assert gone == ("unregistered_package", "high", "Package was unpublished from npm.")
    missing = npm_verdict(node, {"versions": {"1.0.0": {}}})
    assert missing is not None and missing[0] == "version_not_published"
    deprecated = npm_verdict(node, {"versions": {"1.3.0": {"deprecated": " use x "}}})
    assert deprecated == ("deprecated_release", "low", "Deprecated: use x")
    assert npm_verdict(node, {"versions": {"1.3.0": {"deprecated": "  "}}}) is None
    assert npm_verdict(_node(ecosystem="npm", version=None), {}) is None


# ------------------------------------------------------------ orchestration


def test_verify_registry_merges_findings_and_warnings() -> None:
    analysis = _npm_analysis()
    fake = FakeRegistry(
        {
            LEFT_PAD: _packument("left-pad", "1.3.0"),
            SCOPED: _json(
                {"name": "@scope/util", "versions": {"1.0.0": {"deprecated": "old"}}}
            ),
        }
    )
    verified = verify_registry(analysis, fetcher=fake)
    assert sorted(fake.calls) == sorted([LEFT_PAD, GHOST, SCOPED])
    registry = {
        f.package: f for f in verified.findings if f.category == "registry_verification"
    }
    assert set(registry) == {"ghost-pkg", "@scope/util"}
    ghost = registry["ghost-pkg"]
    assert ghost.signal == "unregistered_package" and ghost.severity == "high"
    assert ghost.evidence[-1] == f"Checked {GHOST}"
    assert ghost.id == f"registry_verification:{ghost.node_id}"
    assert registry["@scope/util"].signal == "deprecated_release"
    assert verified.warnings[-1] == (
        "Registry verification: checked 3 PyPI/npm package(s) with "
        "3 registry request(s)."
    )
    # Original analysis is untouched; prior findings are preserved.
    assert not any(f.category == "registry_verification" for f in analysis.findings)
    assert set(analysis.findings) <= set(verified.findings)


def test_verify_registry_handles_errors_and_inconclusive_replies() -> None:
    fake = FakeRegistry(
        {
            LEFT_PAD: RegistryError("timed out"),
            GHOST: RegistryReply(503, b"busy"),
            SCOPED: RegistryReply(200, b"\xff not json"),
        }
    )
    verified = verify_registry(_npm_analysis(), fetcher=fake)
    assert not any(f.category == "registry_verification" for f in verified.findings)
    warnings = " | ".join(verified.warnings)
    assert "skipped for npm:left-pad@1.3.0: timed out" in warnings
    assert "inconclusive for npm:ghost-pkg@1.0.0: HTTP 503" in warnings
    assert "inconclusive for npm:@scope/util@1.0.0: invalid JSON" in warnings


def test_verify_registry_rejects_non_object_json() -> None:
    fake = FakeRegistry(
        {u: _json(["not", "an", "object"]) for u in (LEFT_PAD, GHOST, SCOPED)}
    )
    verified = verify_registry(_npm_analysis(), fetcher=fake)
    assert sum("invalid JSON" in w for w in verified.warnings) == 3


def test_verify_registry_caches_lookups_and_caps_packages() -> None:
    lock: dict[str, Any] = json.loads(json.dumps(NPM_LOCK))
    lock["packages"]["node_modules/x/node_modules/left-pad"] = {
        "version": "1.0.0",
        "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz",
        "integrity": "sha512-e",
    }
    lock["packages"]["node_modules/x"] = {
        "version": "1.0.0",
        "resolved": "https://registry.npmjs.org/x/-/x-1.0.0.tgz",
        "integrity": "sha512-f",
        "dependencies": {"left-pad": "1.0.0"},
    }
    lock["packages"][""]["dependencies"]["x"] = "1.0.0"
    analysis = analyze_content(json.dumps(lock), InputFormat.PACKAGE_LOCK)
    fake = FakeRegistry({LEFT_PAD: _packument("left-pad", "1.3.0")})
    verified = verify_registry(analysis, fetcher=fake)
    assert fake.calls.count(LEFT_PAD) == 1
    stale = [
        f
        for f in verified.findings
        if f.category == "registry_verification" and f.package == "left-pad"
    ]
    assert [f.signal for f in stale] == ["version_not_published"]

    capped = verify_registry(analysis, fetcher=FakeRegistry({}), max_packages=2)
    assert capped.warnings[-1].endswith("; 3 over the 2-package cap skipped.")


def test_verify_registry_defaults_to_pinned_https_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    def fake_get(url: str) -> RegistryReply:
        calls.append(url)
        return RegistryReply(404)

    monkeypatch.setattr(registry_verify, "https_registry_get", fake_get)
    verify_registry(_npm_analysis())
    assert sorted(calls) == sorted([LEFT_PAD, GHOST, SCOPED])


def test_pypi_end_to_end_verification() -> None:
    lock = """\
version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "requests" }, { name = "internal" }]

[[package]]
name = "requests"
version = "2.31.0"
source = { registry = "https://pypi.org/simple" }
wheels = [{ url = "https://files.pythonhosted.org/r.whl", hash = "sha256:aa" }]

[[package]]
name = "internal"
version = "1.0.0"
source = { registry = "https://pypi.corp.example/simple" }
wheels = [{ url = "https://pypi.corp.example/i.whl", hash = "sha256:bb" }]
"""
    analysis = analyze_content(lock, InputFormat.UV_LOCK)
    url = "https://pypi.org/pypi/requests/json"
    fake = FakeRegistry(
        {
            url: _json(
                {
                    "info": {"name": "requests"},
                    "releases": {"2.31.0": [{"yanked": True, "yanked_reason": "CVE"}]},
                }
            )
        }
    )
    verified = verify_registry(analysis, fetcher=fake)
    assert fake.calls == [url]
    (finding,) = [f for f in verified.findings if f.category == "registry_verification"]
    assert finding.signal == "yanked_release"
    assert finding.title == "Registry verification: requests@2.31.0 (yanked release)"


# --------------------------------------------------------- HTTPS transport


def _resolver(*addresses: str) -> Callable[[str, int], Sequence[str]]:
    def resolve(host: str, port: int) -> Sequence[str]:
        return addresses

    return resolve


class _FakeResponse:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self.body = body

    def read(self, amount: int) -> bytes:
        return self.body[:amount]


class _FakeConnection:
    def __init__(
        self,
        host: str,
        port: int,
        address: str,
        timeout: float,
        reply: _FakeResponse,
        error: Exception | None,
    ) -> None:
        self.args = (host, port, address, timeout)
        self.reply = reply
        self.error = error
        self.requests: list[tuple[str, str, dict[str, str]]] = []
        self.closed = False

    def request(self, method: str, target: str, headers: dict[str, str]) -> None:
        self.requests.append((method, target, headers))

    def getresponse(self) -> _FakeResponse:
        if self.error is not None:
            raise self.error
        return self.reply

    def close(self) -> None:
        self.closed = True


def _factory(
    made: list[_FakeConnection],
    status: int = 200,
    body: bytes = b"{}",
    error: Exception | None = None,
) -> Any:
    def make(host: str, port: int, address: str, timeout: float) -> _FakeConnection:
        connection = _FakeConnection(
            host, port, address, timeout, _FakeResponse(status, body), error
        )
        made.append(connection)
        return connection

    return make


def test_https_get_pins_validated_address_and_bounds_request() -> None:
    made: list[_FakeConnection] = []
    reply = https_registry_get(
        "https://pypi.org/pypi/requests/json",
        resolver=_resolver(PUBLIC_IP),
        connection_factory=_factory(made, body=b'{"ok": 1}'),
        timeout=3.0,
    )
    assert reply == RegistryReply(200, b'{"ok": 1}')
    (connection,) = made
    assert connection.args == ("pypi.org", 443, PUBLIC_IP, 3.0)
    method, target, headers = connection.requests[0]
    assert (method, target) == ("GET", "/pypi/requests/json")
    assert headers["User-Agent"] == "supply-radar-verify-registry"
    assert connection.closed


@pytest.mark.parametrize(
    "url",
    [
        "http://pypi.org/pypi/requests/json",
        "file:///etc/passwd",
        "ftp://registry.npmjs.org/left-pad",
    ],
)
def test_https_get_rejects_non_https(url: str) -> None:
    made: list[_FakeConnection] = []
    with pytest.raises(RegistryError, match="https://"):
        https_registry_get(
            url, resolver=_resolver(PUBLIC_IP), connection_factory=_factory(made)
        )
    assert made == []


@pytest.mark.parametrize(
    "address", ["127.0.0.1", "10.0.0.8", "169.254.169.254", "::1", "fd00::1"]
)
def test_https_get_blocks_ssrf_to_private_addresses(address: str) -> None:
    made: list[_FakeConnection] = []
    with pytest.raises(RegistryError):
        https_registry_get(
            "https://registry.npmjs.org/left-pad",
            resolver=_resolver(PUBLIC_IP, address),
            connection_factory=_factory(made),
        )
    assert made == []


def test_https_get_rejects_embedded_credentials() -> None:
    made: list[_FakeConnection] = []
    with pytest.raises(RegistryError):
        https_registry_get(
            "https://user:secret@registry.npmjs.org/left-pad",
            resolver=_resolver(PUBLIC_IP),
            connection_factory=_factory(made),
        )
    assert made == []


@pytest.mark.parametrize(
    "error", [TimeoutError("timed out"), http.client.RemoteDisconnected("eof")]
)
def test_https_get_wraps_transport_errors_and_closes(error: Exception) -> None:
    made: list[_FakeConnection] = []
    with pytest.raises(RegistryError, match="request failed"):
        https_registry_get(
            "https://registry.npmjs.org/left-pad",
            resolver=_resolver(PUBLIC_IP),
            connection_factory=_factory(made, error=error),
        )
    assert made[0].closed


def test_https_get_caps_response_size(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(registry_verify, "MAX_REGISTRY_BYTES", 8)
    made: list[_FakeConnection] = []
    with pytest.raises(RegistryError, match="exceeds 8 bytes"):
        https_registry_get(
            "https://registry.npmjs.org/left-pad",
            resolver=_resolver(PUBLIC_IP),
            connection_factory=_factory(made, body=b"x" * 64),
        )
    assert made[0].closed


def test_https_get_returns_non_200_status_without_following() -> None:
    made: list[_FakeConnection] = []
    reply = https_registry_get(
        "https://registry.npmjs.org/left-pad",
        resolver=_resolver(PUBLIC_IP),
        connection_factory=_factory(made, status=302, body=b""),
    )
    assert reply.status == 302
    assert len(made) == 1


# ---------------------------------------------------------------------- CLI


def test_verify_registry_flag_is_off_by_default() -> None:
    args = build_parser().parse_args(["check", "uv.lock"])
    assert args.verify_registry is False
    analysis = _npm_analysis()
    assert verify_registry_if_requested(analysis, False) is analysis
    assert registry_line(analysis) is None


def test_default_check_never_touches_registry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def _forbidden(*_args: object, **_kwargs: object) -> Any:
        raise AssertionError("registry verification ran without --verify-registry")

    monkeypatch.setattr(registry_verify, "verify_registry", _forbidden)
    monkeypatch.setattr(registry_verify, "https_registry_get", _forbidden)
    lockfile = tmp_path / "package-lock.json"
    lockfile.write_text(json.dumps(NPM_LOCK), encoding="utf-8")
    assert main(["check", str(lockfile)]) == EXIT_OK
    assert "Registry verification" not in capsys.readouterr().out


def test_check_with_verify_registry_reports_mismatches(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake = FakeRegistry(
        {LEFT_PAD: _packument("left-pad", "1.3.0"), SCOPED: _packument("@scope/util")}
    )
    monkeypatch.setattr(registry_verify, "https_registry_get", fake)
    lockfile = tmp_path / "package-lock.json"
    lockfile.write_text(json.dumps(NPM_LOCK), encoding="utf-8")
    sarif_path = tmp_path / "out.sarif"
    code = main(
        ["check", str(lockfile), "--verify-registry", "--sarif-out", str(sarif_path)]
    )
    assert code == EXIT_OK
    out = capsys.readouterr().out
    assert (
        "Registry verification: 1 unregistered_package, 1 version_not_published" in out
    )
    rules = json.loads(sarif_path.read_text(encoding="utf-8"))["runs"][0]["tool"][
        "driver"
    ]["rules"]
    rule = next(
        r
        for r in rules
        if r["id"] == "supply-radar/registry_verification/unregistered_package"
    )
    assert "detected online (opt-in)" in rule["fullDescription"]["text"]


def test_registry_line_without_mismatches() -> None:
    fake = FakeRegistry(
        {
            LEFT_PAD: _packument("left-pad", "1.3.0"),
            GHOST: _packument("ghost-pkg", "1.0.0"),
            SCOPED: _packument("@scope/util", "1.0.0"),
        }
    )
    verified = verify_registry(_npm_analysis(), fetcher=fake)
    assert registry_line(verified) == "Registry verification: no mismatches"
    sarif = to_sarif(verified, "package-lock.json")
    assert not any(
        r["ruleId"].startswith("supply-radar/registry_verification/")
        for r in sarif["runs"][0]["results"]
    )
