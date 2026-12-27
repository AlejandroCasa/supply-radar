"""Tests for hard offline lockfile supply-chain signals (``lockfile_signal``)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from supply_radar.cli import EXIT_OK, lockfile_signal_line, main
from supply_radar.engine.models import InputFormat
from supply_radar.engine.parsers._common import direct_source_url
from supply_radar.engine.scenarios import SCENARIOS
from supply_radar.engine.service import analyze_content
from supply_radar.exporters.sarif import to_sarif
from supply_radar.schemas import AnalyzeResponse, DependencyNode, SecurityFinding
from supply_radar.secops.lockfile_signals import (
    DIRECT_URL,
    INSTALL_SCRIPT,
    LOCKFILE_SIGNALS,
    MISSING_INTEGRITY,
    SDIST_ONLY,
    lockfile_signal_findings,
    signal_counts,
    signal_summary,
)

Signals = dict[str, set[str]]


def _analyze(content: str, input_format: InputFormat) -> AnalyzeResponse:
    return analyze_content(content, input_format)


def _signals(analysis: AnalyzeResponse) -> Signals:
    result: Signals = {}
    for finding in analysis.findings:
        if finding.category == "lockfile_signal":
            result.setdefault(finding.package, set()).add(finding.signal)
    return result


def _node(analysis: AnalyzeResponse, name: str) -> DependencyNode:
    return next(node for node in analysis.nodes if node.name == name)


def _finding(analysis: AnalyzeResponse, name: str, signal: str) -> SecurityFinding:
    return next(
        f
        for f in analysis.findings
        if f.package == name and f.signal == signal and f.category == "lockfile_signal"
    )


# ---------------------------------------------------------------- helpers


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, None),
        ("", None),
        (42, None),
        ("https://registry.npmjs.org/a/-/a-1.0.0.tgz", None),
        ("https://files.pythonhosted.org/packages/x/a-1.0.tar.gz", None),
        ("https://npm.corp.example/a/-/a-1.0.0.tgz", None),
        ("../local/pkg", None),
        ("file:vendor/a.tgz", None),
        ("registry+https://github.com/rust-lang/crates.io-index", None),
        ("git+https://github.com/o/r.git#abc", "git+https://github.com/o/r.git#abc"),
        ("git+ssh://git@github.com/o/r.git", "git+ssh://git@github.com/o/r.git"),
        ("git://github.com/o/r.git", "git://github.com/o/r.git"),
        ("github:o/r#abc", "github:o/r#abc"),
        ("HTTP://Mirror.example/a.tgz", "HTTP://Mirror.example/a.tgz"),
        ("http://registry.npmjs.org/a/-/a.tgz", "http://registry.npmjs.org/a/-/a.tgz"),
        (
            "https://codeload.github.com/o/r/tar.gz/abc",
            "https://codeload.github.com/o/r/tar.gz/abc",
        ),
        ("https://example.com/pkg-1.0.tar.gz", "https://example.com/pkg-1.0.tar.gz"),
    ],
)
def test_direct_source_url(raw: object, expected: str | None) -> None:
    assert direct_source_url(raw) == expected


def _plain_node(**fields: object) -> DependencyNode:
    base: dict[str, object] = {
        "id": "npm:demo@1.0.0",
        "name": "demo",
        "version": "1.0.0",
        "ecosystem": "npm",
        "depth": 1,
        "direct": True,
        "fan_in": 1,
        "fan_out": 0,
        "transitive_reach": 1,
        "pinned": True,
    }
    base.update(fields)
    return DependencyNode.model_validate(base)


def test_clean_node_raises_no_signal() -> None:
    assert lockfile_signal_findings(_plain_node()) == []
    assert lockfile_signal_findings(_plain_node(has_integrity=True)) == []


def test_every_detector_and_severity() -> None:
    node = _plain_node(
        has_integrity=False,
        direct_url="http://mirror.example/demo.tgz",
        sdist_only=True,
        install_scripts=("preinstall", "postinstall"),
    )
    findings = {f.signal: f for f in lockfile_signal_findings(node)}
    assert set(findings) == set(LOCKFILE_SIGNALS)
    assert findings[MISSING_INTEGRITY].severity == "medium"
    assert findings[DIRECT_URL].severity == "high"
    assert "http://" in findings[DIRECT_URL].evidence[1]
    assert findings[SDIST_ONLY].severity == "low"
    assert "preinstall, postinstall" in findings[INSTALL_SCRIPT].evidence[0]
    expected_id = "lockfile_signal:missing_integrity_hash:npm:demo@1.0.0"
    assert findings[MISSING_INTEGRITY].id == expected_id
    for finding in findings.values():
        assert finding.category == "lockfile_signal"
        assert finding.node_id == "npm:demo@1.0.0"
        assert "demo@1.0.0" in finding.title


def test_https_direct_url_is_medium_and_unversioned_label() -> None:
    node = _plain_node(version=None, direct_url="git+https://github.com/o/r.git")
    (finding,) = lockfile_signal_findings(node)
    assert finding.severity == "medium"
    assert finding.title.endswith(": demo")
    assert len(finding.evidence) == 1


def test_signal_summary_and_counts() -> None:
    node = _plain_node(has_integrity=False, install_scripts=("install",))
    findings = lockfile_signal_findings(node) * 2
    assert signal_counts(findings) == {MISSING_INTEGRITY: 2, INSTALL_SCRIPT: 2}
    assert signal_summary(findings) == (
        "2 missing_integrity_hash, 2 npm_lifecycle_script"
    )
    assert signal_summary([]) is None


# --------------------------------------------------------------- uv.lock

UV_LOCK = """\
version = 1
requires-python = ">=3.12"

[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [
    { name = "hashed" },
    { name = "nohash" },
    { name = "sdistonly" },
    { name = "gitdep" },
    { name = "sshdep" },
    { name = "urldep" },
    { name = "pathdep" },
]

[[package]]
name = "hashed"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/h.tar.gz", hash = "sha256:aa" }
wheels = [{ url = "https://files.pythonhosted.org/h.whl", hash = "sha256:bb" }]

[[package]]
name = "nohash"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
wheels = [{ url = "https://files.pythonhosted.org/nohash-1.0.0-py3-none-any.whl" }]

[[package]]
name = "sdistonly"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/s.tar.gz", hash = "sha256:cc" }

[[package]]
name = "gitdep"
version = "0.3.0"
source = { git = "https://github.com/acme/gitdep?rev=main#abc123" }

[[package]]
name = "sshdep"
version = "0.1.0"
source = { git = "git@github.com:acme/sshdep.git" }

[[package]]
name = "urldep"
version = "2.0.0"
source = { url = "https://example.com/urldep-2.0.0.tar.gz" }
sdist = { hash = "sha256:dd" }

[[package]]
name = "pathdep"
version = "0.0.1"
source = { directory = "../pathdep" }
"""


def test_uv_lock_signals() -> None:
    analysis = _analyze(UV_LOCK, InputFormat.UV_LOCK)
    assert _signals(analysis) == {
        "nohash": {MISSING_INTEGRITY},
        "sdistonly": {SDIST_ONLY},
        "gitdep": {DIRECT_URL},
        "sshdep": {DIRECT_URL},
        "urldep": {DIRECT_URL, SDIST_ONLY},
    }
    assert (
        _node(analysis, "gitdep").direct_url
        == "git+https://github.com/acme/gitdep?rev=main#abc123"
    )
    assert _node(analysis, "sshdep").direct_url == "git@github.com:acme/sshdep.git"
    assert _node(analysis, "hashed").has_integrity is True
    assert _node(analysis, "pathdep").has_integrity is None
    assert _node(analysis, "app").direct_url is None


# ------------------------------------------------------ package-lock.json

PACKAGE_LOCK = {
    "name": "web",
    "version": "1.0.0",
    "lockfileVersion": 3,
    "requires": True,
    "packages": {
        "": {
            "name": "web",
            "version": "1.0.0",
            "dependencies": {
                "good": "1.0.0",
                "nohash": "1.0.0",
                "gitdep": "github:acme/gitdep",
                "scripted": "1.0.0",
                "hooks": "1.0.0",
                "httpdep": "1.0.0",
                "bundled": "1.0.0",
            },
        },
        "node_modules/good": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/good/-/good-1.0.0.tgz",
            "integrity": "sha512-good",
        },
        "node_modules/nohash": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/nohash/-/nohash-1.0.0.tgz",
        },
        "node_modules/gitdep": {
            "version": "2.0.0",
            "resolved": "git+ssh://git@github.com/acme/gitdep.git#abc123",
        },
        "node_modules/scripted": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/scripted/-/scripted-1.0.0.tgz",
            "integrity": "sha512-scripted",
            "hasInstallScript": True,
        },
        "node_modules/hooks": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/hooks/-/hooks-1.0.0.tgz",
            "integrity": "sha512-hooks",
            "hasInstallScript": True,
            "scripts": {"postinstall": "node build.js", "test": "jest"},
        },
        "node_modules/httpdep": {
            "version": "1.0.0",
            "resolved": "http://mirror.example/httpdep-1.0.0.tgz",
            "integrity": "sha512-http",
        },
        "node_modules/bundled": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/bundled/-/bundled-1.0.0.tgz",
            "inBundle": True,
        },
    },
}


def test_package_lock_signals() -> None:
    analysis = _analyze(json.dumps(PACKAGE_LOCK), InputFormat.PACKAGE_LOCK)
    assert _signals(analysis) == {
        "nohash": {MISSING_INTEGRITY},
        "gitdep": {DIRECT_URL},
        "scripted": {INSTALL_SCRIPT},
        "hooks": {INSTALL_SCRIPT},
        "httpdep": {DIRECT_URL},
    }
    assert _node(analysis, "scripted").install_scripts == ("hasInstallScript",)
    assert _node(analysis, "hooks").install_scripts == ("postinstall",)
    assert _node(analysis, "gitdep").has_integrity is None
    assert _node(analysis, "bundled").has_integrity is None
    assert _finding(analysis, "httpdep", DIRECT_URL).severity == "high"
    # The project root itself never raises lockfile signals.
    assert "web" not in _signals(analysis)


def test_package_lock_v1_legacy_integrity() -> None:
    legacy = {
        "name": "old",
        "version": "1.0.0",
        "lockfileVersion": 1,
        "requires": True,
        "dependencies": {
            "a": {
                "version": "1.0.0",
                "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
                "integrity": "sha512-a",
            },
            "b": {
                "version": "1.0.0",
                "resolved": "https://registry.npmjs.org/b/-/b-1.0.0.tgz",
            },
        },
    }
    analysis = _analyze(json.dumps(legacy), InputFormat.PACKAGE_LOCK)
    assert _signals(analysis) == {"b": {MISSING_INTEGRITY}}


# --------------------------------------------------------- pnpm-lock.yaml

PNPM_LOCK = """\
lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      good:
        specifier: ^1.0.0
        version: 1.0.0
      nohash:
        specifier: ^1.0.0
        version: 1.0.0
      gitrepo:
        specifier: github:acme/gitrepo
        version: 1.2.0
      sshrepo:
        specifier: git+ssh://git@github.com/acme/sshrepo.git
        version: 0.1.0
      tarball:
        specifier: https://example.com/tarball-3.0.0.tgz
        version: 3.0.0
      built:
        specifier: ^1.0.0
        version: 1.0.0
      localtar:
        specifier: file:vendor/localtar.tgz
        version: 0.0.1
      dir:
        specifier: file:../dir
        version: 0.0.2

packages:

  good@1.0.0:
    resolution: {integrity: sha512-good}

  nohash@1.0.0:
    resolution: {tarball: https://registry.npmjs.org/nohash/-/nohash-1.0.0.tgz}

  gitrepo@1.2.0:
    resolution: {type: git, repo: https://github.com/acme/gitrepo.git, commit: abc123}

  sshrepo@0.1.0:
    resolution: {type: git, repo: git+ssh://git@github.com/acme/sshrepo.git}

  tarball@3.0.0:
    resolution: {tarball: https://example.com/tarball-3.0.0.tgz}

  built@1.0.0:
    resolution: {integrity: sha512-built}
    requiresBuild: true

  localtar@0.0.1:
    resolution: {tarball: file:vendor/localtar.tgz}

  dir@0.0.2:
    resolution: {type: directory, directory: ../dir}

snapshots:

  good@1.0.0: {}
  nohash@1.0.0: {}
  gitrepo@1.2.0: {}
  sshrepo@0.1.0: {}
  tarball@3.0.0: {}
  built@1.0.0: {}
  localtar@0.0.1: {}
  dir@0.0.2: {}
"""


def test_pnpm_lock_signals() -> None:
    analysis = _analyze(PNPM_LOCK, InputFormat.PNPM_LOCK)
    assert _signals(analysis) == {
        "nohash": {MISSING_INTEGRITY},
        "gitrepo": {DIRECT_URL},
        "sshrepo": {DIRECT_URL},
        "tarball": {DIRECT_URL, MISSING_INTEGRITY},
        "built": {INSTALL_SCRIPT},
    }
    assert (
        _node(analysis, "gitrepo").direct_url
        == "git+https://github.com/acme/gitrepo.git#abc123"
    )
    assert (
        _node(analysis, "sshrepo").direct_url
        == "git+ssh://git@github.com/acme/sshrepo.git"
    )
    assert _node(analysis, "built").install_scripts == ("requiresBuild",)
    assert _node(analysis, "localtar").has_integrity is None
    assert _node(analysis, "dir").has_integrity is None


# -------------------------------------------------------------- yarn.lock

YARN_CLASSIC = """\
# yarn lockfile v1


good@^1.0.0:
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/good/-/good-1.0.0.tgz"
  integrity sha512-good

nohash@^1.0.0:
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/nohash/-/nohash-1.0.0.tgz"

"gitdep@github:acme/gitdep":
  version "2.0.0"
  resolved "git+https://github.com/acme/gitdep.git#abc123"

local@file:../local:
  version "0.0.1"
"""

YARN_BERRY = """\
__metadata:
  version: 8
  cacheKey: 10c0

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    lodash: "npm:^4.17.21"
    unsummed: "npm:^1.0.0"
  languageName: unknown
  linkType: soft

"lodash@npm:^4.17.21":
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"
  checksum: 10c0/lodash
  languageName: node
  linkType: hard

"unsummed@npm:^1.0.0":
  version: 1.0.0
  resolution: "unsummed@npm:1.0.0"
  languageName: node
  linkType: hard
"""


def test_yarn_classic_signals() -> None:
    analysis = _analyze(YARN_CLASSIC, InputFormat.YARN_LOCK)
    assert _signals(analysis) == {
        "nohash": {MISSING_INTEGRITY},
        "gitdep": {DIRECT_URL},
    }
    assert _node(analysis, "good").has_integrity is True
    assert _node(analysis, "gitdep").has_integrity is None
    assert _node(analysis, "local").has_integrity is None


def test_yarn_berry_signals() -> None:
    analysis = _analyze(YARN_BERRY, InputFormat.YARN_LOCK)
    assert _signals(analysis) == {"unsummed": {MISSING_INTEGRITY}}
    assert _node(analysis, "lodash").has_integrity is True


# ------------------------------------------------------------ poetry.lock

POETRY_LOCK = """\
[[package]]
name = "hashed"
version = "1.0.0"
optional = false
python-versions = "*"
files = [
    {file = "hashed-1.0.0-py3-none-any.whl", hash = "sha256:aa"},
    {file = "hashed-1.0.0.tar.gz", hash = "sha256:bb"},
]

[[package]]
name = "sdistpkg"
version = "1.0.0"
optional = false
python-versions = "*"
files = [{file = "sdistpkg-1.0.0.tar.gz", hash = "sha256:cc"}]

[[package]]
name = "nohash"
version = "1.0.0"
optional = false
python-versions = "*"
files = [{file = "nohash-1.0.0-py3-none-any.whl", hash = ""}]

[[package]]
name = "gitpkg"
version = "0.1.0"
optional = false
python-versions = "*"
files = []

[package.source]
type = "git"
url = "https://github.com/acme/gitpkg.git"
reference = "main"
resolved_reference = "abc123"

[[package]]
name = "sshgit"
version = "0.2.0"
optional = false
python-versions = "*"
files = []

[package.source]
type = "git"
url = "git@github.com:acme/sshgit.git"
reference = "main"

[[package]]
name = "urlpkg"
version = "2.0.0"
optional = false
python-versions = "*"
files = [{file = "urlpkg-2.0.0.tar.gz", hash = "sha256:dd"}]

[package.source]
type = "url"
url = "https://example.com/urlpkg-2.0.0.tar.gz"

[[package]]
name = "mirrored"
version = "3.0.0"
optional = false
python-versions = "*"
files = [{file = "mirrored-3.0.0-py3-none-any.whl", hash = "sha256:ee"}]

[package.source]
type = "legacy"
url = "https://mirror.example/simple"
reference = "mirror"

[[package]]
name = "localpkg"
version = "0.0.1"
optional = false
python-versions = "*"
files = []

[package.source]
type = "directory"
url = "../localpkg"

[metadata]
lock-version = "2.0"
python-versions = "^3.11"
content-hash = "abc"
"""

POETRY_LEGACY_FILES = """\
[[package]]
name = "Old-Pkg"
version = "1.0"
optional = false
python-versions = "*"

[[package]]
name = "bare"
version = "2.0"
optional = false
python-versions = "*"

[metadata]
lock-version = "1.1"
python-versions = "*"
content-hash = "abc"

[metadata.files]
Old-Pkg = [
    {file = "Old_Pkg-1.0-py3-none-any.whl", hash = "sha256:aa"},
]
"""


def test_poetry_lock_signals() -> None:
    analysis = _analyze(POETRY_LOCK, InputFormat.POETRY_LOCK)
    assert _signals(analysis) == {
        "sdistpkg": {SDIST_ONLY},
        "nohash": {MISSING_INTEGRITY},
        "gitpkg": {DIRECT_URL},
        "sshgit": {DIRECT_URL},
        "urlpkg": {DIRECT_URL, SDIST_ONLY},
    }
    assert (
        _node(analysis, "gitpkg").direct_url
        == "git+https://github.com/acme/gitpkg.git#abc123"
    )
    assert _node(analysis, "sshgit").direct_url == "git@github.com:acme/sshgit.git"
    assert _node(analysis, "mirrored").direct_url is None
    assert _node(analysis, "localpkg").has_integrity is None


def test_poetry_legacy_metadata_files() -> None:
    analysis = _analyze(POETRY_LEGACY_FILES, InputFormat.POETRY_LOCK)
    assert _node(analysis, "Old-Pkg").has_integrity is True
    assert _signals(analysis) == {"bare": {MISSING_INTEGRITY}}


# ------------------------------------------------------- requirements.txt

REQUIREMENTS_HASHED = """\
good==1.0.0 --hash=sha256:aa
nohash==2.0.0
insecure @ http://mirror.example/insecure-1.0.tar.gz
git+https://github.com/acme/vcs.git@0123456789abcdef0123456789abcdef01234567#egg=vcs
"""


def test_requirements_hash_mode_signals() -> None:
    analysis = _analyze(REQUIREMENTS_HASHED, InputFormat.REQUIREMENTS_TXT)
    assert _signals(analysis) == {
        "nohash": {MISSING_INTEGRITY},
        "insecure": {MISSING_INTEGRITY, DIRECT_URL},
        "vcs": {MISSING_INTEGRITY, DIRECT_URL},
    }
    assert _finding(analysis, "insecure", DIRECT_URL).severity == "high"
    assert _node(analysis, "good").has_integrity is True


def test_requirements_without_hash_mode_skip_integrity() -> None:
    analysis = _analyze("requests==2.31.0\nflask\n", InputFormat.REQUIREMENTS_TXT)
    assert _signals(analysis) == {}
    assert _node(analysis, "requests").has_integrity is None


# -------------------------------------------------------------- Cargo.lock

CARGO_LOCK = """\
version = 3

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["serde", "nochk", "gitcrate"]

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "abc"

[[package]]
name = "nochk"
version = "1.0.0"
source = "sparse+https://index.crates.io/"

[[package]]
name = "gitcrate"
version = "0.1.0"
source = "git+https://github.com/acme/gitcrate?rev=abc#abc"
"""

CARGO_LOCK_V1 = """\
[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "legacy 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)",
 "unsummed 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)",
]

[[package]]
name = "legacy"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "unsummed"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[metadata]
"checksum legacy 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)" = "abc"
"""


def test_cargo_lock_signals() -> None:
    analysis = _analyze(CARGO_LOCK, InputFormat.CARGO_LOCK)
    assert _signals(analysis) == {
        "nochk": {MISSING_INTEGRITY},
        "gitcrate": {DIRECT_URL},
    }
    assert _node(analysis, "serde").has_integrity is True
    assert _node(analysis, "app").has_integrity is None


def test_cargo_lock_v1_metadata_checksums() -> None:
    analysis = _analyze(CARGO_LOCK_V1, InputFormat.CARGO_LOCK)
    assert _node(analysis, "legacy").has_integrity is True
    assert _signals(analysis) == {"unsummed": {MISSING_INTEGRITY}}


# ---------------------------------------------- scenarios, SARIF and CLI


def test_demo_scenarios_raise_no_lockfile_signals() -> None:
    for scenario in SCENARIOS:
        analysis = analyze_content(
            scenario.content, scenario.input_format, scenario.filename
        )
        assert _signals(analysis) == {}, scenario.id


def test_sarif_exports_lockfile_signal_rules() -> None:
    analysis = _analyze(json.dumps(PACKAGE_LOCK), InputFormat.PACKAGE_LOCK)
    log = to_sarif(analysis, "package-lock.json")
    rules = {rule["id"]: rule for rule in log["runs"][0]["tool"]["driver"]["rules"]}
    rule = rules["supply-radar/lockfile_signal/npm_lifecycle_script"]
    assert rule["shortDescription"]["text"].startswith("Hard lockfile supply-chain")
    assert "detected offline" in rule["fullDescription"]["text"]
    result_ids = {result["ruleId"] for result in log["runs"][0]["results"]}
    assert {
        f"supply-radar/lockfile_signal/{signal}"
        for signal in (MISSING_INTEGRITY, DIRECT_URL, INSTALL_SCRIPT)
    } <= result_ids


def test_lockfile_signal_line() -> None:
    analysis = _analyze(UV_LOCK, InputFormat.UV_LOCK)
    assert lockfile_signal_line(analysis) == (
        "Lockfile signals: 1 missing_integrity_hash, 3 direct_url_dependency, "
        "2 sdist_only_package"
    )
    clean = _analyze("requests==2.31.0\n", InputFormat.REQUIREMENTS_TXT)
    assert lockfile_signal_line(clean) is None


def test_check_cli_surfaces_lockfile_signals(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lockfile = tmp_path / "package-lock.json"
    lockfile.write_text(json.dumps(PACKAGE_LOCK), encoding="utf-8")
    sarif_path = tmp_path / "out.sarif"
    code = main(["check", str(lockfile), "--sarif-out", str(sarif_path)])
    assert code == EXIT_OK
    out = capsys.readouterr().out
    assert (
        "Lockfile signals: 1 missing_integrity_hash, 2 direct_url_dependency, "
        "2 npm_lifecycle_script" in out
    )
    assert "Registry verification" not in out
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert any(
        r["ruleId"].startswith("supply-radar/lockfile_signal/")
        for r in sarif["runs"][0]["results"]
    )


def test_check_cli_json_exposes_node_metadata(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lockfile = tmp_path / "uv.lock"
    lockfile.write_text(UV_LOCK, encoding="utf-8")
    assert main(["check", str(lockfile), "--output", "json"]) == EXIT_OK
    document = json.loads(capsys.readouterr().out)
    nodes = {node["name"]: node for node in document["analysis"]["nodes"]}
    assert nodes["sdistonly"]["sdist_only"] is True
    assert nodes["nohash"]["has_integrity"] is False
    assert nodes["gitdep"]["direct_url"].startswith("git+https://")
    assert nodes["hashed"]["install_scripts"] == []
