"""Offline unit tests for canonical Package URL identity (``engine/purl.py``)."""

from __future__ import annotations

import pytest

from supply_radar.engine.purl import (
    PackageURL,
    PurlError,
    build_purl,
    canonical_purl,
    docker_repository,
    ecosystem_for_type,
    identity_key,
    node_identity,
    normalize_package_name,
    normalize_purl,
    oci_purl,
    parse_purl,
    purl_for,
    purl_type,
    try_parse_purl,
)

# --------------------------------------------------------------------------- #
# Parsing and canonical round trips
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("raw", "canonical"),
    [
        # PyPI: PEP 503 name normalization.
        ("pkg:pypi/MarkupSafe@2.1.5", "pkg:pypi/markupsafe@2.1.5"),
        ("pkg:pypi/markup_safe@2.1.5", "pkg:pypi/markup-safe@2.1.5"),
        ("pkg:PYPI/Typing__Extensions.Pkg@4.0", "pkg:pypi/typing-extensions-pkg@4.0"),
        # npm: scoped names, raw or percent-encoded '@', lowercased.
        ("pkg:npm/%40types/node@20.11.0", "pkg:npm/%40types/node@20.11.0"),
        ("pkg:npm/@types/node@20.11.0", "pkg:npm/%40types/node@20.11.0"),
        ("pkg:npm/@Types/Node", "pkg:npm/%40types/node"),
        ("pkg:npm/lodash@4.17.21", "pkg:npm/lodash@4.17.21"),
        # Go module paths; '+incompatible' build metadata is percent-encoded.
        (
            "pkg:golang/github.com/Sirupsen/Logrus@v1.9.3",
            "pkg:golang/github.com/sirupsen/logrus@v1.9.3",
        ),
        (
            "pkg:golang/github.com/docker/docker@v24.0.7+incompatible",
            "pkg:golang/github.com/docker/docker@v24.0.7%2Bincompatible",
        ),
        ("pkg:cargo/Serde@1.0.200", "pkg:cargo/serde@1.0.200"),
        # GitHub Actions: legacy 'githubactions' type folds into 'github'.
        ("pkg:githubactions/actions/checkout@v4", "pkg:github/actions/checkout@v4"),
        (
            "pkg:github/github/codeql-action@v3#init",
            "pkg:github/github/codeql-action@v3#init",
        ),
        # OCI / Docker: digest is the version, tag a qualifier, Hub implied.
        ("pkg:docker/library/nginx@sha256:ABC123", "pkg:oci/nginx@sha256:abc123"),
        ("pkg:docker/alpine@latest", "pkg:oci/alpine?tag=latest"),
        (
            "pkg:docker/acme/api@1.2?repository_url=ghcr.io",
            "pkg:oci/api?repository_url=ghcr.io/acme/api&tag=1.2",
        ),
        (
            "pkg:oci/debian@sha256:0123ab?repository_url=docker.io/library/debian"
            "&arch=amd64&tag=bookworm",
            "pkg:oci/debian@sha256:0123ab?arch=amd64&tag=bookworm",
        ),
        # Other types are kept verbatim (case-sensitive, e.g. Maven).
        (
            "pkg:maven/org.Apache/Commons-Lang3@3.14.0",
            "pkg:maven/org.Apache/Commons-Lang3@3.14.0",
        ),
        ("pkg:generic/OpenSSL@3.0.13", "pkg:generic/OpenSSL@3.0.13"),
        # Scheme slashes, empty qualifiers, sorted qualifiers, subpath cleanup.
        ("pkg://pypi/django@5.0", "pkg:pypi/django@5.0"),
        (
            "pkg:deb/debian/curl@8.5?distro=bookworm&arch=",
            "pkg:deb/debian/curl@8.5?distro=bookworm",
        ),
        ("pkg:deb/debian/curl?Z=1&a=2", "pkg:deb/debian/curl?a=2&z=1"),
        ("pkg:generic/x#./a/../b/", "pkg:generic/x#a/b"),
    ],
)
def test_normalize_purl(raw: str, canonical: str) -> None:
    assert normalize_purl(raw) == canonical
    # The canonical form is a fixed point of normalization.
    assert normalize_purl(canonical) == canonical


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "pypi/django@5.0",
        "http://pypi/django",
        "pkg:",
        "pkg:/django",
        "pkg:1pypi/django",
        "pkg:pypi",
        "pkg:pypi/",
        "pkg:pypi/django?=1",
        "pkg:pypi/django?novalue",
        "pkg:pypi/django?bad key=1",
        "pkg:pypi/%20",
    ],
)
def test_invalid_purls_raise(raw: str) -> None:
    with pytest.raises(PurlError):
        parse_purl(raw)
    assert try_parse_purl(raw) is None


def test_try_parse_handles_absent_input() -> None:
    assert try_parse_purl(None) is None
    assert try_parse_purl("") is None


def test_parsed_components() -> None:
    purl = parse_purl("pkg:npm/%40angular/core@17.0.0?foo=b%2Fc#lib/x")
    assert purl == PackageURL(
        type="npm",
        name="core",
        namespace="@angular",
        version="17.0.0",
        qualifiers=(("foo", "b/c"),),
        subpath="lib/x",
    )
    assert str(purl) == "pkg:npm/%40angular/core@17.0.0?foo=b/c#lib/x"
    assert purl.qualifier("foo") == "b/c"
    assert purl.qualifier("missing") is None
    assert purl.ecosystem == "npm"
    assert purl.package_name == "@angular/core"
    assert purl.identity == ("npm", "@angular/core")
    assert purl.versionless == "pkg:npm/%40angular/core"


def test_package_names_and_identities() -> None:
    action = parse_purl("pkg:github/github/codeql-action@v3#init")
    assert action.ecosystem == "github-actions"
    assert action.package_name == "github/codeql-action/init"
    image = parse_purl("pkg:oci/api@sha256:abcdef?repository_url=ghcr.io/acme/api")
    assert image.package_name == "ghcr.io/acme/api"
    assert image.identity == ("oci", "ghcr.io/acme/api")
    assert image.versionless == "pkg:oci/api?repository_url=ghcr.io/acme/api"
    hub = parse_purl("pkg:oci/nginx@sha256:abcdef?tag=1.27")
    assert hub.identity == ("oci", "nginx")
    assert hub.versionless == "pkg:oci/nginx"
    go = parse_purl("pkg:golang/golang.org/x/text@v0.14.0")
    assert go.identity == ("go", "golang.org/x/text")


# --------------------------------------------------------------------------- #
# Ecosystem translation and name normalization
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("type_name", "ecosystem"),
    [
        ("golang", "go"),
        ("docker", "oci"),
        ("oci", "oci"),
        ("github", "github-actions"),
        ("GitHubActions", "github-actions"),
        ("crates.io", "cargo"),
        ("PyPI", "pypi"),
        ("maven", "maven"),
    ],
)
def test_ecosystem_for_type(type_name: str, ecosystem: str) -> None:
    assert ecosystem_for_type(type_name) == ecosystem


@pytest.mark.parametrize(
    ("ecosystem", "expected"),
    [
        ("go", "golang"),
        ("Go", "golang"),
        ("github-actions", "github"),
        ("crates.io", "cargo"),
        ("PyPI", "pypi"),
        ("oci", "oci"),
        ("Rocky Linux", "generic"),
    ],
)
def test_purl_type(ecosystem: str, expected: str) -> None:
    assert purl_type(ecosystem) == expected


def test_name_normalization_per_ecosystem() -> None:
    assert normalize_package_name("PyPI", "Markup_Safe") == "markup-safe"
    assert normalize_package_name("pypi", "markup.safe") == "markup-safe"
    assert normalize_package_name("npm", " @Types/Node ") == "@types/node"
    assert normalize_package_name("oci", "docker.io/library/Python") == "python"
    assert normalize_package_name("cargo", "Serde_JSON") == "serde_json"
    assert docker_repository("index.docker.io/library/redis") == "redis"
    assert docker_repository("ghcr.io/acme/api") == "ghcr.io/acme/api"


def test_identity_key_aliases_ecosystems() -> None:
    assert identity_key("golang", "Golang.org/X/Text") == ("go", "golang.org/x/text")
    assert identity_key("docker", "library/nginx") == ("oci", "nginx")
    assert identity_key("PyPI", "MarkupSafe") == identity_key("pypi", "markupsafe")


# --------------------------------------------------------------------------- #
# Building purls from graph records
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("ecosystem", "name", "version", "expected"),
    [
        ("pypi", "MarkupSafe", "2.1.5", "pkg:pypi/markupsafe@2.1.5"),
        ("npm", "@types/node", "20.11.0", "pkg:npm/%40types/node@20.11.0"),
        ("npm", "lodash", None, "pkg:npm/lodash"),
        ("go", "golang.org/x/text", "v0.14.0", "pkg:golang/golang.org/x/text@v0.14.0"),
        ("cargo", "rand", "0.8.5", "pkg:cargo/rand@0.8.5"),
        ("github-actions", "actions/checkout", "v4", "pkg:github/actions/checkout@v4"),
        (
            "github-actions",
            "github/codeql-action/init",
            "v3",
            "pkg:github/github/codeql-action@v3#init",
        ),
        ("github-actions", "solo", "v1", "pkg:github/solo@v1"),
        ("oci", "python", "3.12-slim", "pkg:oci/python?tag=3.12-slim"),
        ("oci", "library/python", "sha256:abcdef", "pkg:oci/python@sha256:abcdef"),
        (
            "oci",
            "ghcr.io/acme/api",
            "1.0",
            "pkg:oci/api?repository_url=ghcr.io/acme/api&tag=1.0",
        ),
        ("maven", "org.acme/widget", "1.0", "pkg:maven/org.acme/widget@1.0"),
        ("Rocky Linux", "bash", "5.1", "pkg:generic/bash@5.1"),
    ],
)
def test_purl_for(
    ecosystem: str, name: str, version: str | None, expected: str
) -> None:
    assert purl_for(ecosystem, name, version) == expected
    # Every built purl parses back to itself.
    assert normalize_purl(expected) == expected


@pytest.mark.parametrize(
    ("ecosystem", "name"),
    [
        ("workspace", "root"),
        ("dockerfile", "builder"),
        ("github-workflow", "ci"),
        ("pypi", "  "),
    ],
)
def test_local_nodes_have_no_purl(ecosystem: str, name: str) -> None:
    assert build_purl(ecosystem, name, "1.0") is None
    assert purl_for(ecosystem, name, "1.0") is None


def test_oci_purl_keeps_digest_and_tag() -> None:
    assert oci_purl("python", "3.12", "sha256:abcdef") == (
        "pkg:oci/python@sha256:abcdef?tag=3.12"
    )
    assert oci_purl("python", None, None) == "pkg:oci/python"
    assert oci_purl("", "1", None) is None


def test_canonical_purl_prefers_valid_incoming_purl() -> None:
    assert (
        canonical_purl("pypi", "Ignored", "9.9", "pkg:pypi/Jinja2@3.1.2")
        == "pkg:pypi/jinja2@3.1.2"
    )
    # Invalid incoming purls are rebuilt from the record.
    assert canonical_purl("pypi", "Jinja2", "3.1.2", "pkg:/bad") == (
        "pkg:pypi/jinja2@3.1.2"
    )
    assert canonical_purl("workspace", "root", None, None) is None


def test_node_identity_uses_purl_then_falls_back() -> None:
    # SPDX may name a Go module by a short name; the purl carries the path.
    assert node_identity("go", "text", "pkg:golang/golang.org/x/text@v0.14.0") == (
        "go",
        "golang.org/x/text",
    )
    assert node_identity("PyPI", "Markup_Safe", None) == ("pypi", "markup-safe")
    assert node_identity("npm", "a", "not-a-purl") == ("npm", "a")


# --------------------------------------------------------------------------- #
# Mutation-hardening edge cases (`make mutation`)
# --------------------------------------------------------------------------- #


def test_pypi_namespace_is_dropped_and_name_normalized() -> None:
    purl = parse_purl("pkg:pypi/ns/Foo.Bar_baz@1.0")
    assert purl.namespace is None
    assert purl.to_string() == "pkg:pypi/foo-bar-baz@1.0"


def test_docker_registry_trailing_slash_is_trimmed() -> None:
    purl = parse_purl("pkg:docker/team/app?repository_url=ghcr.io/")
    assert purl.to_string() == "pkg:oci/app?repository_url=ghcr.io/team/app"


def test_oci_subpath_is_preserved() -> None:
    purl = parse_purl("pkg:oci/nginx@sha256:abcdef0123#etc/nginx")
    assert purl.subpath == "etc/nginx"
    assert purl.to_string() == "pkg:oci/nginx@sha256:abcdef0123#etc/nginx"


def test_single_character_name_keeps_its_version() -> None:
    purl = parse_purl("pkg:pypi/a@1.0")
    assert (purl.name, purl.version) == ("a", "1.0")


def test_at_sign_after_slash_is_a_name_not_a_version() -> None:
    purl = parse_purl("pkg:generic/ns/@scope")
    assert (purl.namespace, purl.name, purl.version) == ("ns", "@scope", None)


def test_trailing_slash_after_version_is_ignored() -> None:
    purl = parse_purl("pkg:generic/foo@1.0/")
    assert (purl.name, purl.version) == ("foo", "1.0")


def test_qualifier_value_may_contain_equals_sign() -> None:
    purl = parse_purl("pkg:generic/foo?checksum=sha256:ab=cd")
    assert purl.qualifiers == (("checksum", "sha256:ab=cd"),)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("npm/left-pad", "Package URL 'npm/left-pad' must start with 'pkg:'."),
        ("pkg:1bad/x", "Package URL 'pkg:1bad/x' has an invalid type."),
        ("pkg:npm/", "Package URL 'pkg:npm/' has no name."),
        (
            "pkg:npm/x?=v",
            "Invalid qualifier '=v' in package URL 'pkg:npm/x?=v'.",
        ),
    ],
)
def test_purl_errors_name_the_offending_input(text: str, message: str) -> None:
    with pytest.raises(PurlError) as caught:
        parse_purl(text)
    assert str(caught.value) == message


def test_github_action_subpath_keeps_every_segment() -> None:
    built = build_purl("github-actions", "Owner/Repo/path/to/action", "v4")
    assert built is not None
    assert built.subpath == "path/to/action"
    assert built.to_string() == "pkg:github/owner/repo@v4#path/to/action"


@pytest.mark.parametrize(
    ("ecosystem", "name"),
    [("github-actions", "actions/checkout"), ("npm", "left-pad")],
)
def test_build_purl_keeps_caller_qualifiers(ecosystem: str, name: str) -> None:
    built = build_purl(ecosystem, name, "1.0.0", (("arch", "x86_64"),))
    assert built is not None
    assert built.qualifiers == (("arch", "x86_64"),)


def test_oci_purl_without_tag_has_no_qualifiers() -> None:
    digest = "sha256:" + "a" * 64
    assert oci_purl("nginx", None, digest) == f"pkg:oci/nginx@{digest}"
    assert oci_purl("nginx", "", None) == "pkg:oci/nginx"


def test_oci_purl_with_tag_and_registry() -> None:
    assert (
        oci_purl("ghcr.io/Team/App", "1.2", None)
        == "pkg:oci/app?repository_url=ghcr.io/team/app&tag=1.2"
    )


def test_generic_names_keep_leading_and_trailing_case() -> None:
    purl = parse_purl("pkg:generic/Xylophone/MaX@1.0/")
    assert (purl.namespace, purl.name, purl.version) == ("Xylophone", "MaX", "1.0")
