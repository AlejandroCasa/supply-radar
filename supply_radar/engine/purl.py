"""Canonical Package URL (``purl``) identity, fully offline and deterministic.

Every package that SupplyRadar sees -- from a lockfile, a CycloneDX / SPDX SBOM,
an OSV advisory, or an OpenVEX statement -- is reduced to one canonical
``pkg:<type>/[<namespace>/]<name>[@<version>][?<qualifiers>][#<subpath>]``
string, so the same package matches across input formats.

Canonicalization rules (a strict subset of the purl specification plus the
ecosystems' own identity rules):

* ``pypi`` -- PEP 503: lowercase and collapse ``[-_.]+`` runs to ``-``.
* ``npm`` -- lowercase; a ``@scope`` is the namespace (emitted as ``%40scope``).
* ``golang`` / ``cargo`` / ``github`` -- lowercase namespace and name.
* ``github`` (GitHub Actions) -- ``owner/repo`` with an action path as subpath.
* ``oci`` -- the version is the content digest; a mutable tag moves to the
  ``tag`` qualifier and a non-default repository to ``repository_url``.
  ``pkg:docker/...`` inputs are folded into ``pkg:oci`` (Docker Hub's
  ``docker.io/`` registry and ``library/`` namespace are implied).
* any other type keeps its namespace and name verbatim (e.g. ``maven``).

Graph ecosystems and purl types differ in a few spellings (``go`` /
``golang``, ``github-actions`` / ``github``); :func:`purl_type` and
:func:`ecosystem_for_type` translate between them.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from types import MappingProxyType
from urllib.parse import quote, unquote

from supply_radar.secops.ecosystems import canonical_ecosystem

PackageIdentity = tuple[str, str]
Qualifiers = tuple[tuple[str, str], ...]

# Graph ecosystems that describe local structure rather than a published package.
NON_PACKAGE_ECOSYSTEMS = frozenset({"workspace", "dockerfile", "github-workflow"})

_TYPE = re.compile(r"^[a-z][a-z0-9.+-]*$")
_QUALIFIER_KEY = re.compile(r"^[a-z][a-z0-9._-]*$")
_PEP503 = re.compile(r"[-_.]+")
_DIGEST = re.compile(r"^[a-z0-9]+(?:[+._-][a-z0-9]+)*:[0-9a-f]{6,}$")
_SAFE = ".-_~:"
_DOCKER_REGISTRIES = (
    "docker.io/",
    "index.docker.io/",
    "registry-1.docker.io/",
    "registry.hub.docker.com/",
)
_ECOSYSTEM_BY_TYPE: Mapping[str, str] = MappingProxyType(
    {
        "golang": "go",
        "docker": "oci",
        "github": "github-actions",
        "githubactions": "github-actions",
    }
)
_TYPE_BY_ECOSYSTEM: Mapping[str, str] = MappingProxyType(
    {"go": "golang", "github-actions": "github"}
)
_LOWERCASE_TYPES = frozenset({"npm", "golang", "cargo", "github"})


class PurlError(ValueError):
    """Raised when a string is not a valid Package URL."""


def _quote(value: str, safe: str = _SAFE) -> str:
    return quote(value, safe=safe)


def _quote_path(value: str) -> str:
    return "/".join(_quote(segment) for segment in value.split("/"))


@dataclass(frozen=True, slots=True)
class PackageURL:
    """A parsed, canonical Package URL."""

    type: str
    name: str
    namespace: str | None = None
    version: str | None = None
    qualifiers: Qualifiers = ()
    subpath: str | None = None

    def to_string(self) -> str:
        """Render the canonical ``pkg:`` string."""
        text = f"pkg:{self.type}/"
        if self.namespace:
            text += _quote_path(self.namespace) + "/"
        text += _quote(self.name)
        if self.version:
            text += "@" + _quote(self.version)
        if self.qualifiers:
            pairs = (f"{k}={_quote(v, _SAFE + '/')}" for k, v in self.qualifiers)
            text += "?" + "&".join(pairs)
        if self.subpath:
            text += "#" + _quote_path(self.subpath)
        return text

    def __str__(self) -> str:
        return self.to_string()

    def qualifier(self, key: str) -> str | None:
        """Return the value of qualifier ``key``, if present."""
        return dict(self.qualifiers).get(key)

    @property
    def ecosystem(self) -> str:
        """The graph / OSV ecosystem key this purl type maps onto."""
        return ecosystem_for_type(self.type)

    @property
    def package_name(self) -> str:
        """The graph-style package name (``@scope/name``, module path, repo)."""
        if self.type == "oci":
            return self.qualifier("repository_url") or self.name
        joined = f"{self.namespace}/{self.name}" if self.namespace else self.name
        if self.type == "github" and self.subpath:
            return f"{joined}/{self.subpath}"
        return joined

    @property
    def identity(self) -> PackageIdentity:
        """Version-independent ``(ecosystem, normalized name)`` identity."""
        return identity_key(self.ecosystem, self.package_name)

    @property
    def versionless(self) -> str:
        """Canonical string without version, qualifiers, or subpath."""
        bare = replace(self, version=None, qualifiers=(), subpath=None)
        if self.type == "oci" and self.qualifier("repository_url"):
            repository = (("repository_url", self.package_name),)
            bare = replace(bare, qualifiers=repository)
        return bare.to_string()


# --------------------------------------------------------------------------- #
# Ecosystem <-> type translation and name normalization
# --------------------------------------------------------------------------- #


def ecosystem_for_type(purl_type: str) -> str:
    """Map a purl type (``golang``, ``docker``) onto a graph ecosystem key."""
    lowered = purl_type.strip().lower()
    return _ECOSYSTEM_BY_TYPE.get(lowered) or canonical_ecosystem(lowered)


def purl_type(ecosystem: str) -> str:
    """Map a graph / OSV ecosystem onto its purl type (``generic`` fallback)."""
    canonical = canonical_ecosystem(ecosystem)
    candidate = _TYPE_BY_ECOSYSTEM.get(canonical, canonical)
    return candidate if _TYPE.match(candidate) else "generic"


def docker_repository(name: str) -> str:
    """Strip Docker Hub's implied registry and ``library/`` namespace."""
    lowered = name.strip().lower()
    for prefix in _DOCKER_REGISTRIES:
        lowered = lowered.removeprefix(prefix)
    return lowered.removeprefix("library/")


def normalize_package_name(ecosystem: str, name: str) -> str:
    """Normalize a package name for identity matching within ``ecosystem``."""
    canonical = canonical_ecosystem(ecosystem)
    lowered = name.strip().lower()
    if canonical == "pypi":
        return _PEP503.sub("-", lowered)
    if canonical == "oci":
        return docker_repository(lowered)
    return lowered


def identity_key(ecosystem: str, name: str) -> PackageIdentity:
    """Version-independent identity of a package from ecosystem and name."""
    canonical = ecosystem_for_type(ecosystem)
    return (canonical, normalize_package_name(canonical, name))


# --------------------------------------------------------------------------- #
# Canonicalization
# --------------------------------------------------------------------------- #


def _canonical_pypi(purl: PackageURL) -> PackageURL:
    name = _PEP503.sub("-", purl.name.lower())
    return replace(purl, name=name, namespace=None)


def _canonical_lowercase(purl: PackageURL) -> PackageURL:
    namespace = purl.namespace.lower() if purl.namespace else None
    return replace(purl, name=purl.name.lower(), namespace=namespace)


def _oci_repository(purl: PackageURL) -> str:
    registry = purl.qualifier("repository_url")
    path = f"{purl.namespace}/{purl.name}" if purl.namespace else purl.name
    if purl.type == "docker":
        return f"{registry.rstrip('/')}/{path}" if registry else path
    return registry or path


def _canonical_oci(purl: PackageURL) -> PackageURL:
    repository = docker_repository(_oci_repository(purl))
    name = repository.rsplit("/", 1)[-1]
    version, tag = purl.version, purl.qualifier("tag")
    if version is not None and not _DIGEST.match(version.lower()):
        version, tag = None, tag or version
    extra = {k: v for k, v in purl.qualifiers if k not in {"repository_url", "tag"}}
    if repository != name:
        extra["repository_url"] = repository
    if tag:
        extra["tag"] = tag
    return PackageURL(
        type="oci",
        name=name,
        version=version.lower() if version else None,
        qualifiers=tuple(sorted(extra.items())),
        subpath=purl.subpath,
    )


_CANONICALIZERS: Mapping[str, Callable[[PackageURL], PackageURL]] = MappingProxyType(
    {
        "pypi": _canonical_pypi,
        "oci": _canonical_oci,
        "docker": _canonical_oci,
        "githubactions": lambda purl: _canonical_lowercase(
            replace(purl, type="github")
        ),
        **dict.fromkeys(_LOWERCASE_TYPES, _canonical_lowercase),
    }
)


def canonicalize(purl: PackageURL) -> PackageURL:
    """Apply the per-type canonical normalization rules."""
    canonicalizer = _CANONICALIZERS.get(purl.type)
    return purl if canonicalizer is None else canonicalizer(purl)


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #


def _split_version(path: str) -> tuple[str, str | None]:
    index = path.rfind("@")
    if index <= 0 or path[index - 1] == "/":
        return path, None
    return path[:index], unquote(path[index + 1 :]) or None


def _parse_qualifiers(query: str, text: str) -> Qualifiers:
    found: dict[str, str] = {}
    for item in filter(None, query.split("&")):
        key, separator, value = item.partition("=")
        key = key.lower()
        if not separator or not _QUALIFIER_KEY.match(key):
            raise PurlError(f"Invalid qualifier {item!r} in package URL {text!r}.")
        if value:
            found[key] = unquote(value)
    return tuple(sorted(found.items()))


def _clean_subpath(raw: str) -> str | None:
    segments = [unquote(part) for part in raw.split("/")]
    kept = [part for part in segments if part not in {"", ".", ".."}]
    return "/".join(kept) or None


def _split_scheme(text: str) -> str:
    scheme, separator, rest = text.strip().partition(":")
    if not separator or scheme.lower() != "pkg":
        raise PurlError(f"Package URL {text!r} must start with 'pkg:'.")
    return rest.lstrip("/")


def parse_purl(text: str) -> PackageURL:
    """Parse and canonicalize a Package URL or raise :class:`PurlError`."""
    rest, _, subpath = _split_scheme(text).partition("#")
    rest, _, query = rest.partition("?")
    raw_type, _, path = rest.partition("/")
    lowered_type = raw_type.lower()
    if not _TYPE.match(lowered_type):
        raise PurlError(f"Package URL {text!r} has an invalid type.")
    path, version = _split_version(path.strip("/"))
    segments = [unquote(part) for part in path.split("/") if part]
    if not segments or not segments[-1].strip():
        raise PurlError(f"Package URL {text!r} has no name.")
    purl = PackageURL(
        type=lowered_type,
        name=segments[-1],
        namespace="/".join(segments[:-1]) or None,
        version=version,
        qualifiers=_parse_qualifiers(query, text),
        subpath=_clean_subpath(subpath),
    )
    return canonicalize(purl)


def normalize_purl(text: str) -> str:
    """Return the canonical string form of ``text`` (raises on invalid input)."""
    return parse_purl(text).to_string()


def try_parse_purl(text: str | None) -> PackageURL | None:
    """Parse ``text`` leniently: ``None`` for absent or invalid input."""
    if not text:
        return None
    try:
        return parse_purl(text)
    except PurlError:
        return None


# --------------------------------------------------------------------------- #
# Building purls from graph records
# --------------------------------------------------------------------------- #


def _github_parts(name: str) -> tuple[str | None, str, str | None]:
    segments = [part for part in name.split("/") if part]
    if len(segments) < 2:
        return None, name, None
    return segments[0], segments[1], "/".join(segments[2:]) or None


def build_purl(
    ecosystem: str,
    name: str,
    version: str | None = None,
    qualifiers: Qualifiers = (),
) -> PackageURL | None:
    """Build the canonical purl of a graph package (``None`` for local nodes)."""
    canonical = canonical_ecosystem(ecosystem)
    if canonical in NON_PACKAGE_ECOSYSTEMS or not name.strip():
        return None
    kind = purl_type(canonical)
    if kind == "github":
        namespace, short, subpath = _github_parts(name.strip())
        raw = PackageURL(kind, short, namespace, version, qualifiers, subpath)
    elif kind == "oci":
        repository = (("repository_url", name.strip()),)
        raw = PackageURL(kind, name, None, version, qualifiers + repository)
    else:
        namespace, _, short = name.strip().rpartition("/")
        raw = PackageURL(kind, short, namespace or None, version, qualifiers)
    return canonicalize(raw)


def oci_purl(name: str, tag: str | None, digest: str | None) -> str | None:
    """Canonical ``pkg:oci`` purl of an image reference (digest is the version)."""
    qualifiers = (("tag", tag),) if tag else ()
    built = build_purl("oci", name, digest, qualifiers)
    return built.to_string() if built else None


def purl_for(ecosystem: str, name: str, version: str | None) -> str | None:
    """Canonical purl string of a graph package, or ``None`` for local nodes."""
    built = build_purl(ecosystem, name, version)
    return built.to_string() if built else None


def canonical_purl(
    ecosystem: str, name: str, version: str | None, raw: str | None = None
) -> str | None:
    """Canonicalize an incoming ``raw`` purl or build one from the record.

    A valid incoming purl (e.g. from a CycloneDX/SPDX SBOM) is preserved in
    canonical form; an invalid or absent one is rebuilt from the record.
    """
    parsed = try_parse_purl(raw)
    if parsed is not None:
        return parsed.to_string()
    return purl_for(ecosystem, name, version)


def node_identity(ecosystem: str, name: str, purl: str | None) -> PackageIdentity:
    """Identity of a graph node: from its purl when valid, else ecosystem/name."""
    parsed = try_parse_purl(purl)
    if parsed is not None:
        return parsed.identity
    return identity_key(ecosystem, name)
