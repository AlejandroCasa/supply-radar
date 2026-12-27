"""Static extraction of packages from Dockerfile ``RUN`` install commands.

Commands are tokenized and pattern-matched only; nothing is ever executed.
"""

from __future__ import annotations

import posixpath
import re
import shlex
from dataclasses import dataclass

from supply_radar.engine.models import PackageRecord

_SEGMENT_SPLIT = re.compile(r"&&|\|\||;|\|")
_PYTHON = re.compile(r"^python(\d+(\.\d+)?)?$")
_PIP = re.compile(r"^pip(\d+(\.\d+)?)?$")
_PYPI_SPEC = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?(.*)$")
_SYSTEM_SPEC = re.compile(r"^([a-z0-9][a-z0-9+._-]*)(=(.+))?$")
_NPM_NAME = re.compile(r"^(@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*$", re.I)
_EXACT_SEMVER = re.compile(r"^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$")
_COMMAND_PREFIXES = frozenset({"sudo", "env", "exec"})
_LOCAL_PREFIXES = (".", "/", "~", "$")
_LOCAL_SUFFIXES = (".txt", ".whl", ".tar.gz", ".zip", ".tgz", ".toml")
_VALUE_FLAGS = frozenset(
    {
        "-r",
        "--requirement",
        "-c",
        "--constraint",
        "-e",
        "--editable",
        "-i",
        "--index-url",
        "--extra-index-url",
        "--index",
        "--default-index",
        "-f",
        "--find-links",
        "-t",
        "--target",
        "--prefix",
        "--root",
        "--python",
        "-p",
        "--trusted-host",
        "--platform",
        "--group",
        "--registry",
        "--cache",
        "-o",
    }
)


@dataclass(frozen=True, slots=True)
class _Installer:
    prefix: tuple[str, ...]
    ecosystem: str


_INSTALLERS: tuple[_Installer, ...] = (
    _Installer(("pip", "install"), "pypi"),
    _Installer(("uv", "pip", "install"), "pypi"),
    _Installer(("uv", "add"), "pypi"),
    _Installer(("npm", "install"), "npm"),
    _Installer(("npm", "i"), "npm"),
    _Installer(("npm", "add"), "npm"),
    _Installer(("yarn", "add"), "npm"),
    _Installer(("yarn", "global", "add"), "npm"),
    _Installer(("pnpm", "add"), "npm"),
    _Installer(("apt-get", "install"), "deb"),
    _Installer(("apt", "install"), "deb"),
    _Installer(("apk", "add"), "apk"),
)


def packages_from_command(command: str) -> list[PackageRecord]:
    """Return every package installed by a shell ``command`` string."""
    records: list[PackageRecord] = []
    for segment in _SEGMENT_SPLIT.split(command):
        records.extend(_packages_from_segment(segment))
    return records


def _tokenize(segment: str) -> list[str]:
    try:
        return shlex.split(segment, posix=True)
    except ValueError:
        return segment.split()


def normalize_command(tokens: list[str]) -> list[str]:
    """Strip env assignments/``sudo`` and canonicalize python/pip executables."""
    start = 0
    while start < len(tokens) and (
        tokens[start] in _COMMAND_PREFIXES or "=" in tokens[start]
    ):
        start += 1
    words = tokens[start:]
    if not words:
        return []
    head = posixpath.basename(words[0])
    if _PYTHON.match(head) and words[1:3] == ["-m", "pip"]:
        return ["pip", *words[3:]]
    if _PIP.match(head):
        return ["pip", *words[1:]]
    return [head, *words[1:]]


def _strip_prefix(tokens: list[str], prefix: tuple[str, ...]) -> list[str] | None:
    position = 0
    for expected in prefix:
        while position < len(tokens) and tokens[position].startswith("-"):
            position += 1
        if position >= len(tokens) or tokens[position] != expected:
            return None
        position += 1
    return tokens[position:]


def _match_installer(tokens: list[str]) -> tuple[_Installer, list[str]] | None:
    for installer in _INSTALLERS:
        arguments = _strip_prefix(tokens, installer.prefix)
        if arguments is not None:
            return installer, arguments
    return None


def _positional(arguments: list[str]) -> list[str]:
    result: list[str] = []
    skip_next = False
    for token in arguments:
        if skip_next:
            skip_next = False
        elif token.startswith("-"):
            skip_next = token in _VALUE_FLAGS
        else:
            result.append(token)
    return result


def _is_local_reference(token: str) -> bool:
    return (
        token.startswith(_LOCAL_PREFIXES)
        or token.endswith(_LOCAL_SUFFIXES)
        or "://" in token
    )


def _packages_from_segment(segment: str) -> list[PackageRecord]:
    match = _match_installer(normalize_command(_tokenize(segment)))
    if match is None:
        return []
    installer, arguments = match
    records = (
        build_record(installer.ecosystem, token)
        for token in _positional(arguments)
        if not _is_local_reference(token)
    )
    return [record for record in records if record is not None]


def _make_record(
    ecosystem: str, name: str, version: str | None, constraint: str
) -> PackageRecord:
    return PackageRecord(
        id=f"{ecosystem}:{name}@{version}" if version else f"{ecosystem}:{name}",
        name=name,
        version=version,
        ecosystem=ecosystem,
        pinned=version is not None,
        tag=None if version is not None else (constraint or None),
        source=f"dockerfile-run:{constraint}" if constraint else "dockerfile-run",
    )


def _pypi_record(token: str) -> PackageRecord | None:
    match = _PYPI_SPEC.match(token)
    if match is None:
        return None
    name, constraint = match.group(1), match.group(3).strip()
    pinned = constraint.startswith("==") and "*" not in constraint
    version = constraint.lstrip("=").split(";")[0].strip() if pinned else None
    return _make_record("pypi", name.lower(), version or None, constraint)


def split_npm_spec(token: str) -> tuple[str, str]:
    """Split ``name@range`` (including ``@scope/name@range``) into parts."""
    index = token.find("@", 1)
    if index < 0:
        return token, ""
    return token[:index], token[index + 1 :]


def _npm_record(token: str) -> PackageRecord | None:
    name, constraint = split_npm_spec(token)
    if not _NPM_NAME.match(name):
        return None
    version = constraint if _EXACT_SEMVER.match(constraint) else None
    return _make_record("npm", name, version, constraint)


def _system_record(ecosystem: str, token: str) -> PackageRecord | None:
    match = _SYSTEM_SPEC.match(token)
    if match is None:
        return None
    version = match.group(3)
    return _make_record(ecosystem, match.group(1), version, "")


def build_record(ecosystem: str, token: str) -> PackageRecord | None:
    """Build a ``PackageRecord`` from a single install argument."""
    if ecosystem == "pypi":
        return _pypi_record(token)
    if ecosystem == "npm":
        return _npm_record(token)
    return _system_record(ecosystem, token)
