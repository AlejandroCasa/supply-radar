"""CI installer for the pinned, checksum-verified ``L3`` gate binaries.

``uv run python -m scripts.install_l3_tool <tool> [<tool> ...]`` downloads the
exact release asset pinned in :data:`TOOLS` from GitHub Releases over HTTPS,
verifies its SHA-256 against the release's published checksum manifest
(refusing to install on any mismatch or missing entry), extracts the single
binary into ``$L3_BIN_DIR`` (default ``~/.local/bin``) and, on GitHub Actions,
appends that directory to ``$GITHUB_PATH``.

No third-party GitHub Action is involved, so the scanners CI runs are exactly
the versions pinned here.
"""

import argparse
import hashlib
import io
import os
import stat
import sys
import tarfile
import urllib.request
import zipfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

GITHUB = "https://github.com"
Fetcher = Callable[[str], bytes]


@dataclass(frozen=True)
class ToolRelease:
    """A pinned GitHub release asset and its checksum manifest."""

    name: str
    repo: str
    version: str
    asset: str
    checksums: str
    member: str

    @property
    def base_url(self) -> str:
        """Release download URL prefix."""
        return f"{GITHUB}/{self.repo}/releases/download/v{self.version}"

    @property
    def asset_url(self) -> str:
        """URL of the pinned archive / binary."""
        return f"{self.base_url}/{self.asset}"

    @property
    def checksums_url(self) -> str:
        """URL of the release's SHA-256 manifest."""
        return f"{self.base_url}/{self.checksums}"


def _release(
    name: str, repo: str, version: str, asset: str, checksums: str, member: str = ""
) -> ToolRelease:
    def fill(template: str) -> str:
        return template.format(v=version)

    return ToolRelease(
        name, repo, version, fill(asset), fill(checksums), member or name
    )


TOOLS: dict[str, ToolRelease] = {
    tool.name: tool
    for tool in (
        _release(
            "conftest",
            "open-policy-agent/conftest",
            "0.71.1",
            "conftest_{v}_Linux_x86_64.tar.gz",
            "checksums.txt",
        ),
        _release(
            "gitleaks",
            "gitleaks/gitleaks",
            "8.30.1",
            "gitleaks_{v}_linux_x64.tar.gz",
            "gitleaks_{v}_checksums.txt",
        ),
        _release(
            "osv-scanner",
            "google/osv-scanner",
            "2.7.1",
            "osv-scanner_linux_amd64",
            "osv-scanner_SHA256SUMS",
        ),
        _release(
            "trivy",
            "aquasecurity/trivy",
            "0.76.2",
            "trivy_{v}_Linux-64bit.tar.gz",
            "trivy_{v}_checksums.txt",
        ),
        _release(
            "nuclei",
            "projectdiscovery/nuclei",
            "3.11.1",
            "nuclei_{v}_linux_amd64.zip",
            "nuclei_{v}_checksums.txt",
        ),
        _release(
            "syft",
            "anchore/syft",
            "1.20.0",
            "syft_{v}_linux_amd64.tar.gz",
            "syft_{v}_checksums.txt",
        ),
    )
}


class ChecksumError(RuntimeError):
    """The downloaded asset does not match its published SHA-256."""


def parse_checksums(manifest: str) -> dict[str, str]:
    """``sha256sum``-style manifest -> ``{filename: hex digest}``."""
    entries: dict[str, str] = {}
    for line in manifest.splitlines():
        parts = line.split()
        if len(parts) >= 2 and len(parts[0]) == 64:
            entries[parts[-1].lstrip("*").removeprefix("./")] = parts[0].lower()
    return entries


def verify(release: ToolRelease, payload: bytes, manifest: str) -> str:
    """Return the verified digest or raise :class:`ChecksumError`."""
    expected = parse_checksums(manifest).get(release.asset)
    if expected is None:
        raise ChecksumError(f"{release.asset} is not listed in {release.checksums}")
    actual = hashlib.sha256(payload).hexdigest()
    if actual != expected:
        raise ChecksumError(f"{release.asset}: sha256 {actual} != {expected}")
    return actual


def extract(release: ToolRelease, payload: bytes) -> bytes:
    """The tool binary from a ``.tar.gz`` / ``.zip`` asset (or a raw binary)."""
    if release.asset.endswith(".tar.gz"):
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
            handle = archive.extractfile(archive.getmember(release.member))
            if handle is None:
                raise ChecksumError(f"{release.member} is not a regular file")
            return handle.read()
    if release.asset.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            return archive.read(release.member)
    return payload


def fetch(url: str) -> bytes:
    """HTTPS GET (GitHub Releases only)."""
    if not url.startswith(f"{GITHUB}/"):
        raise ValueError(f"refusing to download from {url}")
    # Scheme and host are pinned to https://github.com above.
    with urllib.request.urlopen(url, timeout=120) as response:  # noqa: S310
        data = response.read()
    assert isinstance(data, bytes)
    return data


def install(release: ToolRelease, bin_dir: Path, fetcher: Fetcher = fetch) -> Path:
    """Download, verify, extract and ``chmod +x`` one pinned tool."""
    payload = fetcher(release.asset_url)
    digest = verify(release, payload, fetcher(release.checksums_url).decode())
    bin_dir.mkdir(parents=True, exist_ok=True)
    target = bin_dir / release.name
    target.write_bytes(extract(release, payload))
    target.chmod(target.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"installed {release.name} v{release.version} (sha256 {digest}) -> {target}")
    return target


def default_bin_dir() -> Path:
    """``$L3_BIN_DIR`` or ``~/.local/bin``."""
    configured = os.environ.get("L3_BIN_DIR")
    return Path(configured) if configured else Path.home() / ".local" / "bin"


def export_path(bin_dir: Path) -> None:
    """Expose ``bin_dir`` to later GitHub Actions steps."""
    github_path = os.environ.get("GITHUB_PATH")
    if github_path:
        with Path(github_path).open("a", encoding="utf-8") as handle:
            handle.write(f"{bin_dir}\n")


def main(argv: Sequence[str] | None = None, fetcher: Fetcher = fetch) -> int:
    """Install every requested pinned tool."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tools", nargs="+", choices=sorted(TOOLS))
    args = parser.parse_args(argv)
    bin_dir = default_bin_dir()
    try:
        for name in args.tools:
            install(TOOLS[name], bin_dir, fetcher)
    except (ChecksumError, KeyError, OSError) as exc:
        print(f"install FAILED: {exc}", file=sys.stderr)
        return 1
    export_path(bin_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
