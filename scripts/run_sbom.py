"""``make sbom``: CycloneDX SBOM of the locked runtime dependency graph.

1. ``uv export --frozen --no-dev`` pins the runtime closure from ``uv.lock``.
2. ``syft`` catalogs it into ``build/l3/sbom.cdx.json`` (CycloneDX JSON). The
   checksum-verified ``syft`` binary on ``PATH`` is preferred (CI); otherwise
   the official ``anchore/syft`` container image, pinned by digest, is used.
3. The document is validated: ``bomFormat == CycloneDX`` and every runtime
   dependency declared in ``pyproject.toml`` is present as a component.
"""

import json
import os
import re
import shutil
import sys
import tomllib
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from scripts.install_l3_tool import TOOLS
from scripts.l3_runtime import (
    REPO_ROOT,
    GateError,
    artifact_dir,
    export_runtime_command,
    run,
)

SYFT_VERSION = TOOLS["syft"].version
# Fallback only (CI installs the checksum-verified binary); pinned by digest.
SYFT_IMAGE = (
    f"docker.io/anchore/syft:v{SYFT_VERSION}"
    "@sha256:b46e597614ddc78621e560af3fabf9346e35462ea1c886a38b30bcc7ca601a73"
)
SBOM_NAME = "sbom.cdx.json"
REQUIREMENT_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def normalize(name: str) -> str:
    """PEP 503 normalized distribution name."""
    return re.sub(r"[-_.]+", "-", name).lower()


def runtime_dependencies(pyproject: Path = REPO_ROOT / "pyproject.toml") -> set[str]:
    """Normalized names of ``[project].dependencies``."""
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    names: set[str] = set()
    for spec in data["project"]["dependencies"]:
        match = REQUIREMENT_NAME.match(spec)
        if match:
            names.add(normalize(match.group(1)))
    return names


def _container_user() -> str:
    getuid = getattr(os, "getuid", None)
    getgid = getattr(os, "getgid", None)
    if getuid is None or getgid is None:
        return "0:0"
    return f"{getuid()}:{getgid()}"


def syft_command(
    source_dir: Path, sbom: Path, syft: str | None, docker: str | None
) -> list[str]:
    """``syft`` argv: native binary first, pinned official container fallback."""
    if syft is not None:
        return [syft, "scan", f"dir:{source_dir}", "-o", f"cyclonedx-json={sbom}", "-q"]
    if docker is None:
        raise GateError("neither 'syft' nor 'docker' is available for the SBOM")
    return [
        docker,
        "run",
        "--rm",
        "--user",
        _container_user(),
        "--network",
        "none",
        "--volume",
        f"{source_dir}:/src:ro",
        "--volume",
        f"{sbom.parent}:/out",
        SYFT_IMAGE,
        "scan",
        "dir:/src",
        "-o",
        f"cyclonedx-json=/out/{sbom.name}",
        "-q",
    ]


def component_names(document: Mapping[str, Any]) -> set[str]:
    """Normalized component names of a CycloneDX document."""
    components = document.get("components") or []
    return {
        normalize(str(component.get("name", "")))
        for component in components
        if isinstance(component, dict)
    }


def validate_sbom(document: Mapping[str, Any], required: Iterable[str]) -> list[str]:
    """Problems with a generated CycloneDX SBOM (empty = valid)."""
    problems: list[str] = []
    if document.get("bomFormat") != "CycloneDX":
        problems.append(f"bomFormat is {document.get('bomFormat')!r}, not CycloneDX")
    if not str(document.get("specVersion", "")).startswith("1."):
        problems.append("missing CycloneDX specVersion")
    missing = sorted(set(required) - component_names(document))
    if missing:
        problems.append(f"runtime dependencies missing from SBOM: {missing}")
    return problems


def main(argv: Sequence[str] | None = None) -> int:
    """Generate and validate the SBOM; ``0`` only for a complete document."""
    del argv
    out_dir = artifact_dir()
    source_dir = out_dir / "sbom-input"
    source_dir.mkdir(exist_ok=True)
    sbom = out_dir / SBOM_NAME
    sbom.unlink(missing_ok=True)
    if run(export_runtime_command(source_dir / "requirements.txt")) != 0:
        print("sbom FAILED: could not export uv.lock", file=sys.stderr)
        return 1
    command = syft_command(
        source_dir, sbom, shutil.which("syft"), shutil.which("docker")
    )
    if run(command) != 0 or not sbom.is_file():
        print("sbom FAILED: syft did not produce an SBOM", file=sys.stderr)
        return 1
    document = json.loads(sbom.read_text(encoding="utf-8"))
    problems = validate_sbom(document, runtime_dependencies())
    for problem in problems:
        print(f"sbom FAILED: {problem}", file=sys.stderr)
    if not problems:
        print(f"sbom: {len(component_names(document))} components -> {sbom}")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
