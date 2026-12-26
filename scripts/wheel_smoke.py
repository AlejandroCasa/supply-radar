"""Isolated wheel build + standalone CLI smoke check for SupplyRadar.

Usage (from the repository root)::

    uv run python scripts/wheel_smoke.py

Steps, all inside a throw-away temporary directory outside the repository
(nothing is left behind in ``dist/``):

1. ``uv build --wheel`` the project.
2. Audit the wheel manifest: every runtime asset under ``supply_radar/``
   (``templates/``, ``static/``, ``catalogs/``) is packaged, the
   ``supply-radar`` console script is declared, and no tests, scripts, or
   bytecode leak in.
3. Create a clean virtual environment and install, with ``--offline`` (uv
   cache only, zero network), the ``uv.lock``-pinned and hash-verified runtime
   dependencies (``uv export --frozen --no-dev``) followed by the wheel itself
   (``--no-deps``), then ``uv pip check`` the result.
4. From the temporary directory, with ``PYTHONPATH``/``VIRTUAL_ENV`` stripped,
   prove ``supply_radar`` is imported from the venv (never the source tree)
   with its packaged assets, and run ``supply-radar --version``, ``--help``,
   and the gated self-audit ``supply-radar check <repo>``.

Exit code ``0`` on success, ``1`` on any failure.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from collections.abc import Mapping, Sequence
from pathlib import Path

PACKAGE = "supply_radar"
DATA_DIRS = ("templates", "static", "catalogs")
FORBIDDEN_PARTS = frozenset({"tests", "scripts", "__pycache__", ".github"})
CONSOLE_SCRIPT = "supply-radar = supply_radar.cli:main"
IGNORE_FILE = ".supply-radar-ignore.yaml"
STRIPPED_ENV = frozenset({"PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV"})

# Self-audit gates; the ``make dogfood`` / ``make check`` recipes must match.
GATE_FLAGS = (
    "--fail-on-slopsquat",
    "--deny-licenses",
    "AGPL-3.0,SSPL-1.0",
    "--max-risk-score",
    "60",
)

# Runs as ``python -I -c _PROBE <repo>`` inside the isolated venv.
_PROBE = """
import sys
from pathlib import Path

import supply_radar
from supply_radar.main import app

pkg = Path(supply_radar.__file__).resolve().parent
repo = Path(sys.argv[1]).resolve()
if pkg.is_relative_to(repo):
    sys.exit(f"supply_radar imported from the source tree: {pkg}")
for rel in (
    "templates/index.html",
    "static/css/cockpit.css",
    "static/js/main.js",
    "catalogs/osv_advisories.json",
    "catalogs/spdx_licenses.yaml",
    "catalogs/trusted_packages.yaml",
):
    if not (pkg / rel).is_file():
        sys.exit(f"missing packaged asset: {rel}")
print(f"supply_radar {supply_radar.__version__} ({app.title}) imported from {pkg}")
"""


class SmokeError(RuntimeError):
    """Raised when the wheel or its standalone CLI fails a smoke check."""


# --------------------------------------------------------------------------- #
# Pure helpers (unit-tested)
# --------------------------------------------------------------------------- #


def expected_package_data(package_dir: Path) -> list[str]:
    """Wheel member names of every runtime data file under ``package_dir``."""
    return sorted(
        f"{PACKAGE}/{path.relative_to(package_dir).as_posix()}"
        for directory in DATA_DIRS
        for path in (package_dir / directory).rglob("*")
        if path.is_file() and "__pycache__" not in path.parts
    )


def _forbidden(name: str) -> bool:
    return bool(FORBIDDEN_PARTS.intersection(name.split("/"))) or name.endswith(".pyc")


def _declares_console_script(entry_points: str) -> bool:
    lines = {" ".join(line.split()) for line in entry_points.splitlines()}
    return CONSOLE_SCRIPT in lines


def manifest_problems(
    names: Sequence[str], expected: Sequence[str], entry_points: str
) -> list[str]:
    """List every integrity problem of a wheel manifest (empty when sound)."""
    members = set(names)
    problems = [] if expected else ["no runtime package data found in the source"]
    if f"{PACKAGE}/__init__.py" not in members:
        problems.append(f"missing package module: {PACKAGE}/__init__.py")
    problems += [f"missing package data: {n}" for n in expected if n not in members]
    problems += [
        f"unexpected wheel member: {n}" for n in sorted(members) if _forbidden(n)
    ]
    if not _declares_console_script(entry_points):
        problems.append(f"missing console script: {CONSOLE_SCRIPT}")
    return problems


def audit_wheel(wheel: Path, expected: Sequence[str]) -> list[str]:
    """Open ``wheel`` and return its manifest problems."""
    with zipfile.ZipFile(wheel) as archive:
        names = archive.namelist()
        entry_files = [n for n in names if n.endswith(".dist-info/entry_points.txt")]
        entry_points = "".join(
            archive.read(name).decode("utf-8") for name in entry_files
        )
    return manifest_problems(names, expected, entry_points)


def venv_bin(venv: Path, name: str, windows: bool = os.name == "nt") -> Path:
    """Path of executable ``name`` inside ``venv`` for the host platform."""
    if windows:
        return venv / "Scripts" / f"{name}.exe"
    return venv / "bin" / name


def clean_env(environ: Mapping[str, str]) -> dict[str, str]:
    """Copy ``environ`` without variables that could leak the source tree."""
    return {key: value for key, value in environ.items() if key not in STRIPPED_ENV}


def check_command(repo: Path) -> list[str]:
    """The gated ``supply-radar check`` self-audit arguments for ``repo``."""
    return [
        "check",
        str(repo),
        *GATE_FLAGS,
        "--source-dir",
        str(repo / PACKAGE),
        "--ignore-file",
        str(repo / IGNORE_FILE),
    ]


# --------------------------------------------------------------------------- #
# Subprocess steps
# --------------------------------------------------------------------------- #


def _run(cmd: Sequence[str | Path], cwd: Path, env: Mapping[str, str]) -> None:
    args = [str(part) for part in cmd]
    print("+ " + " ".join(args), flush=True)
    # Fixed argv lists (resolved uv / venv executables), never a shell.
    subprocess.run(args, cwd=cwd, env=dict(env), check=True)  # noqa: S603


def build_wheel(uv: str, repo: Path, out_dir: Path, env: Mapping[str, str]) -> Path:
    """Build exactly one wheel of the project into ``out_dir``."""
    _run([uv, "build", "--wheel", "--out-dir", out_dir], repo, env)
    wheels = sorted(out_dir.glob(f"{PACKAGE}-*.whl"))
    if len(wheels) != 1:
        raise SmokeError(f"expected one {PACKAGE} wheel, found {len(wheels)}")
    return wheels[0]


def install_isolated(
    uv: str, repo: Path, wheel: Path, work: Path, env: Mapping[str, str]
) -> Path:
    """Install lock-pinned runtime deps + the wheel offline into a fresh venv."""
    venv = work / "venv"
    requirements = work / "requirements.txt"
    _run(
        [
            uv,
            "export",
            "--frozen",
            "--no-dev",
            "--no-emit-project",
            "--format",
            "requirements.txt",
            "--output-file",
            requirements,
        ],
        repo,
        env,
    )
    _run([uv, "venv", "--offline", "--python", sys.executable, venv], work, env)
    python = venv_bin(venv, "python")
    pip: list[str | Path] = [uv, "pip", "install", "--offline", "--python", python]
    _run([*pip, "-r", requirements], work, env)
    _run([*pip, "--no-deps", wheel], work, env)
    _run([uv, "pip", "check", "--python", python], work, env)
    return venv


def smoke_cli(venv: Path, repo: Path, work: Path, env: Mapping[str, str]) -> None:
    """Exercise the installed package and console script outside the repo."""
    cli = venv_bin(venv, "supply-radar")
    _run([venv_bin(venv, "python"), "-I", "-c", _PROBE, repo], work, env)
    _run([cli, "--version"], work, env)
    _run([cli, "--help"], work, env)
    _run([cli, *check_command(repo)], work, env)


def run_smoke(repo: Path) -> None:
    """Build, audit, install, and exercise the wheel (raises on failure)."""
    uv = shutil.which("uv")
    if uv is None:
        raise SmokeError("uv executable not found on PATH")
    expected = expected_package_data(repo / PACKAGE)
    env = clean_env(os.environ)
    with tempfile.TemporaryDirectory(prefix="supply-radar-wheel-smoke-") as tmp:
        work = Path(tmp)
        wheel = build_wheel(uv, repo, work / "dist", env)
        problems = audit_wheel(wheel, expected)
        if problems:
            raise SmokeError("wheel manifest:\n  " + "\n  ".join(problems))
        print(f"wheel manifest OK: {wheel.name} ({len(expected)} data files)")
        venv = install_isolated(uv, repo, wheel, work, env)
        smoke_cli(venv, repo, work, env)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint; returns the process exit code."""
    parser = argparse.ArgumentParser(
        description="Isolated wheel build + standalone CLI smoke check."
    )
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    args = parser.parse_args(argv)
    try:
        run_smoke(args.repo.resolve())
    except (SmokeError, subprocess.CalledProcessError) as exc:
        print(f"wheel smoke: FAIL: {exc}", file=sys.stderr)
        return 1
    print("wheel smoke: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
