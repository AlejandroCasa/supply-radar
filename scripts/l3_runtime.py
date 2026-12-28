"""Shared, typed helpers for the offline ``L3`` gate runners in ``scripts/``.

Every runner (``run_api_fuzz``, ``run_mutation``, ``run_guarddog``,
``run_sbom``, ``run_dast``, ``run_redteam``) is invoked identically by the
``Makefile`` and by ``.github/workflows/ci.yml``. They only ever bind
``127.0.0.1``, shell out with fixed list-form argv (never a shell), and write
reports under ``build/l3/``.
"""

import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACT_DIR = REPO_ROOT / "build" / "l3"
LOOPBACK = "127.0.0.1"
LOOPBACK_PREFIX = f"http://{LOOPBACK}:"

Sleeper = Callable[[float], None]
Clock = Callable[[], float]


class GateError(RuntimeError):
    """A gate precondition failed (missing tool, service never became healthy)."""


def artifact_dir(root: Path = ARTIFACT_DIR) -> Path:
    """Create (if needed) and return the ``build/l3`` report directory."""
    root.mkdir(parents=True, exist_ok=True)
    return root


def free_port(host: str = LOOPBACK) -> int:
    """An OS-assigned free TCP port on ``host`` (loopback only)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        port = sock.getsockname()[1]
    assert isinstance(port, int)
    return port


def loopback_url(port: int, path: str = "") -> str:
    """``http://127.0.0.1:<port><path>`` with validation of the port range."""
    if not 0 < port < 65536:
        raise ValueError(f"invalid TCP port: {port}")
    return f"{LOOPBACK_PREFIX}{port}{path}"


def _probe(url: str, timeout: float) -> bool:
    if not url.startswith(LOOPBACK_PREFIX):
        raise ValueError(f"refusing to probe non-loopback URL: {url}")
    try:
        # Scheme and host are pinned to http://127.0.0.1 above.
        with urllib.request.urlopen(url, timeout=timeout) as response:  # noqa: S310
            return int(response.status) == 200
    except (urllib.error.URLError, OSError):
        return False


def wait_for_http(
    url: str,
    timeout: float = 60.0,
    interval: float = 0.5,
    *,
    sleep: Sleeper = time.sleep,
    clock: Clock = time.monotonic,
) -> bool:
    """Poll a loopback URL until it answers ``200`` or ``timeout`` elapses."""
    deadline = clock() + timeout
    while True:
        if _probe(url, timeout=min(5.0, max(timeout, 0.1))):
            return True
        if clock() >= deadline:
            return False
        sleep(interval)


def require_tool(name: str, which: Callable[[str], str | None] = shutil.which) -> str:
    """Absolute path of an external CLI, or a clear :class:`GateError`."""
    path = which(name)
    if path is None:
        raise GateError(f"required tool '{name}' is not on PATH")
    return path


def venv_tool(name: str) -> str:
    """Console script installed next to the running interpreter (``uv run``)."""
    candidate = Path(sys.executable).parent / name
    if candidate.is_file():
        return str(candidate)
    return require_tool(name)


def export_runtime_command(requirements: Path) -> list[str]:
    """Locked runtime-only ``uv export`` (no dev group, no project, no hashes)."""
    return [
        "uv",
        "export",
        "--quiet",
        "--frozen",
        "--no-dev",
        "--no-emit-project",
        "--no-hashes",
        "--format",
        "requirements-txt",
        "--output-file",
        str(requirements),
    ]


def run(
    argv: Sequence[str],
    *,
    env: Mapping[str, str] | None = None,
    cwd: Path = REPO_ROOT,
) -> int:
    """Run ``argv`` (no shell) streaming output; return its exit code."""
    print("+ " + " ".join(argv), flush=True)
    completed = subprocess.run(
        list(argv), cwd=cwd, env=None if env is None else dict(env), check=False
    )
    return completed.returncode


def capture(argv: Sequence[str], *, cwd: Path = REPO_ROOT) -> tuple[int, str]:
    """Run ``argv`` (no shell); stderr streams through, stdout is returned."""
    print("+ " + " ".join(argv), flush=True)
    completed = subprocess.run(
        list(argv), cwd=cwd, check=False, stdout=subprocess.PIPE, text=True
    )
    return completed.returncode, completed.stdout


def stop_process(process: "subprocess.Popen[bytes]", grace: float = 10.0) -> None:
    """Terminate a child process, escalating to ``kill`` after ``grace`` s."""
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=grace)
