"""``make dast``: live-container DAST with ``nuclei`` plus a header baseline.

0. Template canary: every repo-local template in ``dast/nuclei/`` must fire
   against a deliberately insecure stdlib server, so they can never silently
   degrade into no-ops.
1. Starts ``supply-radar:ci`` hardened (read-only rootfs, ``noexec`` tmpfs, no
   capabilities, ``no-new-privileges``) published only on
   ``127.0.0.1:<port>``, with its SQLite DB on the tmpfs.
2. Waits for ``/healthz`` and checks the defensive-header baseline directly.
3. Runs the repo-local templates (every match is a violation) and, after
   ``nuclei -update-templates``, the community ``misconfig,exposure,headers``
   templates.
4. Fails on any repo-local match or on community findings of severity
   ``medium`` or higher. ``info``/``low``/``unknown`` findings are reported in
   ``build/l3/nuclei-community.jsonl`` only.

The container is always force-removed, even on failure or Ctrl-C.
"""

import argparse
import json
import sys
import threading
import urllib.request
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from scripts.l3_runtime import (
    LOOPBACK,
    LOOPBACK_PREFIX,
    REPO_ROOT,
    GateError,
    artifact_dir,
    free_port,
    loopback_url,
    require_tool,
    run,
    wait_for_http,
)

DEFAULT_IMAGE = "supply-radar:ci"
CONTAINER_PORT = 8082
HEALTH_PATH = "/healthz"
TEMPLATES = REPO_ROOT / "dast" / "nuclei"
COMMUNITY_TAGS = "misconfig,exposure,headers"
BLOCKING_SEVERITIES = frozenset({"medium", "high", "critical"})
REQUIRED_HEADERS: Mapping[str, str] = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "content-security-policy": "frame-ancestors 'none'",
    "permissions-policy": "camera=()",
}
CANARY_PASSWD = b"root:x:0:0:root:/root:/bin/bash\n"
CANARY_TRACEBACK = b'Traceback (most recent call last):\n  File "/app/x.py"\n'
CANARY_MCP = b'{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26"}}'


@dataclass(frozen=True)
class Finding:
    """One ``nuclei`` JSONL result."""

    template_id: str
    severity: str
    matched_at: str


def container_name(port: int) -> str:
    """Deterministic per-run container name."""
    return f"supply-radar-dast-{port}"


def docker_run_command(docker: str, image: str, name: str, port: int) -> list[str]:
    """Hardened, loopback-published ``docker run`` argv."""
    return [
        docker,
        "run",
        "--detach",
        "--rm",
        "--name",
        name,
        "--publish",
        f"{LOOPBACK}:{port}:{CONTAINER_PORT}",
        "--read-only",
        "--tmpfs",
        # In-container tmpfs mount spec (read-only rootfs), not a host temp path.
        "/tmp:rw,noexec,nosuid,size=64m",  # noqa: S108
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--env",
        "SUPPLY_DB_PATH=/tmp/supply_radar.db",  # noqa: S108
        image,
    ]


def docker_rm_command(docker: str, name: str) -> list[str]:
    """Force-remove the DAST container (idempotent)."""
    return [docker, "rm", "--force", name]


def nuclei_command(
    nuclei: str, target: str, output: Path, *, templates: Path | None
) -> list[str]:
    """Offline-friendly ``nuclei`` argv (no interactsh, no update checks)."""
    selection = (
        ["-t", str(templates)] if templates is not None else ["-tags", COMMUNITY_TAGS]
    )
    return [
        nuclei,
        "-u",
        target,
        *selection,
        "-jsonl-export",
        str(output),
        "-no-interactsh",
        "-disable-update-check",
        "-no-color",
        "-silent",
        "-rate-limit",
        "50",
        "-timeout",
        "10",
    ]


def parse_findings(jsonl: str) -> list[Finding]:
    """Parse ``nuclei`` JSONL output (blank lines ignored)."""
    findings: list[Finding] = []
    for line in jsonl.splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        info = record.get("info") or {}
        findings.append(
            Finding(
                template_id=str(record.get("template-id", "unknown")),
                severity=str(info.get("severity", "unknown")).lower(),
                matched_at=str(record.get("matched-at", "")),
            )
        )
    return findings


def blocking(findings: Sequence[Finding], *, repo_local: bool) -> list[Finding]:
    """Findings that fail the gate."""
    if repo_local:
        return list(findings)
    return [f for f in findings if f.severity in BLOCKING_SEVERITIES]


def header_violations(headers: Mapping[str, str]) -> list[str]:
    """Missing / weakened defensive headers (case-insensitive names)."""
    lowered = {name.lower(): value for name, value in headers.items()}
    problems: list[str] = []
    for name, needle in REQUIRED_HEADERS.items():
        value = lowered.get(name)
        if value is None:
            problems.append(f"missing header: {name}")
        elif needle not in value:
            problems.append(f"weak header: {name}: {value}")
    return problems


def fetch_headers(url: str) -> dict[str, str]:
    """Response headers of a loopback GET."""
    if not url.startswith(LOOPBACK_PREFIX):
        raise ValueError(f"refusing non-loopback URL: {url}")
    with urllib.request.urlopen(url, timeout=10) as response:  # noqa: S310
        return dict(response.headers.items())


def read_findings(path: Path) -> list[Finding]:
    """Findings exported by one nuclei pass (none if no file was written)."""
    if not path.is_file():
        return []
    return parse_findings(path.read_text(encoding="utf-8"))


def repo_template_ids(templates: Path = TEMPLATES) -> set[str]:
    """``id:`` of every repo-local nuclei template."""
    ids: set[str] = set()
    for path in sorted(templates.glob("*.yaml")):
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("id:"):
                ids.add(line.split(":", 1)[1].strip())
    return ids


class InsecureCanaryHandler(BaseHTTPRequestHandler):
    """Deliberately vulnerable endpoint every repo-local template must flag.

    No defensive headers, ``/etc/passwd`` on every ``GET``, an accepted
    foreign-Origin MCP ``initialize``, and Python tracebacks on other POSTs.
    """

    def _reply(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        self._reply(200, CANARY_PASSWD)

    def do_POST(self) -> None:  # noqa: N802 - http.server API
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        if self.path == "/mcp" and self.headers.get("Origin"):
            self._reply(200, CANARY_MCP)
            return
        self._reply(500, CANARY_TRACEBACK)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        """Keep canary traffic out of the gate log."""


@contextmanager
def insecure_canary() -> Iterator[str]:
    """Serve :class:`InsecureCanaryHandler` on an ephemeral loopback port."""
    server = ThreadingHTTPServer((LOOPBACK, 0), InsecureCanaryHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield loopback_url(int(server.server_address[1]))
    finally:
        server.shutdown()
        server.server_close()


def canary_problems(findings: Sequence[Finding], expected: set[str]) -> list[str]:
    """Repo-local templates that failed to fire on the insecure canary."""
    fired = {finding.template_id for finding in findings}
    missing = sorted(expected - fired)
    problems = [f"template never fired on canary: {tid}" for tid in missing]
    if not expected:
        problems.append("no repo-local nuclei templates found")
    return problems


def template_canary(nuclei: str, out_dir: Path) -> list[str]:
    """Run every repo-local template against the insecure canary."""
    output = out_dir / "nuclei-canary.jsonl"
    output.unlink(missing_ok=True)
    with insecure_canary() as target:
        run(nuclei_command(nuclei, target, output, templates=TEMPLATES))
    return canary_problems(read_findings(output), repo_template_ids())


def scan(nuclei: str, target: str, out_dir: Path, community: bool) -> list[str]:
    """Repo-local (and optionally community) nuclei passes against ``target``."""
    passes: list[tuple[str, Path | None]] = [("repo-local", TEMPLATES)]
    if community:
        run([nuclei, "-update-templates", "-silent", "-no-color"])
        passes.append(("community", None))
    problems: list[str] = []
    for label, templates in passes:
        output = out_dir / f"nuclei-{label}.jsonl"
        output.unlink(missing_ok=True)
        if run(nuclei_command(nuclei, target, output, templates=templates)) != 0:
            problems.append(f"nuclei {label} pass exited non-zero")
        findings = read_findings(output)
        print(f"nuclei {label}: {len(findings)} finding(s)")
        problems += [
            f"{label} {f.severity}: {f.template_id} at {f.matched_at}"
            for f in blocking(findings, repo_local=templates is not None)
        ]
    return problems


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default=DEFAULT_IMAGE)
    parser.add_argument("--startup-timeout", type=float, default=90.0)
    parser.add_argument(
        "--skip-community",
        action="store_true",
        help="only run repo-local templates (air-gapped hosts)",
    )
    return parser.parse_args(argv)


def _report(problems: Sequence[str]) -> int:
    for problem in problems:
        print(f"dast FAILED: {problem}", file=sys.stderr)
    if not problems:
        print("dast passed: headers baseline + nuclei clean")
    return 1 if problems else 0


def main(argv: Sequence[str] | None = None) -> int:
    """Run live DAST; ``0`` only with zero blocking findings."""
    args = _parse_args(argv)
    docker, nuclei = require_tool("docker"), require_tool("nuclei")
    out_dir = artifact_dir()
    canary = template_canary(nuclei, out_dir)
    if canary:
        return _report(canary)
    port = free_port()
    name = container_name(port)
    if run(docker_run_command(docker, args.image, name, port)) != 0:
        raise GateError(f"could not start container from {args.image}")
    try:
        if not wait_for_http(loopback_url(port, HEALTH_PATH), args.startup_timeout):
            return _report(["container never became healthy"])
        problems = header_violations(fetch_headers(loopback_url(port, "/")))
        problems += scan(nuclei, loopback_url(port), out_dir, not args.skip_community)
    finally:
        run(docker_rm_command(docker, name))
    return _report(problems)


if __name__ == "__main__":
    raise SystemExit(main())
