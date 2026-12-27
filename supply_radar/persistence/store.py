"""SQLite WAL snapshot store indexed by a deterministic SHA-256 payload digest."""

from __future__ import annotations

import hashlib
import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path

from supply_radar.engine.models import InputFormat
from supply_radar.schemas import AnalyzeResponse, SnapshotDetailResponse, SnapshotRecord

MAX_LIST_LIMIT = 500

_PRAGMAS = (
    "PRAGMA journal_mode=WAL;",
    "PRAGMA foreign_keys=ON;",
    "PRAGMA synchronous=NORMAL;",
    "PRAGMA busy_timeout=5000;",
)

_SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS snapshots (
        id TEXT PRIMARY KEY,
        payload_sha256 TEXT NOT NULL,
        input_format TEXT NOT NULL,
        filename TEXT,
        ref_label TEXT,
        blast_radius_score INTEGER NOT NULL,
        node_count INTEGER NOT NULL,
        vulnerability_count INTEGER NOT NULL,
        finding_count INTEGER NOT NULL,
        analysis_json TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS ix_snapshots_payload_sha256 "
    "ON snapshots (payload_sha256)",
    "CREATE INDEX IF NOT EXISTS ix_snapshots_created_at ON snapshots (created_at)",
)

_INSERT = (
    "INSERT INTO snapshots (id, payload_sha256, input_format, filename, "
    "ref_label, blast_radius_score, node_count, vulnerability_count, "
    "finding_count, analysis_json, created_at) "
    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)
_BY_ID = (
    "SELECT id, payload_sha256, input_format, filename, ref_label, "
    "blast_radius_score, node_count, vulnerability_count, finding_count, "
    "analysis_json, created_at FROM snapshots WHERE id = ?"
)
_BY_SHA = (
    "SELECT id, payload_sha256, input_format, filename, ref_label, "
    "blast_radius_score, node_count, vulnerability_count, finding_count, "
    "analysis_json, created_at FROM snapshots WHERE payload_sha256 = ? "
    "ORDER BY created_at DESC, rowid DESC"
)
_BY_SHA_AND_LABEL = (
    "SELECT id, payload_sha256, input_format, filename, ref_label, "
    "blast_radius_score, node_count, vulnerability_count, finding_count, "
    "analysis_json, created_at FROM snapshots "
    "WHERE payload_sha256 = ? AND ref_label IS ? LIMIT 1"
)
_LIST = (
    "SELECT id, payload_sha256, input_format, filename, ref_label, "
    "blast_radius_score, node_count, vulnerability_count, finding_count, "
    "analysis_json, created_at FROM snapshots "
    "ORDER BY created_at DESC, rowid DESC LIMIT ?"
)


def payload_sha256(input_format: InputFormat | str, content: str) -> str:
    """Return the SHA-256 hex digest of the canonical ``format NUL content`` bytes."""
    canonical = f"{InputFormat(input_format).value}\x00{content}".encode()
    return hashlib.sha256(canonical).hexdigest()


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


def _record(row: sqlite3.Row) -> SnapshotRecord:
    return SnapshotRecord(
        id=row["id"],
        payload_sha256=row["payload_sha256"],
        input_format=InputFormat(row["input_format"]),
        filename=row["filename"],
        ref_label=row["ref_label"],
        blast_radius_score=row["blast_radius_score"],
        node_count=row["node_count"],
        vulnerability_count=row["vulnerability_count"],
        finding_count=row["finding_count"],
        created_at=row["created_at"],
    )


def _detail(row: sqlite3.Row, *, deduplicated: bool = False) -> SnapshotDetailResponse:
    return SnapshotDetailResponse(
        snapshot=_record(row),
        analysis=AnalyzeResponse.model_validate_json(row["analysis_json"]),
        deduplicated=deduplicated,
    )


class SnapshotStore:
    """Append-mostly analysis snapshot store backed by a local SQLite WAL file."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        with self._connect() as conn:
            for statement in _SCHEMA:
                conn.execute(statement)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """Yield a configured connection that commits on success and closes."""
        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            for pragma in _PRAGMAS:
                conn.execute(pragma)
            with conn:
                yield conn

    def journal_mode(self) -> str:
        """Return the active SQLite journal mode (``"wal"`` when configured)."""
        with self._connect() as conn:
            row = conn.execute("PRAGMA journal_mode;").fetchone()
        return str(row[0]).lower()

    def save_snapshot(
        self,
        content: str,
        analysis: AnalyzeResponse,
        *,
        ref_label: str | None = None,
        deduplicate: bool = True,
    ) -> SnapshotDetailResponse:
        """Persist ``analysis`` of ``content``; reuse an identical labelled one."""
        digest = payload_sha256(analysis.input_format, content)
        with self._connect() as conn:
            if deduplicate:
                existing = conn.execute(_BY_SHA_AND_LABEL, (digest, ref_label))
                row = existing.fetchone()
                if row is not None:
                    return _detail(row, deduplicated=True)
            snapshot_id = uuid.uuid4().hex
            conn.execute(_INSERT, _row_values(snapshot_id, digest, analysis, ref_label))
            row = conn.execute(_BY_ID, (snapshot_id,)).fetchone()
        return _detail(row)

    def get_snapshot(self, snapshot_id: str) -> SnapshotDetailResponse | None:
        """Return a stored snapshot by id, or ``None`` when it does not exist."""
        with self._connect() as conn:
            row = conn.execute(_BY_ID, (snapshot_id,)).fetchone()
        return None if row is None else _detail(row)

    def get_by_sha256(self, digest: str) -> SnapshotDetailResponse | None:
        """Return the most recent snapshot with the given payload digest."""
        with self._connect() as conn:
            row = conn.execute(_BY_SHA, (digest.lower(),)).fetchone()
        return None if row is None else _detail(row)

    def list_snapshots(self, limit: int = 50) -> tuple[SnapshotRecord, ...]:
        """Return up to ``limit`` snapshot records, newest first."""
        bounded = max(1, min(limit, MAX_LIST_LIMIT))
        with self._connect() as conn:
            rows = conn.execute(_LIST, (bounded,)).fetchall()
        return tuple(_record(row) for row in rows)


class SnapshotDatabaseMissingError(FileNotFoundError):
    """Raised when a read-only lookup targets a database file that does not exist."""


def read_only_snapshot(
    db_path: str | Path, snapshot_id: str
) -> SnapshotDetailResponse | None:
    """Look up a snapshot through a ``mode=ro`` connection that never writes.

    Unlike :class:`SnapshotStore`, this neither creates the database file nor
    runs schema DDL, so it is safe for read-only surfaces such as MCP tools.
    The main database file is never modified; SQLite may still create the
    ``-wal``/``-shm`` coordination files that WAL-mode readers require.
    """
    path = Path(db_path).resolve()
    if not path.is_file():
        raise SnapshotDatabaseMissingError(f"Snapshot database not found: {path}")
    uri = f"{path.as_uri()}?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(_BY_ID, (snapshot_id,)).fetchone()
    return None if row is None else _detail(row)


def _row_values(
    snapshot_id: str,
    digest: str,
    analysis: AnalyzeResponse,
    ref_label: str | None,
) -> tuple[str | int | None, ...]:
    return (
        snapshot_id,
        digest,
        analysis.input_format.value,
        analysis.filename,
        ref_label,
        analysis.summary.blast_radius_score,
        analysis.summary.total_nodes,
        len(analysis.vulnerabilities),
        len(analysis.findings),
        analysis.model_dump_json(),
        _utc_now(),
    )
