"""Unit and HTTP tests for the SQLite WAL snapshot store."""

from __future__ import annotations

import hashlib
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from supply_radar import api as api_module
from supply_radar.api import MAX_BODY_BYTES, get_snapshot_store
from supply_radar.config import Settings
from supply_radar.engine.models import InputFormat
from supply_radar.engine.scenarios import get_scenario
from supply_radar.engine.service import analyze_content
from supply_radar.main import app
from supply_radar.persistence.store import SnapshotStore, payload_sha256

SCENARIO = get_scenario("npm-transitive-pollution")
assert SCENARIO is not None
CONTENT = SCENARIO.content
ANALYSIS = analyze_content(CONTENT, SCENARIO.input_format, SCENARIO.filename)


@pytest.fixture()
def store(tmp_path: Path) -> SnapshotStore:
    return SnapshotStore(tmp_path / "snapshots.db")


@pytest.fixture()
def client(store: SnapshotStore) -> Iterator[TestClient]:
    app.dependency_overrides[get_snapshot_store] = lambda: store
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()


# --------------------------------------------------------------------------- #
# Store
# --------------------------------------------------------------------------- #


def test_store_enables_wal_and_pragmas(store: SnapshotStore) -> None:
    assert store.journal_mode() == "wal"
    with store._connect() as conn:
        assert conn.execute("PRAGMA foreign_keys;").fetchone()[0] == 1
        assert conn.execute("PRAGMA synchronous;").fetchone()[0] == 1  # NORMAL
        assert conn.execute("PRAGMA busy_timeout;").fetchone()[0] == 5000


def test_payload_sha256_is_deterministic_and_format_scoped() -> None:
    expected = hashlib.sha256(b"package-lock.json\x00abc").hexdigest()
    assert payload_sha256(InputFormat.PACKAGE_LOCK, "abc") == expected
    assert payload_sha256("package-lock.json", "abc") == expected
    assert payload_sha256(InputFormat.UV_LOCK, "abc") != expected


def test_payload_sha256_is_indexed(store: SnapshotStore) -> None:
    with sqlite3.connect(store.db_path) as conn:
        plan = conn.execute(
            "EXPLAIN QUERY PLAN SELECT id FROM snapshots WHERE payload_sha256 = ?",
            ("x",),
        ).fetchall()
    assert any("ix_snapshots_payload_sha256" in str(row) for row in plan)


def test_save_and_get_roundtrip(store: SnapshotStore) -> None:
    saved = store.save_snapshot(CONTENT, ANALYSIS, ref_label="main")
    record = saved.snapshot
    assert saved.deduplicated is False
    assert record.payload_sha256 == payload_sha256(ANALYSIS.input_format, CONTENT)
    assert record.ref_label == "main"
    assert record.input_format is InputFormat.PACKAGE_LOCK
    assert record.node_count == ANALYSIS.summary.total_nodes
    assert record.vulnerability_count == len(ANALYSIS.vulnerabilities)
    assert record.finding_count == len(ANALYSIS.findings)
    assert record.blast_radius_score == ANALYSIS.summary.blast_radius_score
    assert record.created_at.endswith("+00:00")
    loaded = store.get_snapshot(record.id)
    assert loaded is not None
    assert loaded.analysis == ANALYSIS
    assert store.get_snapshot("missing") is None


def test_deduplicates_on_sha256_and_label(store: SnapshotStore) -> None:
    first = store.save_snapshot(CONTENT, ANALYSIS, ref_label="main")
    again = store.save_snapshot(CONTENT, ANALYSIS, ref_label="main")
    assert again.deduplicated is True
    assert again.snapshot.id == first.snapshot.id
    unlabeled = store.save_snapshot(CONTENT, ANALYSIS)
    unlabeled_again = store.save_snapshot(CONTENT, ANALYSIS)
    assert unlabeled.snapshot.id != first.snapshot.id
    assert unlabeled_again.snapshot.id == unlabeled.snapshot.id
    forced = store.save_snapshot(CONTENT, ANALYSIS, deduplicate=False)
    assert forced.snapshot.id != unlabeled.snapshot.id
    assert len(store.list_snapshots()) == 3


def test_get_by_sha256_returns_latest(store: SnapshotStore) -> None:
    store.save_snapshot(CONTENT, ANALYSIS, ref_label="main")
    latest = store.save_snapshot(CONTENT, ANALYSIS, ref_label="pr-1")
    digest = latest.snapshot.payload_sha256
    found = store.get_by_sha256(digest.upper())
    assert found is not None
    assert found.snapshot.id == latest.snapshot.id
    assert store.get_by_sha256("0" * 64) is None


def test_list_snapshots_newest_first_and_bounded(store: SnapshotStore) -> None:
    ids = [
        store.save_snapshot(CONTENT, ANALYSIS, ref_label=f"r{i}").snapshot.id
        for i in range(3)
    ]
    listed = store.list_snapshots()
    assert [r.id for r in listed] == list(reversed(ids))
    assert len(store.list_snapshots(limit=1)) == 1
    assert len(store.list_snapshots(limit=0)) == 1


def test_store_persists_across_instances(tmp_path: Path) -> None:
    path = tmp_path / "shared.db"
    saved = SnapshotStore(path).save_snapshot(CONTENT, ANALYSIS)
    assert SnapshotStore(str(path)).get_snapshot(saved.snapshot.id) is not None


def test_default_dependency_uses_settings_db_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "configured.db"
    monkeypatch.setattr(
        api_module, "get_settings", lambda: Settings(db_path=str(db_path))
    )
    store = get_snapshot_store()
    assert store.db_path == db_path
    assert get_snapshot_store() is store
    assert db_path.exists()


# --------------------------------------------------------------------------- #
# HTTP: /api/v1/snapshots
# --------------------------------------------------------------------------- #


def test_snapshot_api_roundtrip(client: TestClient) -> None:
    created = client.post(
        "/api/v1/snapshots",
        json={"content": CONTENT, "filename": "package-lock.json", "ref_label": "pr-9"},
    )
    assert created.status_code == 201, created.text
    body = created.json()
    snapshot_id = body["snapshot"]["id"]
    assert body["deduplicated"] is False
    assert body["snapshot"]["ref_label"] == "pr-9"
    assert len(body["snapshot"]["payload_sha256"]) == 64
    assert body["analysis"]["summary"]["total_nodes"] == ANALYSIS.summary.total_nodes

    repeat = client.post(
        "/api/v1/snapshots",
        json={"content": CONTENT, "filename": "package-lock.json", "ref_label": "pr-9"},
    )
    assert repeat.json()["deduplicated"] is True
    assert repeat.json()["snapshot"]["id"] == snapshot_id

    listed = client.get("/api/v1/snapshots")
    assert listed.status_code == 200
    assert [s["id"] for s in listed.json()["snapshots"]] == [snapshot_id]

    fetched = client.get(f"/api/v1/snapshots/{snapshot_id}")
    assert fetched.status_code == 200
    assert fetched.json()["snapshot"]["id"] == snapshot_id


def test_snapshot_api_unknown_id_is_404(client: TestClient) -> None:
    response = client.get("/api/v1/snapshots/does-not-exist")
    assert response.status_code == 404
    assert "does-not-exist" in response.json()["detail"]


def test_snapshot_api_rejects_malformed_and_invalid_limit(client: TestClient) -> None:
    bad = client.post(
        "/api/v1/snapshots",
        json={"content": "{oops", "input_format": "package-lock.json"},
    )
    assert bad.status_code == 400
    assert client.get("/api/v1/snapshots", params={"limit": 0}).status_code == 422


def test_snapshot_api_body_size_guard(client: TestClient) -> None:
    response = client.post(
        "/api/v1/snapshots",
        content=b"{}",
        headers={
            "content-type": "application/json",
            "content-length": str(MAX_BODY_BYTES + 1),
        },
    )
    assert response.status_code == 413
