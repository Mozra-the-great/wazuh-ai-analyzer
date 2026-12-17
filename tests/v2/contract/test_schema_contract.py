"""The frozen schema and value contract (R1, R2, R6, C2).

If one of these tests has to change, an external reader (a metrics exporter) is
affected. Change the contract only by adding to it.
"""

from __future__ import annotations

import re
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from v2.contract.exporter_sql import collect
from v2.helpers import FakeClock
from wazuh_ai_analyzer.storage import contract
from wazuh_ai_analyzer.storage.db import Database
from wazuh_ai_analyzer.storage.repo import NewFinding, Repository
from wazuh_ai_analyzer.storage.schema import migrate

# (name, declared type, not null, default, primary key)
BATCHES_COLUMNS = [
    ("id", "INTEGER", 0, None, 1),
    ("created_at", "TEXT", 1, None, 0),
    ("alert_count", "INTEGER", 1, None, 0),
    ("raw_groups", "TEXT", 1, None, 0),
    ("summary", "TEXT", 0, None, 0),
    ("overall_risk", "TEXT", 0, "'unknown'", 0),
    ("status", "TEXT", 0, "'pending'", 0),
    ("source", "TEXT", 0, "'live'", 0),
    ("attempts", "INTEGER", 1, "0", 0),
    ("next_attempt", "REAL", 0, None, 0),
    ("first_error_at", "TEXT", 0, None, 0),
    ("last_error", "TEXT", 0, None, 0),
    ("claimed_at", "REAL", 0, None, 0),
    ("bad_responses", "INTEGER", 1, "0", 0),
    # added by the rewrite
    ("mode", "TEXT", 1, "'llm'", 0),
    ("decision_version", "TEXT", 0, None, 0),
    # scratch space of the decision backend (#88); not part of the read interface
    ("decision_partial", "TEXT", 0, None, 0),
    # claim order of the retry queue (#97); not part of the read interface
    ("max_level", "INTEGER", 1, "0", 0),
]
FINDINGS_COLUMNS = [
    ("id", "INTEGER", 0, None, 1),
    ("batch_id", "INTEGER", 1, None, 0),
    ("title", "TEXT", 1, None, 0),
    ("severity", "TEXT", 1, None, 0),
    ("description", "TEXT", 1, None, 0),
    ("recommendation", "TEXT", 1, None, 0),
    ("affected_agents", "TEXT", 0, None, 0),
    ("rule_ids", "TEXT", 0, None, 0),
    # added by the rewrite
    ("confidence", "REAL", 0, None, 0),
    ("decision", "TEXT", 0, None, 0),
]
LEGACY_INDEXES = {
    "idx_findings_severity",
    "idx_findings_batch",
    "idx_batches_created",
    "idx_batches_source",
    "idx_batches_retry",
}


def columns(db: Database, table: str) -> list[tuple[Any, ...]]:
    with db.reader() as conn:
        # `table` is always a literal of this file.
        rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return [(r["name"], r["type"], r["notnull"], r["dflt_value"], r["pk"]) for r in rows]


def test_value_sets_are_frozen() -> None:
    assert contract.SEVERITIES == ("critical", "high", "medium", "low", "info")
    assert contract.OVERALL_RISKS == ("critical", "high", "medium", "low", "info", "unknown")
    assert contract.SOURCES == ("live", "history")
    assert contract.STATUSES == ("pending", "analyzing", "done", "error")
    assert contract.ANALYSIS_MODES == ("llm", "decision")


def test_batches_and_findings_columns_are_frozen(database: Database) -> None:
    assert columns(database, "batches") == BATCHES_COLUMNS
    assert columns(database, "findings") == FINDINGS_COLUMNS


# The schema the former single-file service (`analyzer.py`, removed in #91) created,
# word for word. Installations that upgrade from it start from this database.
LEGACY_SCHEMA = """
CREATE TABLE IF NOT EXISTS batches (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at    TEXT    NOT NULL,
    alert_count   INTEGER NOT NULL,
    raw_groups    TEXT    NOT NULL,
    summary       TEXT,
    overall_risk  TEXT    DEFAULT 'unknown',
    status        TEXT    DEFAULT 'pending',
    source        TEXT    DEFAULT 'live',
    attempts      INTEGER NOT NULL DEFAULT 0,
    next_attempt  REAL,
    first_error_at TEXT,
    last_error    TEXT,
    claimed_at    REAL,
    bad_responses INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS findings (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id        INTEGER NOT NULL,
    title           TEXT    NOT NULL,
    severity        TEXT    NOT NULL,
    description     TEXT    NOT NULL,
    recommendation  TEXT    NOT NULL,
    affected_agents TEXT,
    rule_ids        TEXT,
    FOREIGN KEY (batch_id) REFERENCES batches(id)
);

CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_batch    ON findings(batch_id);
CREATE INDEX IF NOT EXISTS idx_batches_created   ON batches(created_at);
CREATE INDEX IF NOT EXISTS idx_batches_source    ON batches(source);
CREATE INDEX IF NOT EXISTS idx_batches_retry ON batches(status, next_attempt);
"""


def test_the_migration_only_adds_columns_to_a_legacy_database(tmp_path: Path) -> None:
    """Every column of the legacy schema is still there, with an identical definition."""
    path = tmp_path / "legacy" / "analyses.db"
    path.parent.mkdir()
    with sqlite3.connect(path) as conn:
        conn.executescript(LEGACY_SCHEMA)
    conn.close()
    legacy = Database(path)
    before = {table: columns(legacy, table) for table in ("batches", "findings")}
    assert [c[0] for c in before["batches"]] == [c[0] for c in BATCHES_COLUMNS[:14]]
    assert [c[0] for c in before["findings"]] == [c[0] for c in FINDINGS_COLUMNS[:8]]
    migrate(legacy)
    added = {"batches": 4, "findings": 2}
    for table in before:
        after = columns(legacy, table)
        assert after[: len(before[table])] == before[table]
        assert len(after) == len(before[table]) + added[table]
    fresh = Database(tmp_path / "fresh" / "analyses.db")
    (tmp_path / "fresh").mkdir()
    migrate(fresh)
    assert columns(legacy, "batches") == columns(fresh, "batches")
    assert columns(legacy, "findings") == columns(fresh, "findings")
    with legacy.reader() as conn:
        indexes = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'")}
    assert indexes >= LEGACY_INDEXES


def test_tables_stay_autoincrement(database: Database) -> None:
    with database.reader() as conn:
        for table in (contract.TABLE_BATCHES, contract.TABLE_FINDINGS):
            sql = conn.execute("SELECT sql FROM sqlite_master WHERE name=?", (table,)).fetchone()[0]
            assert re.search(r"INTEGER PRIMARY KEY AUTOINCREMENT", sql), table


def test_indexes_are_kept(database: Database) -> None:
    with database.reader() as conn:
        indexes = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'")}
    assert indexes >= LEGACY_INDEXES


def test_finding_ids_are_never_reused_and_sqlite_sequence_tracks_them(
    repo: Repository, database: Database
) -> None:
    batch_id = repo.insert_batch(alert_count=1, raw_groups="[]", source="live")
    finding = NewFinding(title="t", severity="low", description="d", recommendation="r")
    first = repo.complete_batch(batch_id, summary="s", overall_risk="low", findings=[finding] * 3)
    with database.transaction() as conn:
        conn.execute("DELETE FROM findings WHERE id=?", (first[-1],))
    with database.reader() as conn:
        assert (
            conn.execute("SELECT seq FROM sqlite_sequence WHERE name='findings'").fetchone()[0]
            == first[-1]
        )
    batch_two = repo.insert_batch(alert_count=1, raw_groups="[]", source="live")
    [again] = repo.complete_batch(batch_two, summary="s", overall_risk="low", findings=[finding])
    assert again > first[-1]


def test_created_at_is_iso_8601_utc_with_seconds(repo: Repository, clock: FakeClock) -> None:
    batch_id = repo.insert_batch(alert_count=1, raw_groups="[]", source="live")
    batch = repo.get_batch(batch_id)
    assert batch is not None
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00", batch.created_at)
    parsed = datetime.fromisoformat(batch.created_at)
    assert parsed.utcoffset() == timedelta(0)
    assert parsed.timestamp() == clock.now


@pytest.mark.parametrize(
    ("timestamp", "legacy"),  # recorded from the legacy implementation before its removal
    [
        (0.0, "1970-01-01T00:00:00+00:00"),
        (1_700_000_000.4, "2023-11-14T22:13:20+00:00"),
        (1_790_000_000.999, "2026-09-21T14:13:20+00:00"),
    ],
)
def test_created_at_format_equals_the_legacy_format(timestamp: float, legacy: str) -> None:
    assert contract.iso_utc(timestamp) == legacy


def test_created_at_sorts_like_time(repo: Repository, clock: FakeClock) -> None:
    ids = []
    for _ in range(4):
        ids.append(repo.insert_batch(alert_count=1, raw_groups="[]", source="live"))
        clock.advance(3600 * 7)
    stamps = [b.created_at for i in ids if (b := repo.get_batch(i)) is not None]
    assert stamps == sorted(stamps)
    assert len(set(stamps)) == 4


# The `last_error` texts are pinned word for word in test_exporter_queries.py
# (`test_the_four_german_prefixes_word_for_word`).


def test_exporter_can_read_while_a_writer_holds_the_database_open(database: Database) -> None:
    """WAL: a `mode=ro` reader works next to an open write connection."""
    writer = database.connect()
    try:
        writer.execute("BEGIN IMMEDIATE")
        writer.execute(
            "INSERT INTO batches (created_at, alert_count, raw_groups) VALUES ('t', 1, '[]')"
        )
        assert collect(str(database.path))["batches"]["pending"] == 0
    finally:
        writer.rollback()
        writer.close()
    with pytest.raises(sqlite3.OperationalError), database.reader() as conn:
        conn.execute(
            "INSERT INTO batches (created_at, alert_count, raw_groups) VALUES ('t', 1, '[]')"
        )
