"""The frozen layout of `data/watermark.json`.

Installations that upgrade from the former single-file service (`analyzer.py`, removed
in #91) carry a watermark written by it; a rollback to a release that still ships it
reads the one the service writes. Until #91 a differential test ran both
implementations on the same files. The values below were recorded from the legacy
implementation before its removal and keep both directions stable.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from v2.ingest_support import Harness, ev, lines, write
from wazuh_ai_analyzer.storage.repo import Repository

TOP_LEVEL_KEYS = ["version", "live", "backlog", "next_id", "updated_at"]
LIVE_KEYS = ["path", "dev", "ino", "offset", "head", "ts"]
SEGMENT_KEYS = ["path", "offset", "end", "head", "id"]
# SHA-256 of the first line of `lines(1, 2)`, as the legacy implementation stored it.
HEAD_OF_LINES_1_2 = "a524558b70041908283f510d0e927a72f9faceff0d8950cd47b125280216cd31"


@pytest.fixture
def h(tmp_path: Path, repo: Repository) -> Harness:
    return Harness(
        alerts_log=tmp_path / "alerts" / "alerts.json",
        watermark_path=tmp_path / "data" / "watermark.json",
        repo=repo,
    )


def test_a_first_start_writes_the_legacy_layout(h: Harness) -> None:
    write(h.alerts_log, lines(1, 2))
    h.start()
    doc = json.loads(h.watermark_path.read_text())
    assert list(doc) == TOP_LEVEL_KEYS
    assert doc["version"] == 2
    assert list(doc["live"]) == LIVE_KEYS
    assert [list(segment) for segment in doc["backlog"]] == [SEGMENT_KEYS]
    size = h.alerts_log.stat().st_size
    assert (doc["live"]["offset"], doc["live"]["head"]) == (size, HEAD_OF_LINES_1_2)
    segment = doc["backlog"][0]
    assert (segment["offset"], segment["end"], segment["head"]) == (0, size, HEAD_OF_LINES_1_2)
    assert (segment["id"], doc["next_id"]) == (1, 2)


def test_a_watermark_of_the_legacy_service_is_resumed_without_a_gap(h: Harness) -> None:
    """A document exactly as `analyzer.py` wrote it: only the unread line is analysed."""
    write(h.alerts_log, lines(1, 2, 3))
    read = len(lines(1, 2))
    st = h.alerts_log.stat()
    h.watermark_path.parent.mkdir(parents=True, exist_ok=True)
    legacy_doc = {
        "version": 2,
        "live": {
            "path": str(h.alerts_log),
            "dev": st.st_dev,
            "ino": st.st_ino,
            "offset": read,
            "head": HEAD_OF_LINES_1_2,
            "ts": 1797547328.5739634,
        },
        "backlog": [],
        "next_id": 2,
        "updated_at": "2026-12-17T22:42:08+00:00",
    }
    h.watermark_path.write_text(json.dumps(legacy_doc))

    cursor = h.start()
    h.drain()

    assert h.flat() == ev(3)
    assert cursor["offset"] == h.alerts_log.stat().st_size
    assert not h.watermark_path.with_name("watermark.json.v1.bak").exists()
    assert not h.watermark_path.with_name("watermark.json.corrupt").exists()
