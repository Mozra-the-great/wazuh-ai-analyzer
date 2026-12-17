"""The JSON keys the former single-file service (`analyzer.py`) answered with.

Until #91 a differential test compared both web layers on the same database. These
key sets were recorded from the legacy API before its removal: every one of them is
still answered (consumers of `/api/stats` and the findings API keep working), and new
keys are only ever added.
"""

from __future__ import annotations

from pathlib import Path

from v2.web_support import WebEnv, body, make_web
from wazuh_ai_analyzer.metrics.runtime import LEGACY_RUNTIME_KEYS

LEGACY_STATS_KEYS = {
    "analyzing",
    "batch_count",
    "batch_max",
    "batch_timeout",
    "batch_timeout_quiet",
    "batches",
    "buffered_alerts",
    "by_severity",
    "gemini_ok",
    "history",
    "last_analysis",
    "quota",
    "retention_days",
    "retry_queue_size",
    "runtime",
    "total_findings",
    "upstream",
    "urgent_level",
}
LEGACY_HISTORY_KEYS = {"alerts_scanned", "batches_done", "done", "files_done", "files_total"}
LEGACY_RUNTIME = {
    "batches_sent",
    "dropped_bad_response",
    "dropped_permanent",
    "errors",
    "expired",
    "history_alerts",
    "history_done",
    "history_files_done",
    "history_files_total",
    "processed",
    "purged_batches",
    "recovered_stale",
    "retries_scheduled",
    "retries_succeeded",
    "skipped",
    "suspicious_downgrades",
}
LEGACY_FINDINGS_PAGE_KEYS = {"findings", "limit", "offset", "total"}
LEGACY_FINDING_KEYS = {
    "affected_agents",
    "batch_id",
    "batch_time",
    "description",
    "id",
    "recommendation",
    "rule_ids",
    "severity",
    "source",
    "title",
}
# `/api/batches` of the legacy service was `SELECT b.*` plus `finding_count`; the new
# layer leaves out the scratch column `decision_partial` (not part of the interface).
LEGACY_BATCH_KEYS = {
    "alert_count",
    "attempts",
    "bad_responses",
    "claimed_at",
    "created_at",
    "finding_count",
    "first_error_at",
    "id",
    "last_error",
    "next_attempt",
    "overall_risk",
    "raw_groups",
    "source",
    "status",
    "summary",
}


def logged_in(tmp_path: Path) -> WebEnv:
    web = make_web(tmp_path)
    web.add_finding()
    web.logged_in()
    return web


def test_stats_keep_every_legacy_key(tmp_path: Path) -> None:
    stats = body(logged_in(tmp_path).client.get("/api/stats"))
    assert set(stats) >= LEGACY_STATS_KEYS
    assert set(stats["history"]) >= LEGACY_HISTORY_KEYS
    assert set(stats["runtime"]) >= LEGACY_RUNTIME
    assert set(LEGACY_RUNTIME_KEYS) == LEGACY_RUNTIME


def test_findings_keep_every_legacy_key(tmp_path: Path) -> None:
    page = body(logged_in(tmp_path).client.get("/api/findings"))
    assert set(page) >= LEGACY_FINDINGS_PAGE_KEYS
    (finding,) = page["findings"]
    assert set(finding) >= LEGACY_FINDING_KEYS


def test_batches_keep_every_legacy_key(tmp_path: Path) -> None:
    batches = body(logged_in(tmp_path).client.get("/api/batches"))
    assert batches
    for batch in batches:
        assert set(batch) >= LEGACY_BATCH_KEYS
        assert "decision_partial" not in batch
