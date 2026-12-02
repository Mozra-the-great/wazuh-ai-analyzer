"""The evaluation script (scripts/evaluate.py, #89): sampling, labels, runs, report.

No test calls the API: the POST function is a fake, and the key is a dummy.
"""

from __future__ import annotations

import csv
import importlib.util
import io
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from v2.decision_support import answers, decision_ok, group
from v2.helpers import FakeClock
from v2.pipeline_support import KEY, FakeResponse
from wazuh_ai_analyzer.analysis.backend import BackendFailure
from wazuh_ai_analyzer.analysis.decision import GeminiDecisionBackend, GroupOutcome, group_key
from wazuh_ai_analyzer.analysis.decisions import load_definitions
from wazuh_ai_analyzer.config import DecisionThresholds
from wazuh_ai_analyzer.ingest.sanitize import AlertGroup
from wazuh_ai_analyzer.secret import Secret
from wazuh_ai_analyzer.storage.contract import Severity
from wazuh_ai_analyzer.storage.repo import NewFinding, Repository

ROOT = Path(__file__).resolve().parents[3]


def _load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("evaluate", ROOT / "scripts" / "evaluate.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look the module up by name
    spec.loader.exec_module(module)
    return module


ev = _load_script()


# ── a database with known content ─────────────────────────────────────────────
def make_groups() -> list[AlertGroup]:
    """Twelve groups: rule id 9000 + n, Wazuh level and description chosen per group."""
    levels = [3, 5, 5, 6, 7, 8, 9, 10, 12, 12, 13, 15]
    return [
        group(
            str(9000 + n),
            level=level,
            count=n + 1,
            description=("sshd: brute force" if n % 3 == 0 else f"rule {9000 + n} fired"),
            log=f"event number {n} on host",
        )
        for n, level in enumerate(levels)
    ]


# What the LLM mode made of each group in production (index -> severity; missing: no finding).
LLM_SEVERITY: dict[int, Severity] = {
    0: "info",
    2: "low",
    5: "medium",
    8: "high",
    9: "high",
    10: "critical",
    11: "critical",
}


def seed(repo: Repository, clock: FakeClock, groups: list[AlertGroup]) -> None:
    """Two live batches a day apart with the groups split between them, plus a history batch."""
    halves = [groups[:6], groups[6:]]
    for half in halves:
        batch = repo.insert_batch(
            alert_count=3, raw_groups=json.dumps(half), source="live", max_level=5
        )
        findings = tuple(
            NewFinding(
                title="t",
                severity=LLM_SEVERITY[groups.index(g)],
                description="d",
                recommendation="r",
                rule_ids=(g["rule_id"],),
            )
            for g in half
            if groups.index(g) in LLM_SEVERITY
        )
        repo.complete_batch(batch, summary="s", overall_risk="low", findings=findings)
        clock.advance(86400)
    history = repo.insert_batch(
        alert_count=1, raw_groups=json.dumps(groups[:1]), source="history", max_level=3
    )
    repo.complete_batch(history, summary="s", overall_risk="low", findings=())
    # a decision-mode batch and an unfinished one never count
    repo.insert_batch(alert_count=1, raw_groups="[]", source="live", mode="decision")


@pytest.fixture
def seeded(repo: Repository, clock: FakeClock, db_path: Path) -> Path:
    seed(repo, clock, make_groups())
    return db_path


# ── the database ──────────────────────────────────────────────────────────────
def test_records_carry_the_production_severity_of_their_group(seeded: Path) -> None:
    records, volume = ev.load_records(seeded)
    assert len(records) == 12  # the history batch repeats a group of the first batch
    by_rule = {r.group["rule_id"]: r.llm_severity for r in records}
    assert by_rule["9000"] == "info"
    assert by_rule["9001"] == ev.NONE
    assert by_rule["9008"] == "high"
    assert by_rule["9011"] == "critical"
    assert volume.batches == 2
    assert volume.groups == 12
    assert volume.days == pytest.approx(1.0)
    assert volume.groups_per_day == pytest.approx(12.0)
    assert volume.batches_per_day == pytest.approx(2.0)


def test_a_missing_or_unreadable_database_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(ev.EvaluationError, match="not found"):
        ev.load_records(tmp_path / "nope.db")
    broken = tmp_path / "broken.db"
    broken.write_bytes(b"this is not sqlite" * 100)
    with pytest.raises(ev.EvaluationError, match="cannot"):
        ev.load_records(broken)


def test_the_database_is_opened_read_only(seeded: Path) -> None:
    before = seeded.read_bytes()
    ev.load_records(seeded)
    assert seeded.read_bytes() == before


# ── the sample ────────────────────────────────────────────────────────────────
def fake_records(counts: dict[str, int]) -> list[Any]:
    records = []
    n = 0
    for severity, count in counts.items():
        for i in range(count):
            n += 1
            g = group(str(n), level=[3, 8, 13][i % 3])
            records.append(ev.GroupRecord(group_key(g), g, severity))
    return records


def test_the_sample_oversamples_high_and_critical() -> None:
    records = fake_records(
        {"critical": 40, "high": 40, "medium": 200, "low": 300, "info": 300, ev.NONE: 400}
    )
    sample = ev.stratified_sample(records, 150, seed=1)
    assert len(sample) == 150
    counts = {s: sum(1 for r in sample if r.llm_severity == s) for s in ev.CLASSES}
    population = {"critical": 40, "high": 40}
    for severity in ("critical", "high"):
        assert counts[severity] / population[severity] > 0.5  # most of them are in
    assert counts["critical"] + counts["high"] > 150 * 0.4 * 0.8
    assert counts["info"] < counts["critical"] + counts["high"]


def test_the_sample_is_deterministic_and_seeded() -> None:
    records = fake_records({"high": 30, "low": 60, ev.NONE: 60})
    a = ev.stratified_sample(records, 40, seed=7)
    assert a == ev.stratified_sample(records, 40, seed=7)
    assert a != ev.stratified_sample(records, 40, seed=8)
    assert len({r.key for r in a}) == 40


def test_a_small_class_is_taken_whole_and_the_rest_is_shared() -> None:
    records = fake_records({"critical": 3, "low": 100})
    sample = ev.stratified_sample(records, 20, seed=1)
    assert len(sample) == 20
    assert sum(1 for r in sample if r.llm_severity == "critical") == 3


def test_the_sample_is_never_larger_than_the_data_and_zero_is_empty() -> None:
    records = fake_records({"high": 5, "low": 3})
    assert len(ev.stratified_sample(records, 100, seed=1)) == 8
    assert ev.stratified_sample(records, 0, seed=1) == []
    assert ev.stratified_sample([], 10, seed=1) == []


def test_a_class_is_spread_over_the_wazuh_level_bands() -> None:
    records = fake_records({"low": 90})
    sample = ev.stratified_sample(records, 30, seed=3)
    bands = {
        band: sum(1 for r in sample if r.level_band == band) for band in ("0-6", "7-11", "12+")
    }
    assert bands == {"0-6": 10, "7-11": 10, "12+": 10}


def test_the_sample_files_hold_the_group_but_never_an_answer(seeded: Path, tmp_path: Path) -> None:
    records, _ = ev.load_records(seeded)
    out = tmp_path / "eval"
    ev.write_sample(records[:6], out, load_definitions())
    with (out / "labels.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 6
    assert list(rows[0]) == list(ev.LABEL_COLUMNS)
    for row in rows:
        assert row["label_relevant"] == row["label_severity"] == row["label_reason"] == ""
        parsed = json.loads(row["group_json"])
        assert parsed["rule_id"] == row["rule_id"]
    csv_text = (out / "labels.csv").read_text(encoding="utf-8")
    for word in ("llm_severity", "critical", "decision"):
        assert word not in csv_text
    meta = json.loads((out / "sample-meta.json").read_text(encoding="utf-8"))
    assert set(meta) == {r["group_key"] for r in rows}
    rubric = (out / "rubric.md").read_text(encoding="utf-8")
    assert "## label_severity" in rubric
    assert "- `critical`:" in rubric
    assert load_definitions().decision_version in rubric


# ── the labels ────────────────────────────────────────────────────────────────
def write_labels(path: Path, rows: list[tuple[str, str, str]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(ev.LABEL_COLUMNS)
        for key, relevant, severity in rows:
            writer.writerow([key, "r", 5, "{}", relevant, severity, "because"])


def test_labels_are_read_and_empty_rows_skipped(tmp_path: Path) -> None:
    path = tmp_path / "labels.csv"
    write_labels(
        path,
        [
            ("a", "true", "High"),
            ("b", "no", ""),
            ("c", "", ""),
            ("d", "YES", "info"),
            ("e", "0", "high"),
        ],
    )
    assert ev.read_labels(path) == {"a": "high", "b": ev.NONE, "d": "info", "e": ev.NONE}


@pytest.mark.parametrize(
    ("rows", "message"),
    [
        ([("a", "maybe", "")], "label_relevant must be true or false"),
        ([("a", "true", "")], "label_severity must be one of"),
        ([("a", "true", "urgent")], "label_severity must be one of"),
        ([("", "true", "low")], "group_key is empty"),
    ],
)
def test_an_unusable_label_names_its_row(
    tmp_path: Path, rows: list[tuple[str, str, str]], message: str
) -> None:
    path = tmp_path / "labels.csv"
    write_labels(path, rows)
    with pytest.raises(ev.EvaluationError, match=message) as info:
        ev.read_labels(path)
    assert "row 2" in str(info.value)


def test_a_missing_labels_file_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(ev.EvaluationError, match="cannot be read"):
        ev.read_labels(tmp_path / "none.csv")


# ── metrics ───────────────────────────────────────────────────────────────────
def test_score_is_precision_recall_f1() -> None:
    s = ev.score([(True, True), (True, True), (True, False), (False, True), (False, False)])
    assert s.precision == pytest.approx(2 / 3)
    assert s.recall == pytest.approx(2 / 3)
    assert s.f1 == pytest.approx(2 / 3)
    assert (s.support, s.predicted) == (3, 3)


def test_undefined_scores_are_none_not_zero() -> None:
    none_predicted = ev.score([(True, False)])
    assert none_predicted.precision is None
    assert none_predicted.recall == 0.0
    assert none_predicted.f1 is None
    nothing_true = ev.score([(False, True)])
    assert nothing_true.recall is None
    assert nothing_true.precision == 0.0
    assert ev.score([]).f1 is None


def test_class_scores_include_high_and_critical_together() -> None:
    truth = ["high", "critical", "low", ev.NONE]
    predicted = ["critical", "critical", "low", "high"]
    scores = ev.class_scores(truth, predicted)
    assert scores["critical"].precision == 0.5
    assert scores["high"].recall == 0.0
    assert scores["low"].f1 == 1.0
    assert scores["high+critical"].recall == 1.0
    assert scores["high+critical"].precision == pytest.approx(2 / 3)


def test_confusion_and_agreement() -> None:
    pairs = [("high", "high"), ("high", ev.NONE), (ev.NONE, ev.NONE), ("low", "medium")]
    matrix = ev.confusion(pairs)
    assert matrix["high"]["high"] == 1
    assert matrix["high"][ev.NONE] == 1
    assert matrix["low"]["medium"] == 1
    assert ev.agreement(pairs) == {
        "groups": 4,
        "same_severity": 0.5,
        "same_finding_or_not": 0.75,
    }
    assert ev.agreement([])["groups"] == 0


def test_percentiles_use_the_nearest_rank() -> None:
    values = [float(n) for n in range(1, 101)]
    assert ev.percentile(values, 50) == 50.0
    assert ev.percentile(values, 95) == 95.0
    assert ev.percentile([7.0], 95) == 7.0
    assert ev.percentile([], 50) is None


def test_the_default_mode_rule() -> None:
    better = ev.Score(0.8, 0.8, 0.8, 5, 5)
    worse = ev.Score(0.7, 0.9, 0.8, 5, 5)
    met = ev.decision_rule(better, better)
    assert met["met"] is True
    not_met = ev.decision_rule(better, worse)
    assert not_met["met"] is False
    assert not_met["recall_decision_at_least_llm"] is True
    assert not_met["precision_decision_at_least_llm"] is False
    assert ev.decision_rule(None, better)["met"] is None
    assert ev.decision_rule(better, ev.Score(None, None, None, 0, 0))["met"] is None


# ── the runs ──────────────────────────────────────────────────────────────────
# What the fake API answers for each group, by rule id (the id is part of the request input).
ANSWERS: dict[int, dict[str, Any]] = dict(
    enumerate(
        [
            {"relevant": 0.1, "severity": "info"},
            {"relevant": 0.2, "severity": "low"},
            {"relevant": 0.3, "severity": "low"},
            {"relevant": 0.8, "severity": "medium", "already_blocked": 0.9},
            {"relevant": 0.8, "severity": "medium"},
            {"relevant": 0.9, "severity": "medium"},
            {"relevant": 0.9, "severity": "high"},
            {"relevant": 0.9, "severity": "high"},
            {"relevant": 0.95, "severity": "critical"},
            {"relevant": 0.95, "severity": "high"},
            {"relevant": 0.2, "severity": "critical"},
            {"relevant": 0.97, "severity": "critical"},
        ]
    )
)


class FakeApi:
    def __init__(self, fail_after: int | None = None, kind: int = 429) -> None:
        self.calls: list[dict[str, Any]] = []
        self.fail_after = fail_after
        self.kind = kind

    def __call__(
        self, url: str, *, json: dict[str, Any], headers: dict[str, str], **kw: Any
    ) -> Any:
        self.calls.append({"url": url, "json": json, "headers": headers, **kw})
        if self.fail_after is not None and len(self.calls) > self.fail_after:
            return FakeResponse(self.kind, text="quota", headers={"Retry-After": "5"})
        text = json["input"]
        index = next(n for n in range(12) if f'"rule_id":"{9000 + n}"' in text)
        return decision_ok(**ANSWERS[index])


def make_backend(post: Any, thresholds: DecisionThresholds | None = None) -> GeminiDecisionBackend:
    return GeminiDecisionBackend(
        api_key=Secret(KEY),
        model="gemini-decision-1",
        infra_context="lab",
        thresholds=thresholds or DecisionThresholds(),
        post=post,
    )


def run(
    records: list[Any], cache: Any, api: FakeApi, *, limit: int = 1000
) -> tuple[Any, Any, list[float]]:
    recorder = ev.Recorder(api, clock=iter([n * 0.01 for n in range(100000)]).__next__)
    backend = make_backend(recorder)
    sleeps: list[float] = []
    stats = ev.run_decision(
        records,
        backend,
        recorder,
        cache,
        limit=limit,
        rpm=120,
        sleep=sleeps.append,
        log=io.StringIO(),
    )
    return stats, recorder, sleeps


def test_a_run_asks_once_per_group_and_caches_the_answers(seeded: Path, tmp_path: Path) -> None:
    records, _ = ev.load_records(seeded)
    cache = ev.Cache(tmp_path / "cache" / "decision.jsonl")
    api = FakeApi()
    stats, _recorder, sleeps = run(records, cache, api)
    assert (stats.requested, stats.cached, stats.failed) == (12, 0, 0)
    assert len(api.calls) == 12
    assert sleeps == [0.5] * 11  # 120 requests a minute
    assert all(c["headers"] == {"x-goog-api-key": KEY} for c in api.calls)
    entry = next(iter(cache.entries.values()))
    assert entry["input_tokens"] == 812
    assert entry["latency_ms"] == pytest.approx(10.0)
    assert set(entry["outcome"]) == {"answers"}
    # a second run costs nothing, also from a fresh cache object (the file is the memory)
    again, _, _ = run(records, ev.Cache(tmp_path / "cache" / "decision.jsonl"), FakeApi())
    assert (again.requested, again.cached) == (0, 12)


def test_a_limit_stops_the_run_and_the_next_run_resumes(seeded: Path, tmp_path: Path) -> None:
    records, _ = ev.load_records(seeded)
    path = tmp_path / "cache" / "decision.jsonl"
    stats, _, _ = run(records, ev.Cache(path), FakeApi(), limit=5)
    assert (stats.requested, stats.stopped) == (5, "limit reached")
    stats, _, _ = run(records, ev.Cache(path), FakeApi())
    assert (stats.requested, stats.cached) == (7, 5)


def test_a_quota_failure_stops_the_run_with_what_it_has(seeded: Path, tmp_path: Path) -> None:
    records, _ = ev.load_records(seeded)
    cache = ev.Cache(tmp_path / "decision.jsonl")
    stats, _, _ = run(records, cache, FakeApi(fail_after=3))
    assert len(cache.entries) == 3
    assert stats.failed == 1
    assert stats.stopped.endswith("resume")


def test_a_transient_failure_skips_the_group_but_five_in_a_row_stop(
    seeded: Path, tmp_path: Path
) -> None:
    records, _ = ev.load_records(seeded)
    cache = ev.Cache(tmp_path / "decision.jsonl")
    stats, _, _ = run(records, cache, FakeApi(fail_after=2, kind=503))
    assert len(cache.entries) == 2
    assert stats.failed == 5
    assert "transient" in stats.stopped


def test_a_corrupt_cache_line_is_ignored(tmp_path: Path) -> None:
    path = tmp_path / "decision.jsonl"
    path.write_text('{"key":"a","x":1}\n{"key":"b","x"\n[1]\n{"nokey":1}\n', encoding="utf-8")
    assert set(ev.Cache(path).entries) == {"a"}


def test_the_cache_name_is_safe_for_any_model_name() -> None:
    assert ev.cache_name("decision", "gemini-decision-1", "1-abc") == (
        "decision-gemini-decision-1-1-abc.jsonl"
    )
    assert "/" not in ev.cache_name("llm", "../x/y")


def test_usage_is_read_from_both_response_shapes() -> None:
    decision = FakeResponse(200, {"usage": {"total_input_tokens": 1130, "total_output_tokens": 0}})
    assert ev.usage_of(decision) == (1130, 0)
    llm = FakeResponse(
        200, {"usageMetadata": {"promptTokenCount": 900, "candidatesTokenCount": 120}}
    )
    assert ev.usage_of(llm) == (900, 120)
    bodies: list[Any] = [None, [], {"usage": "x"}, {"usage": {"total_input_tokens": -4}}]
    for body in bodies:
        assert ev.usage_of(FakeResponse(200, body)) == (0, 0)


# ── the whole flow ────────────────────────────────────────────────────────────
JUDGE = {  # group index -> (relevant, severity) as an independent judge might label them
    0: ("false", ""),
    1: ("false", ""),
    2: ("true", "low"),
    3: ("true", "medium"),
    4: ("true", "medium"),
    5: ("true", "high"),
    6: ("true", "high"),
    7: ("true", "medium"),
    8: ("true", "critical"),
    9: ("true", "high"),
    10: ("true", "critical"),
    11: ("true", "critical"),
}


@pytest.fixture
def env_key(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in list(__import__("os").environ):
        if name in ("GEMINI_API_KEY", "GEMINI_API_KEY_FILE", "CREDENTIALS_DIRECTORY"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("GEMINI_API_KEY", KEY)
    monkeypatch.setenv("DB_PATH", str(tmp_path / "unused" / "x.db"))


def test_sample_run_report_end_to_end(
    seeded: Path, tmp_path: Path, env_key: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "eval"
    stream = io.StringIO()
    assert (
        ev.main(["sample", "--db", str(seeded), "--sample", "12", "--out", str(out)], stream) == 0
    )
    assert "12 of 12 groups" in stream.getvalue()

    api = FakeApi()
    monkeypatch.setattr(ev, "make_post", lambda **_: api)
    assert ev.main(["run", "--db", str(seeded), "--out", str(out), "--rpm", "0"], stream) == 0
    assert len(api.calls) == 12

    rows = list(csv.DictReader((out / "labels.csv").read_text(encoding="utf-8").splitlines()))
    by_rule = {r["rule_id"]: r["group_key"] for r in rows}
    labels = out / "labels-filled.csv"
    write_labels(
        labels,
        [(by_rule[str(9000 + i)], *JUDGE[i]) for i in range(12)],
    )
    assert (
        ev.main(["report", "--db", str(seeded), "--out", str(out), "--labels", str(labels)], stream)
        == 0
    )
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert report["groups_in_database"] == report["groups_with_decision"] == 12
    assert report["labelled_groups"] == 12
    assert report["llm_severity_source"] == "production batches"
    assert report["judge_distribution"] == {
        "none": 2,
        "low": 1,
        "medium": 3,
        "high": 3,
        "critical": 3,
    }
    # decision at the shipped thresholds, calibrated on the group alone: no fact data here
    decision_top = report["scores"]["decision"]["high+critical"]
    llm_top = report["scores"]["llm"]["high+critical"]
    assert decision_top["support"] == llm_top["support"] == 6
    assert (
        decision_top["predicted"] == 5
    )  # rules 9006, 9007, 9008, 9009, 9011 (9010 is below 0.3? no: critical needs 0.3)
    assert llm_top["predicted"] == 4  # rules 9008, 9009, 9010, 9011
    assert report["decision_rule"]["met"] in (True, False)
    assert 0 <= report["agreement"]["same_severity"] <= 1
    assert report["cost_and_latency"]["decision_input_tokens_per_group"] == 812
    assert report["cost_and_latency"]["groups_per_day"] == pytest.approx(12.0)
    assert report["cost_and_latency"]["decision_cost_per_day_usd"] == pytest.approx(
        12 * 812 * 0.10 / 1e6
    )
    assert report["cost_and_latency"]["llm_cost_per_day_usd"] is None
    assert len(report["threshold_sweep"]) == 9

    markdown = (out / "report.md").read_text(encoding="utf-8")
    assert "## Precision and recall against the judge" in markdown
    assert "not against human ground truth" in markdown
    # aggregates only: no alert text, no key, anywhere in the output
    everything = markdown + (out / "report.json").read_text(encoding="utf-8") + stream.getvalue()
    assert "event number" not in everything
    assert KEY not in everything
    assert KEY not in "".join(p.read_text(encoding="utf-8") for p in (out / "cache").iterdir())


def test_the_threshold_sweep_moves_with_the_threshold(seeded: Path, tmp_path: Path) -> None:
    records, volume = ev.load_records(seeded)
    definitions = load_definitions()
    cache = ev.Cache(tmp_path / "decision.jsonl")
    run(records, cache, FakeApi())
    labels = {
        r.key: ev.NONE
        if JUDGE[int(r.group["rule_id"]) - 9000][0] == "false"
        else JUDGE[int(r.group["rule_id"]) - 9000][1]
        for r in records
    }
    inputs = ev.Inputs(
        records=records,
        volume=volume,
        labels=labels,
        decision_cache=cache.entries,
        llm_cache={},
        definitions=definitions,
        thresholds=DecisionThresholds(),
        calibrated=False,
        model="gemini-decision-1",
        llm_model="m",
    )
    report = ev.build_report(inputs, make_backend(FakeApi()))
    sweep = {row["threshold"]: row for row in report["threshold_sweep"]}
    assert sweep[0.1]["findings_per_100_groups"] == 100 * 12 / 12
    assert sweep[0.9]["findings_per_100_groups"] < sweep[0.5]["findings_per_100_groups"]
    # a stricter threshold can only lose true positives
    assert sweep[0.9]["recall"] <= sweep[0.1]["recall"]
    blocked = report["already_blocked_on_ssh_high"]
    assert blocked["groups"] >= 0
    assert blocked["already_blocked"] <= blocked["groups"]


def test_the_ssh_check_counts_blocked_answers_among_high_groups() -> None:
    definitions = load_definitions()
    ssh = group("5710", level=10, description="sshd: brute force")
    other = group("9999", level=10, description="rootcheck")
    records = [
        ev.GroupRecord(group_key(ssh), ssh, "high"),
        ev.GroupRecord(group_key(other), other, "high"),
    ]
    decided = {
        records[0].key: (GroupOutcome(answers=answers(already_blocked=0.9)), "medium"),
        records[1].key: (GroupOutcome(answers=answers(already_blocked=0.9)), "medium"),
    }
    inputs = ev.Inputs(
        records=records,
        volume=ev.Volume(1, 2, 1.0),
        labels={},
        decision_cache={},
        llm_cache={},
        definitions=definitions,
        thresholds=DecisionThresholds(),
        calibrated=True,
        model="m",
        llm_model="m",
    )
    result = ev.already_blocked_share(decided, inputs)
    assert result == {"groups": 1, "already_blocked": 1, "share": 1.0}


def test_llm_costs_need_prices_and_a_rerun(seeded: Path, tmp_path: Path) -> None:
    records, volume = ev.load_records(seeded)
    llm_cache = {
        r.key: {
            "key": r.key,
            "severity": "low",
            "latency_ms": 900.0 + n,
            "input_tokens": 2000,
            "output_tokens": 400,
        }
        for n, r in enumerate(records)
    }
    base: dict[str, Any] = {
        "records": records,
        "volume": volume,
        "labels": {},
        "decision_cache": {},
        "llm_cache": llm_cache,
        "definitions": load_definitions(),
        "thresholds": DecisionThresholds(),
        "calibrated": True,
        "model": "m",
        "llm_model": "m",
    }
    priced = ev.cost_report(ev.Inputs(**base, llm_price_in=0.10, llm_price_out=0.40))
    assert priced["llm_input_tokens_per_group"] == 2000
    assert priced["llm_cost_per_day_usd"] == pytest.approx(12 * (2000 * 0.10 + 400 * 0.40) / 1e6)
    assert priced["llm_latency_ms_p50"] == pytest.approx(905.0)
    assert ev.cost_report(ev.Inputs(**base))["llm_cost_per_day_usd"] is None


def test_the_llm_rerun_is_cached_per_group(seeded: Path, tmp_path: Path) -> None:
    from v2.pipeline_support import FakeGemini, gemini_ok
    from wazuh_ai_analyzer.analysis.llm import GeminiLlmBackend

    records, _ = ev.load_records(seeded)
    reply = {
        "summary": "s",
        "overall_risk": "medium",
        "findings": [{"title": "t", "severity": "medium", "rule_ids": ["9005"]}],
    }
    fake = FakeGemini(gemini_ok(reply))
    recorder = ev.Recorder(fake)
    backend = GeminiLlmBackend(
        api_key=Secret(KEY), model="m", temperature=0, infra_context="x", post=recorder
    )
    cache = ev.Cache(tmp_path / "llm.jsonl")
    stats = ev.run_llm(
        records[:3],
        backend,
        recorder,
        cache,
        limit=10,
        rpm=0,
        calibrate_result=True,
        sleep=lambda _: None,
        log=io.StringIO(),
    )
    assert stats.requested == 3
    assert {e["severity"] for e in cache.entries.values()} <= {"medium", ev.NONE}
    again = ev.run_llm(
        records[:3],
        backend,
        recorder,
        cache,
        limit=10,
        rpm=0,
        calibrate_result=True,
        sleep=lambda _: None,
        log=io.StringIO(),
    )
    assert (again.requested, again.cached) == (0, 3)


# ── the command line ──────────────────────────────────────────────────────────
def test_a_run_without_a_key_stops_before_any_request(
    seeded: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    for name in ("GEMINI_API_KEY", "GEMINI_API_KEY_FILE", "CREDENTIALS_DIRECTORY"):
        monkeypatch.delenv(name, raising=False)
    api = FakeApi()
    monkeypatch.setattr(ev, "make_post", lambda **_: api)
    assert ev.main(["run", "--db", str(seeded), "--out", str(tmp_path)], io.StringIO()) == 2
    assert "no Gemini API key" in capsys.readouterr().err
    assert api.calls == []


def test_there_is_no_way_to_pass_a_key_on_the_command_line() -> None:
    parser = ev.build_parser()
    help_text = parser.format_help()
    for sub in parser._subparsers._group_actions[0].choices.values():
        help_text += sub.format_help()
    assert "key" not in help_text.lower()


def test_bad_arguments_are_reported_without_a_trace(
    seeded: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], env_key: None
) -> None:
    labels = tmp_path / "labels.csv"
    write_labels(labels, [("a", "maybe", "")])
    code = ev.main(
        ["report", "--db", str(seeded), "--out", str(tmp_path), "--labels", str(labels)],
        io.StringIO(),
    )
    assert code == 2
    assert "label_relevant" in capsys.readouterr().err
    bad = ev.main(
        [
            "report",
            "--db",
            str(seeded),
            "--out",
            str(tmp_path),
            "--labels",
            str(labels),
            "--thresholds",
            "huge=2",
        ],
        io.StringIO(),
    )
    assert bad == 2
    assert "--thresholds" in capsys.readouterr().err


def test_an_empty_database_cannot_be_sampled(
    repo: Repository, db_path: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = ev.main(["sample", "--db", str(db_path), "--out", str(tmp_path / "o")], io.StringIO())
    assert code == 2
    assert "no finished LLM-mode batches" in capsys.readouterr().err


def test_decision_outcomes_survive_the_cache_round_trip() -> None:
    definitions = load_definitions()
    outcome = GroupOutcome(answers=json.loads(json.dumps(answers(relevant=0.42, severity="low"))))
    entry = {"key": "k", "outcome": outcome.to_json()}
    back = ev.decision_outcome(definitions, entry)
    assert back is not None
    assert ev.relevance_and_choice(back) == (0.42, "low")
    assert ev.decision_outcome(definitions, {"outcome": {"answers": {}}}) is None
    blocked = ev.decision_outcome(definitions, {"outcome": {"blocked": "safety"}})
    assert blocked is not None
    assert ev.relevance_and_choice(blocked) is None
    assert isinstance(BackendFailure("transient", "x"), Exception)


def test_a_run_uses_the_configured_proxy_for_every_request(
    seeded: Path, tmp_path: Path, env_key: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "eval"
    stream = io.StringIO()
    assert (
        ev.main(["sample", "--db", str(seeded), "--sample", "12", "--out", str(out)], stream) == 0
    )
    api = FakeApi()
    proxies: list[str | None] = []

    def fake_make_post(*, proxy: str | None = None, **_: Any) -> FakeApi:
        proxies.append(proxy)
        return api

    monkeypatch.setattr(ev, "make_post", fake_make_post)
    monkeypatch.setenv("GEMINI_PROXY", "http://proxy.example:3128")
    assert ev.main(["run", "--db", str(seeded), "--out", str(out), "--rpm", "0"], stream) == 0
    assert proxies == ["http://proxy.example:3128"]
    monkeypatch.delenv("GEMINI_PROXY")
    proxies.clear()
    out2 = tmp_path / "eval2"
    assert (
        ev.main(["sample", "--db", str(seeded), "--sample", "12", "--out", str(out2)], stream) == 0
    )
    assert ev.main(["run", "--db", str(seeded), "--out", str(out2), "--rpm", "0"], stream) == 0
    assert proxies == [None]
