"""The Gemini REST backend: request, error classification, key handling (#43, #41).

Ports the classification part of tests/test_retry_queue.py. No test talks to the
network: the HTTP POST is a `FakeGemini`.
"""

from __future__ import annotations

import logging
import re
from typing import Any

import pytest
import requests

from v2.pipeline_support import KEY, FakeGemini, FakeResponse, gemini_ok
from wazuh_ai_analyzer.analysis import create_backend
from wazuh_ai_analyzer.analysis.backend import AnalysisResult, BackendFailure, BatchContext
from wazuh_ai_analyzer.analysis.llm import (
    API_BASE,
    BISECTION_PAUSE,
    MAX_OUTPUT_TOKENS,
    PARTIALS_MAX,
    REQUEST_TIMEOUT,
    SAFETY_CATEGORIES,
    GeminiLlmBackend,
    _Run,
    block_reason,
    merge_results,
    request_budget,
    strip_code_fence,
)
from wazuh_ai_analyzer.config import load_config
from wazuh_ai_analyzer.ingest.sanitize import FINDINGS_MAX, AlertGroup, sanitize_group
from wazuh_ai_analyzer.logging_setup import RedactSecrets
from wazuh_ai_analyzer.secret import Secret
from wazuh_ai_analyzer.storage.contract import Severity
from wazuh_ai_analyzer.storage.repo import NewFinding

CONTEXT = BatchContext(batch_id=1, source="live", is_retry=False)
GROUPS: list[AlertGroup] = [sanitize_group({"rule_id": "1"})]


class Pauses:
    """A `sleep` that records instead of waiting."""

    def __init__(self) -> None:
        self.seconds: list[float] = []

    def __call__(self, seconds: float) -> None:
        self.seconds.append(seconds)


def backend(*outcomes: FakeResponse | Exception, key: str | None = KEY) -> GeminiLlmBackend:
    return GeminiLlmBackend(
        api_key=Secret(key) if key is not None else None,
        model="gemini-3.1-flash-lite",
        temperature=0.15,
        infra_context="a lab",
        post=FakeGemini(*outcomes),
        sleep=Pauses(),
    )


def failure_of(b: GeminiLlmBackend) -> BackendFailure:
    with pytest.raises(BackendFailure) as info:
        b.analyse(GROUPS, CONTEXT)
    return info.value


@pytest.mark.parametrize(
    ("outcome", "kind"),
    [
        (FakeResponse(500, text="boom"), "transient"),
        (FakeResponse(502, text="bad gateway"), "transient"),
        (FakeResponse(503, text="overloaded"), "transient"),
        (FakeResponse(504, text="timeout"), "transient"),
        (FakeResponse(408, text="request timeout"), "transient"),
        (FakeResponse(425, text="too early"), "transient"),
        (requests.Timeout("slow"), "transient"),
        (requests.ConnectionError("dns"), "transient"),
        (requests.exceptions.ChunkedEncodingError("cut"), "transient"),
        (FakeResponse(429, body={"error": {"message": "Quota exceeded"}}), "quota"),
        (FakeResponse(400, text="invalid argument"), "permanent"),
        (FakeResponse(413, text="too large"), "permanent"),
        (FakeResponse(401, text="bad key"), "config"),
        (FakeResponse(403, text="forbidden"), "config"),
        (FakeResponse(404, text="no such model"), "config"),
        (FakeResponse(200, text="<html>"), "bad_response"),
        (FakeResponse(200, body={"candidates": []}), "bad_response"),
        (FakeResponse(302, text="moved"), "bad_response"),
        (requests.TooManyRedirects("loop"), "bad_response"),
    ],
)
def test_failures_are_classified_like_the_legacy_code(
    outcome: FakeResponse | Exception, kind: str
) -> None:
    assert failure_of(backend(outcome)).kind == kind


@pytest.mark.parametrize(
    ("outcome", "message"),
    [
        (FakeResponse(503, text="overloaded"), "Gemini HTTP 503: overloaded"),
        (requests.Timeout("slow"), "Gemini: Timeout"),
        (requests.ConnectionError("dns"), "Gemini: Verbindungsfehler: dns"),
        (
            FakeResponse(200, body={"candidates": []}),
            "Antwort nicht auswertbar: IndexError('list index out of range')",
        ),
        (requests.TooManyRedirects("loop"), "Gemini: Fehler: loop"),
        (FakeResponse(429, body={"error": {"message": "Quota exceeded"}}), "Quota exceeded"),
    ],
)
def test_failure_messages_are_the_legacy_texts(
    outcome: FakeResponse | Exception, message: str
) -> None:
    assert failure_of(backend(outcome)).message == message


def test_success_returns_the_validated_result() -> None:
    result = backend(gemini_ok()).analyse(GROUPS, CONTEXT)
    assert result.overall_risk == "low"
    assert result.mode == "llm"
    assert result.findings[0].title == "SSH-Login-Versuche"


def test_a_code_fenced_answer_is_accepted() -> None:
    assert backend(gemini_ok(fenced=True)).analyse(GROUPS, CONTEXT).summary == "alles ruhig"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ('{"a": 1}', '{"a": 1}'),
        ('```json\n{"a": 1}\n```', '{"a": 1}'),
        ('```JSON {"a": 1}```', '{"a": 1}'),
        ('```\n{"a": 1}\n```', '{"a": 1}'),
        ('  {"a": "```"}  ', '{"a": "```"}'),
    ],
)
def test_strip_code_fence(raw: str, expected: str) -> None:
    assert strip_code_fence(raw) == expected


def test_missing_api_key_is_config_and_sends_nothing() -> None:
    b = backend(gemini_ok(), key=None)
    assert failure_of(b).kind == "config"
    assert b._post.calls == []  # type: ignore[attr-defined]


def test_request_matches_the_legacy_request() -> None:
    fake = FakeGemini(gemini_ok())
    b = GeminiLlmBackend(
        api_key=Secret(KEY),
        model="gemini-3.1-flash-lite",
        temperature=0.4,
        infra_context="Proxmox lab",
        post=fake,
        nonce=lambda: "00" * 8,
    )
    b.analyse(GROUPS, CONTEXT)
    (call,) = fake.calls
    assert call.url == f"{API_BASE}/gemini-3.1-flash-lite:generateContent"
    assert call.headers == {"x-goog-api-key": KEY}
    assert call.kwargs == {"timeout": REQUEST_TIMEOUT}
    assert call.json["generationConfig"] == {
        "temperature": 0.4,
        "responseMimeType": "application/json",
        "maxOutputTokens": MAX_OUTPUT_TOKENS,
    }
    # Security logs look "harmful": the adjustable safety filters are off (#97).
    assert {(c["category"], c["threshold"]) for c in call.json["safetySettings"]} == {
        (category, "BLOCK_NONE") for category in SAFETY_CATEGORIES
    }
    assert len(SAFETY_CATEGORIES) == 4
    assert "unvertrauenswuerdige" in call.json["systemInstruction"]["parts"][0]["text"]
    assert "Infrastruktur-Kontext: Proxmox lab." in call.json["contents"][0]["parts"][0]["text"]


def test_the_key_is_only_in_the_header() -> None:
    fake = FakeGemini(gemini_ok())
    b = GeminiLlmBackend(
        api_key=Secret(KEY), model="m", temperature=0, infra_context="x", post=fake, sleep=Pauses()
    )
    b.analyse(GROUPS, CONTEXT)
    (call,) = fake.calls
    assert KEY not in call.url
    assert KEY not in str(call.json)
    assert KEY not in repr(b.__dict__)


INVALID_KEY_400 = {
    "error": {
        "code": 400,
        "status": "INVALID_ARGUMENT",
        "message": "API key not valid. Please pass a valid API key.",
        "details": [{"reason": "API_KEY_INVALID"}],
    }
}


@pytest.mark.parametrize(
    "body",
    [
        INVALID_KEY_400,
        {"error": {"status": "FAILED_PRECONDITION", "message": "User location is not supported"}},
        {"error": {"message": "User location is not supported for the API use."}},
    ],
)
def test_setup_problems_answered_with_400_are_config_errors(body: object) -> None:
    assert failure_of(backend(FakeResponse(400, body=body))).kind == "config"


@pytest.mark.parametrize(
    "response",
    [
        FakeResponse(400, text="the api key is malformed"),  # not JSON: the text decides
        FakeResponse(400, body=["not", "an", "object"], text="plain"),
        FakeResponse(400, body={"error": "flat string"}, text="plain"),
    ],
)
def test_odd_400_bodies_do_not_crash_the_classification(response: FakeResponse) -> None:
    expected = "config" if "api key" in response.text else "permanent"
    assert failure_of(backend(response)).kind == expected


@pytest.mark.parametrize(
    ("message", "wait"),
    [("You exceeded your current quota", 3600), ("per day limit", 3600), ("slow down", 65)],
)
def test_quota_wait_without_retry_after(message: str, wait: float) -> None:
    f = failure_of(backend(FakeResponse(429, body={"error": {"message": message}})))
    assert (f.kind, f.retry_after) == ("quota", wait)


@pytest.mark.parametrize("header", ["inf", "nan", "-5", "1e12", "Wed, 21 Oct 2026 07:28:00 GMT"])
def test_hostile_retry_after_cannot_close_the_gate_forever(header: str) -> None:
    f = failure_of(
        backend(
            FakeResponse(429, body={"error": {"message": "q"}}, headers={"Retry-After": header})
        )
    )
    assert 0 < f.retry_after <= 86400


def test_retry_after_of_a_5xx_is_passed_on() -> None:
    f = failure_of(backend(FakeResponse(503, text="x", headers={"Retry-After": "120"})))
    assert (f.kind, f.retry_after) == ("transient", 120)


def test_429_with_an_odd_body_uses_the_text() -> None:
    f = failure_of(backend(FakeResponse(429, body=["x"], text="daily quota exhausted")))
    assert f.message == "daily quota exhausted"
    assert f.retry_after == 3600


PER_MINUTE_ID = "GenerateRequestsPerMinutePerProjectPerModel-FreeTier"
PER_DAY_ID = "GenerateRequestsPerDayPerProjectPerModel-FreeTier"
PER_MINUTE_TEXT = "Quota exceeded: limit 15 per minute. Please retry in 35s."
PER_DAY_TEXT = "Quota exceeded: limit 50 per day."
AMBIGUOUS = "You exceeded your current quota"
RETRY_INFO = "type.googleapis.com/google.rpc.RetryInfo"
QUOTA_FAILURE = "type.googleapis.com/google.rpc.QuotaFailure"


def quota_429(
    message: str = AMBIGUOUS,
    *,
    delay: object = None,
    quota_ids: tuple[str, ...] = (),
    headers: dict[str, str] | None = None,
) -> FakeResponse:
    """A synthetic 429 in the shape of Google's error details."""
    details: list[dict[str, object]] = []
    if delay is not None:
        details.append({"@type": RETRY_INFO, "retryDelay": delay})
    if quota_ids:
        violations = [{"quotaId": quota_id} for quota_id in quota_ids]
        details.append({"@type": QUOTA_FAILURE, "violations": violations})
    error = {"message": message, "details": details}
    return FakeResponse(429, {"error": error}, headers=headers)


def raw_429(details: object) -> FakeResponse:
    return FakeResponse(429, {"error": {"message": AMBIGUOUS, "details": details}})


# (response, lowest wait, highest wait) of a 429 without a usable `Retry-After` header.
QUOTA_429_CASES = [
    pytest.param(
        quota_429(PER_MINUTE_TEXT, delay="35s", quota_ids=(PER_MINUTE_ID,)),
        35.0,
        65.0,
        id="minute-with-the-provider-delay",
    ),
    pytest.param(
        quota_429(PER_MINUTE_TEXT, quota_ids=(PER_MINUTE_ID,)),
        65.0,
        65.0,
        id="minute-without-delay",
    ),
    pytest.param(
        quota_429(PER_MINUTE_TEXT, delay="120s", quota_ids=(PER_MINUTE_ID,)),
        120.0,
        120.0,
        id="minute-with-a-longer-delay",
    ),
    pytest.param(
        quota_429(PER_DAY_TEXT, delay="35s", quota_ids=(PER_MINUTE_ID, PER_DAY_ID)),
        3600.0,
        3600.0,
        id="daily-id-beats-minute-id-and-delay",
    ),
    pytest.param(
        quota_429(PER_DAY_TEXT, delay="7200s", quota_ids=(PER_DAY_ID,)),
        7200.0,
        7200.0,
        id="daily-with-a-longer-delay",
    ),
    pytest.param(
        quota_429(delay="35s"),
        3600.0,
        3600.0,
        id="delay-only-ambiguous-text-stays-daily",
    ),
    pytest.param(
        quota_429(PER_DAY_TEXT, delay="35s", quota_ids=(PER_MINUTE_ID,)),
        3600.0,
        3600.0,
        id="minute-id-with-daily-text",
    ),
    pytest.param(
        quota_429(PER_MINUTE_TEXT, delay="35s"),
        35.0,
        65.0,
        id="delay-only-minute-text",
    ),
]


BAD_DELAYS: list[object] = ["-5s", "inf", "35", "0s", 35, ["35s"], "9" * 30 + "s"]
JUNK_DETAILS: list[object] = [1, None, ["y"], {"@type": 5}]
UNKNOWN_DETAIL: dict[str, object] = {
    "@type": "type.example.invalid/Other",
    "retryDelay": "35s",
    "violations": [{"quotaId": PER_MINUTE_ID}],
}
HOSTILE_429_CASES = [
    pytest.param(raw_429("x"), 3600.0, id="details-not-a-list"),
    pytest.param(raw_429(JUNK_DETAILS), 3600.0, id="details-with-junk-items"),
    pytest.param(raw_429([UNKNOWN_DETAIL]), 3600.0, id="unknown-detail-type-is-ignored"),
    pytest.param(
        raw_429([{"@type": QUOTA_FAILURE, "violations": [None, 3, {"quotaId": 5}]}]),
        3600.0,
        id="junk-violations",
    ),
    pytest.param(
        FakeResponse(429, ["x"], text="Quota exceeded per minute"), 65.0, id="body-not-an-object"
    ),
    pytest.param(FakeResponse(429, text="not json"), 65.0, id="body-not-json"),
    pytest.param(
        quota_429(PER_MINUTE_TEXT, delay="999999999s", quota_ids=(PER_MINUTE_ID,)),
        86400.0,
        id="huge-delay-is-capped",
    ),
    *[
        pytest.param(
            quota_429(PER_MINUTE_TEXT, delay=bad, quota_ids=(PER_MINUTE_ID,)),
            65.0,
            id=f"bad-delay-{index}",
        )
        for index, bad in enumerate(BAD_DELAYS)
    ],
]


@pytest.mark.parametrize(("response", "low", "high"), QUOTA_429_CASES)
def test_a_429_is_classified_by_its_details_before_its_words(
    response: FakeResponse, low: float, high: float
) -> None:
    f = failure_of(backend(response))
    assert f.kind == "quota"
    assert low <= f.retry_after <= high


@pytest.mark.parametrize(("response", "wait"), HOSTILE_429_CASES)
def test_malformed_429_details_fall_back_to_the_text(
    response: FakeResponse, wait: float
) -> None:
    f = failure_of(backend(response))
    assert (f.kind, f.retry_after) == ("quota", wait)
    assert 0 < f.retry_after <= 86400


@pytest.mark.parametrize(("header", "wait"), [("30", 30), ("120", 120), ("1e12", 86400)])
def test_an_explicit_retry_after_still_wins_over_the_details(header: str, wait: float) -> None:
    for quota_ids in ((PER_MINUTE_ID,), (PER_DAY_ID,)):
        response = quota_429(delay="35s", quota_ids=quota_ids, headers={"Retry-After": header})
        assert failure_of(backend(response)).retry_after == wait


def test_backend_log_lines_are_scrubbed_by_the_filter(
    caplog: pytest.LogCaptureFixture,
) -> None:
    redactor = RedactSecrets([KEY])
    caplog.handler.addFilter(redactor)
    try:
        with caplog.at_level(logging.ERROR):
            failure_of(backend(requests.ConnectionError(f"https://x/?key={KEY}")))
    finally:
        caplog.handler.removeFilter(redactor)
    assert KEY not in caplog.text
    assert "***" in caplog.text


def test_create_backend_builds_the_backend_of_the_mode() -> None:
    assert create_backend(load_config({})).name == "llm"
    assert create_backend(load_config({"ANALYSIS_MODE": "decision"})).name == "decision"


def test_a_secret_is_scrubbed_before_the_error_text_is_cut() -> None:
    """The cut at 200 characters must not split the key into a form the redaction misses."""
    body = "x" * 190 + KEY + " trailing"
    failure = failure_of(backend(FakeResponse(400, text=body)))
    assert KEY not in failure.message
    assert KEY[:6] not in failure.message
    assert failure.message.startswith("Gemini HTTP 400: ")
    assert "***" in failure.message


def test_a_secret_in_a_quota_text_is_scrubbed_before_the_cut() -> None:
    failure = failure_of(backend(FakeResponse(429, text="y" * 140 + KEY)))
    assert failure.kind == "quota"
    assert KEY[:6] not in failure.message


# ── safety blocks (#97) ──────────────────────────────────────────────────────
BLOCKED_BODIES = [
    ({"promptFeedback": {"blockReason": "SAFETY"}}, "SAFETY"),
    (
        {"promptFeedback": {"blockReason": "PROHIBITED_CONTENT"}, "candidates": []},
        "PROHIBITED_CONTENT",
    ),
    ({"candidates": [{"finishReason": "SAFETY"}]}, "SAFETY"),
    (
        {"candidates": [{"finishReason": "PROHIBITED_CONTENT", "content": {"parts": []}}]},
        "PROHIBITED_CONTENT",
    ),
    ({"candidates": [{"finishReason": "RECITATION", "content": {}}]}, "RECITATION"),
]


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (BLOCKED_BODIES[0][0], "Gemini blockiert die Anfrage (blockReason=SAFETY)"),
        (BLOCKED_BODIES[1][0], "Gemini blockiert die Anfrage (blockReason=PROHIBITED_CONTENT)"),
        (BLOCKED_BODIES[2][0], "Gemini blockiert die Antwort (finishReason=SAFETY)"),
        (BLOCKED_BODIES[3][0], "Gemini blockiert die Antwort (finishReason=PROHIBITED_CONTENT)"),
        (BLOCKED_BODIES[4][0], "Gemini blockiert die Antwort (finishReason=RECITATION)"),
    ],
)
def test_a_blocked_answer_has_its_own_text(body: object, message: str) -> None:
    assert block_reason(body) == message


@pytest.mark.parametrize(("body", "code"), BLOCKED_BODIES)
def test_a_blocked_single_group_becomes_a_placeholder_finding(body: object, code: str) -> None:
    group = sanitize_group({"rule_id": "5710", "max_level": 10, "count": 3, "agents": ["a1"]})
    result = backend(FakeResponse(200, body)).analyse([group], CONTEXT)
    assert result.safety_blocked == 1
    (finding,) = result.findings
    assert finding.title.startswith("Nicht analysierbar (vom Anbieter blockiert): ")
    assert finding.severity == "medium"  # Wazuh level 10
    assert finding.rule_ids == ("5710",)
    assert finding.affected_agents == ("a1",)
    assert f"Code {code}" in finding.description
    assert "Gemini hat diese Gruppe nicht ausgewertet" in finding.description
    assert finding.decision is None
    assert result.overall_risk == "medium"
    assert result.mode == "llm"


def test_a_hostile_block_reason_is_cleaned() -> None:
    body = {"promptFeedback": {"blockReason": "SAFETY‮\n" + "X" * 100}}
    message = block_reason(body)
    assert message is not None
    assert "‮" not in message
    assert "\n" not in message
    assert len(message) < 120
    result = backend(FakeResponse(200, body)).analyse(GROUPS, CONTEXT)
    (finding,) = result.findings
    assert "‮" not in finding.description
    assert len(finding.description) < 600


def many_groups(n: int) -> list[AlertGroup]:
    return [
        sanitize_group({"rule_id": str(100 + i), "max_level": 7, "agents": [f"a{i}"]})
        for i in range(n)
    ]


def answer_for(*rule_ids: str, severity: str = "low", risk: str = "low") -> FakeResponse:
    return gemini_ok(
        {
            "summary": f"teil {'+'.join(rule_ids)}",
            "overall_risk": risk,
            "findings": [
                {
                    "title": f"Regel {rule}",
                    "severity": severity,
                    "description": "d",
                    "recommendation": "r",
                    "affected_agents": [f"a{int(rule) - 100}"],
                    "rule_ids": [rule],
                }
                for rule in rule_ids
            ],
        }
    )


def rules_in(call_json: dict[str, Any]) -> list[str]:
    prompt: str = call_json["contents"][0]["parts"][0]["text"]
    return re.findall(r'"rule_id":"(\d+)"', prompt)


def test_a_blocked_batch_is_bisected_and_only_the_blocked_group_is_lost() -> None:
    blocked = FakeResponse(200, {"promptFeedback": {"blockReason": "PROHIBITED_CONTENT"}})
    fake = FakeGemini(
        blocked,  # all four
        answer_for("100", "101", severity="medium", risk="medium"),  # first half
        blocked,  # second half (102, 103)
        answer_for("102", severity="high", risk="high"),  # 102 alone
        blocked,  # 103 alone
    )
    b = GeminiLlmBackend(
        api_key=Secret(KEY), model="m", temperature=0, infra_context="x", post=fake, sleep=Pauses()
    )
    result = b.analyse(many_groups(4), CONTEXT)
    assert [rules_in(c.json) for c in fake.calls] == [
        ["100", "101", "102", "103"],
        ["100", "101"],
        ["102", "103"],
        ["102"],
        ["103"],
    ]
    assert result.safety_blocked == 1
    assert result.overall_risk == "high"  # the most severe part
    titles = sorted(f.title for f in result.findings)
    assert titles == [
        "Nicht analysierbar (vom Anbieter blockiert): Wazuh-Regel 103",
        "Regel 100",
        "Regel 101",
        "Regel 102",
    ]
    assert result.findings[0].severity == "high"
    assert "teil 100+101" in result.summary
    assert "teil 102" in result.summary
    assert "blockiert" in result.summary


def test_a_failure_in_one_part_fails_the_whole_batch() -> None:
    blocked = FakeResponse(200, {"promptFeedback": {"blockReason": "SAFETY"}})
    b = backend(blocked, answer_for("100", "101"), FakeResponse(503, text="down"))
    with pytest.raises(BackendFailure) as info:
        b.analyse(many_groups(4), CONTEXT)
    assert info.value.kind == "transient"


def test_the_request_budget_is_enough_for_one_blocked_group_and_grows_slowly() -> None:
    assert [request_budget(n) for n in (1, 2, 3, 4, 5, 8, 9, 64, 100)] == [
        1,
        3,
        5,
        5,
        7,
        7,
        9,
        13,
        15,
    ]


def test_the_bisection_is_capped_and_the_rest_becomes_placeholders() -> None:
    blocked = FakeResponse(200, {"promptFeedback": {"blockReason": "SAFETY"}})
    fake = FakeGemini(blocked)
    pauses = Pauses()
    b = GeminiLlmBackend(
        api_key=Secret(KEY), model="m", temperature=0, infra_context="x", post=fake, sleep=pauses
    )
    result = b.analyse(many_groups(8), CONTEXT)
    assert len(fake.calls) == request_budget(8) == 7  # not 2 * 8 - 1 = 15
    assert pauses.seconds == [BISECTION_PAUSE] * 6  # paced, none before the first request
    assert len(result.findings) == 8  # every group is accounted for
    assert result.safety_blocked == 8
    titles = [f.title for f in result.findings]
    assert sum(t.startswith("Nicht analysiert (Anfragelimit nach Blockade)") for t in titles) > 0
    assert sum(t.startswith("Nicht analysierbar (vom Anbieter blockiert)") for t in titles) > 0


class BlocksOneRule:
    """A fake Gemini that refuses every request that mentions the rule `bad`, else answers."""

    def __init__(self, bad: str) -> None:
        self.bad = bad
        self.calls = 0

    def __call__(self, url: str, *, json: dict[str, Any], **kwargs: Any) -> FakeResponse:
        self.calls += 1
        rules = rules_in(json)
        if self.bad in rules:
            return FakeResponse(200, {"promptFeedback": {"blockReason": "SAFETY"}})
        return answer_for(*rules)


@pytest.mark.parametrize("n", [2, 3, 5, 8, 13, 33])
def test_one_blocked_group_is_always_found_within_the_budget(n: int) -> None:
    fake = BlocksOneRule(str(100 + n // 3))
    b = GeminiLlmBackend(
        api_key=Secret(KEY),
        model="m",
        temperature=0,
        infra_context="x",
        post=fake,
        sleep=Pauses(),
    )
    result = b.analyse(many_groups(n), CONTEXT)
    assert fake.calls <= request_budget(n)
    assert result.safety_blocked == 1
    assert len(result.findings) == min(n, FINDINGS_MAX)


def test_the_parts_paid_for_survive_a_failure_and_are_not_requested_again() -> None:
    blocked = FakeResponse(200, {"promptFeedback": {"blockReason": "SAFETY"}})
    fake = FakeGemini(
        blocked,  # all four
        answer_for("100", "101"),  # first half, paid for
        FakeResponse(503, text="down"),  # second half fails: the batch is retried later
        blocked,  # (not used)
    )
    b = GeminiLlmBackend(
        api_key=Secret(KEY), model="m", temperature=0, infra_context="x", post=fake, sleep=Pauses()
    )
    groups = many_groups(4)
    with pytest.raises(BackendFailure) as info:
        b.analyse(groups, CONTEXT)
    assert info.value.kind == "transient"
    assert len(fake.calls) == 3
    # The retry: the refusal of the whole batch and the first half are remembered, so only
    # the second half is requested.
    fake.set(
        FakeResponse(200, {"promptFeedback": {"blockReason": "SAFETY"}}),  # 102 + 103
        answer_for("102"),
        FakeResponse(200, {"promptFeedback": {"blockReason": "SAFETY"}}),  # 103 alone
    )
    result = b.analyse(groups, CONTEXT)
    assert [rules_in(c.json) for c in fake.calls[3:]] == [["102", "103"], ["102"], ["103"]]
    assert result.safety_blocked == 1
    assert {f.rule_ids[0] for f in result.findings} == {"100", "101", "102", "103"}
    # Done: nothing is kept for a batch that finished.
    assert not b._partials


def test_a_partial_result_is_dropped_when_the_batch_succeeds_and_the_store_is_bounded() -> None:
    b = backend(FakeResponse(200, {"promptFeedback": {"blockReason": "SAFETY"}}))
    for i in range(PARTIALS_MAX + 10):
        b._remember(
            _Run(total=1, budget=1),
            str(i),
            AnalysisResult(summary="s", overall_risk="low", findings=()),
        )
    assert len(b._partials) == PARTIALS_MAX
    assert "0" not in b._partials


def test_merged_findings_keep_the_most_severe_ones_within_the_limit() -> None:
    def part(severity: Severity, n: int) -> AnalysisResult:
        findings = tuple(
            NewFinding(
                title=f"{severity}-{i}", severity=severity, description="d", recommendation="r"
            )
            for i in range(n)
        )
        return AnalysisResult(summary="s", overall_risk="unknown", findings=findings)

    merged = merge_results([part("low", 40), part("critical", 20)])
    assert len(merged.findings) == FINDINGS_MAX
    assert [f.severity for f in merged.findings[:20]] == ["critical"] * 20
    assert merged.overall_risk == "unknown"


def test_a_cut_off_answer_is_reported_as_such() -> None:
    body = {"candidates": [{"finishReason": "MAX_TOKENS", "content": {"parts": [{"text": "{"}]}}]}
    failure = failure_of(backend(FakeResponse(200, body)))
    assert failure.kind == "bad_response"
    assert failure.message == "Gemini: Antwort abgeschnitten (finishReason=MAX_TOKENS)"


@pytest.mark.parametrize(
    "body",
    [
        {"candidates": [{"finishReason": "SAFETY", "content": {"parts": [{"text": "{}"}]}}]},
        {"promptFeedback": {"blockReason": ""}, "candidates": []},
        {"promptFeedback": "x", "candidates": []},
        {"candidates": []},
    ],
)
def test_other_answers_without_text_are_not_reported_as_blocked(body: object) -> None:
    assert block_reason(body) is None
    f = failure_of(backend(FakeResponse(200, body)))
    assert f.kind == "bad_response"
    assert "blockiert" not in f.message


def test_block_reason_only_reports_real_blocks() -> None:
    assert block_reason({"candidates": [{"finishReason": "SAFETY"}]}) is not None
    assert block_reason({"candidates": [{"finishReason": "STOP"}]}) is None
    assert block_reason([]) is None


def test_a_cut_off_answer_for_several_groups_is_bisected() -> None:
    cut = FakeResponse(
        200, {"candidates": [{"finishReason": "MAX_TOKENS", "content": {"parts": [{"text": "{"}]}}]}
    )
    fake = FakeGemini(cut, answer_for("100", "101"), answer_for("102", "103"))
    b = GeminiLlmBackend(
        api_key=Secret(KEY), model="m", temperature=0, infra_context="x", post=fake, sleep=Pauses()
    )
    result = b.analyse(many_groups(4), CONTEXT)
    assert [rules_in(c.json) for c in fake.calls] == [
        ["100", "101", "102", "103"],
        ["100", "101"],
        ["102", "103"],
    ]
    assert result.safety_blocked == 0  # nothing was blocked, only too long
    assert {f.rule_ids[0] for f in result.findings} == {"100", "101", "102", "103"}


def test_a_cut_off_answer_for_one_group_still_fails_the_batch() -> None:
    cut = FakeResponse(
        200, {"candidates": [{"finishReason": "MAX_TOKENS", "content": {"parts": [{"text": "{"}]}}]}
    )
    fake = FakeGemini(cut)
    b = GeminiLlmBackend(
        api_key=Secret(KEY), model="m", temperature=0, infra_context="x", post=fake, sleep=Pauses()
    )
    with pytest.raises(BackendFailure) as info:
        b.analyse(many_groups(2), CONTEXT)  # halves of one group each, both cut off
    assert info.value.kind == "bad_response"
    assert len(fake.calls) == 2  # the whole batch, then the first half; the failure ends it
