"""Synthetic HTTP 429 answers in the shape of Google's error model, and the waits the
analysis backends must derive from them (#149). Shared by the `llm` and `decision` tests,
which both classify a 429 with `analysis.llm.quota_failure`. No real key, no network.
"""

from __future__ import annotations

import pytest

from v2.pipeline_support import FakeResponse

PER_MINUTE_ID = "GenerateRequestsPerMinutePerProjectPerModel-FreeTier"
PER_DAY_ID = "GenerateRequestsPerDayPerProjectPerModel-FreeTier"
PER_MINUTE_TEXT = "Quota exceeded: limit 15 per minute. Please retry in 35s."
PER_DAY_TEXT = "Quota exceeded: limit 50 per day."
# The provider's generic wording: names neither window, so only the details can tell.
AMBIGUOUS = "You exceeded your current quota, please check your plan and billing details."
RETRY_INFO = "type.googleapis.com/google.rpc.RetryInfo"
QUOTA_FAILURE = "type.googleapis.com/google.rpc.QuotaFailure"


def quota_429(
    message: str = AMBIGUOUS,
    *,
    delay: object = None,
    quota_ids: tuple[str, ...] = (),
    headers: dict[str, str] | None = None,
) -> FakeResponse:
    """A 429 with an optional `RetryInfo.retryDelay` and `QuotaFailure` violations."""
    details: list[dict[str, object]] = []
    if quota_ids:
        violations = [{"quotaId": quota_id} for quota_id in quota_ids]
        details.append({"@type": QUOTA_FAILURE, "violations": violations})
    if delay is not None:
        details.append({"@type": RETRY_INFO, "retryDelay": delay})
    error = {"code": 429, "status": "RESOURCE_EXHAUSTED", "message": message, "details": details}
    return FakeResponse(429, {"error": error}, headers=headers)


def raw_429(details: object) -> FakeResponse:
    """A 429 with the generic wording and arbitrary (possibly malformed) details."""
    return FakeResponse(429, {"error": {"message": AMBIGUOUS, "details": details}})


# (response, exact wait) of a 429 without a `Retry-After` header.
QUOTA_429_CASES = [
    pytest.param(
        quota_429(delay="35s", quota_ids=(PER_MINUTE_ID,)),
        35.0,
        id="generic-text-minute-id-uses-the-provider-delay",
    ),
    pytest.param(quota_429(quota_ids=(PER_MINUTE_ID,)), 65.0, id="generic-text-minute-id-no-delay"),
    pytest.param(
        quota_429(PER_MINUTE_TEXT, delay="35s", quota_ids=(PER_MINUTE_ID,)),
        35.0,
        id="minute-text-and-id-use-the-provider-delay",
    ),
    pytest.param(
        quota_429(delay="35.5s", quota_ids=(PER_MINUTE_ID,)), 35.5, id="fractional-delay"
    ),
    pytest.param(
        quota_429(delay="0.2s", quota_ids=(PER_MINUTE_ID,)), 1.0, id="tiny-delay-is-raised"
    ),
    pytest.param(
        quota_429(PER_MINUTE_TEXT, delay="120s", quota_ids=(PER_MINUTE_ID,)),
        120.0,
        id="minute-with-a-longer-delay",
    ),
    pytest.param(
        quota_429(PER_DAY_TEXT, delay="35s", quota_ids=(PER_MINUTE_ID, PER_DAY_ID)),
        3600.0,
        id="daily-id-beats-minute-id-and-delay",
    ),
    pytest.param(
        quota_429(delay="35s", quota_ids=(PER_DAY_ID,)),
        3600.0,
        id="daily-id-keeps-the-daily-wait-despite-a-short-delay",
    ),
    pytest.param(
        quota_429(PER_DAY_TEXT, delay="7200s", quota_ids=(PER_DAY_ID,)),
        7200.0,
        id="daily-with-a-longer-delay",
    ),
    pytest.param(
        quota_429(PER_DAY_TEXT, delay="35s", quota_ids=(PER_MINUTE_ID,)),
        3600.0,
        id="minute-id-with-daily-text-takes-the-longer-wait",
    ),
    pytest.param(quota_429(delay="35s"), 3600.0, id="delay-only-generic-text-stays-daily"),
    pytest.param(quota_429(PER_MINUTE_TEXT, delay="35s"), 35.0, id="delay-only-minute-text"),
    pytest.param(quota_429(PER_MINUTE_TEXT), 65.0, id="minute-text-only"),
]

# Unusable `retryDelay` values: the minute default applies.
BAD_DELAYS: list[object] = ["-5s", "inf", "nan", "35", "0s", "", 35, ["35s"], "9" * 30 + "s"]
JUNK_DETAILS: list[object] = [1, None, ["y"], {"@type": 5}]
UNKNOWN_DETAIL: dict[str, object] = {
    "@type": "type.example.invalid/Other",
    "retryDelay": "35s",
    "violations": [{"quotaId": PER_MINUTE_ID}],
}
# (response, exact wait) of malformed 429 answers: details that cannot be read are absent.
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
        raw_429([{"@type": QUOTA_FAILURE, "violations": "PerMinute"}]),
        3600.0,
        id="violations-not-a-list",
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

# (Retry-After header, wait): an explicit header still wins over the body's details.
RETRY_AFTER_CASES = [("30", 30.0), ("120", 120.0), ("1e12", 86400.0)]
