"""Server-side errors of the Gemini API in both modes (#82).

No 5xx answer of the Decisions API has been observed yet and its body is not
documented, so these tests pin the defensive behaviour for every plausible shape:
the `google.rpc.Status` JSON that the other Gemini endpoints return, an HTML page of
an intermediate proxy, an empty body and a body that mentions quotas. Each one must
be a `transient` failure (retry with backoff, quota gate untouched), with a scrubbed
and capped message and a bounded `Retry-After`. No test talks to the network.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from v2.decision_support import backend as decision_backend
from v2.decision_support import context, group
from v2.pipeline_support import KEY, FakeGemini, FakeResponse
from wazuh_ai_analyzer.analysis.backend import AnalysisBackend, BackendFailure, BatchContext
from wazuh_ai_analyzer.analysis.llm import (
    DAILY_QUOTA_WAIT,
    QUOTA_MESSAGE_MAX,
    RETRY_AFTER_MAX,
    GeminiLlmBackend,
)
from wazuh_ai_analyzer.ingest.sanitize import sanitize_group
from wazuh_ai_analyzer.secret import Secret

MESSAGE_MAX = 200  # both backends cut the provider's text to this many characters


def llm_backend(response: FakeResponse) -> GeminiLlmBackend:
    return GeminiLlmBackend(
        api_key=Secret(KEY),
        model="gemini-3.1-flash-lite",
        temperature=0.15,
        infra_context="a lab",
        post=FakeGemini(response),
        sleep=lambda _seconds: None,
    )


def failure(
    make: Callable[[FakeResponse], AnalysisBackend], response: FakeResponse
) -> BackendFailure:
    b = make(response)
    if isinstance(b, GeminiLlmBackend):
        groups, ctx = [sanitize_group({"rule_id": "1"})], BatchContext(1, "live", False)
    else:
        groups, ctx = [group()], context()
    with pytest.raises(BackendFailure) as info:
        b.analyse(groups, ctx)
    return info.value


BACKENDS = pytest.mark.parametrize(
    ("make", "prefix"),
    [(llm_backend, "Gemini HTTP"), (decision_backend, "Gemini Decision HTTP")],
    ids=["llm", "decision"],
)


def rpc_status(code: int, status: str, message: str) -> FakeResponse:
    """The `google.rpc.Status` error body the Gemini REST endpoints use."""
    return FakeResponse(code, {"error": {"code": code, "message": message, "status": status}})


SERVER_ERRORS = [
    rpc_status(500, "INTERNAL", "An internal error has occurred."),
    rpc_status(503, "UNAVAILABLE", "The model is overloaded. Please try again later."),
    rpc_status(504, "DEADLINE_EXCEEDED", "Deadline expired before operation could complete."),
    FakeResponse(502, text="<html><body><h1>502 Bad Gateway</h1></body></html>"),
    FakeResponse(503),  # no body at all
    # A 5xx that talks about quotas is still an outage, not a used-up quota: it must
    # not close the quota gate (only a 429 does).
    rpc_status(503, "RESOURCE_EXHAUSTED", "Quota exceeded for requests per day."),
]


@BACKENDS
@pytest.mark.parametrize("response", SERVER_ERRORS)
def test_every_5xx_shape_is_transient(
    make: Callable[[FakeResponse], AnalysisBackend], prefix: str, response: FakeResponse
) -> None:
    f = failure(make, response)
    assert f.kind == "transient"
    assert f.message.startswith(f"{prefix} {response.status_code}:")
    assert f.retry_after == 0  # no header: the pipeline's own backoff decides


@BACKENDS
def test_a_long_5xx_body_is_scrubbed_before_it_is_cut(
    make: Callable[[FakeResponse], AnalysisBackend], prefix: str
) -> None:
    body = "x" * (MESSAGE_MAX - 10) + KEY + "y" * 5000
    f = failure(make, FakeResponse(500, text=body))
    assert KEY[:6] not in f.message
    assert len(f.message) <= len(f"{prefix} 500: ") + MESSAGE_MAX


@BACKENDS
@pytest.mark.parametrize(
    ("header", "wait"),
    [
        ("30", 30.0),
        ("inf", 0.0),
        ("nan", 0.0),
        ("-5", 0.0),
        ("1e12", RETRY_AFTER_MAX),
        ("soon", 0.0),
    ],
)
def test_the_retry_after_of_a_5xx_is_bounded(
    make: Callable[[FakeResponse], AnalysisBackend], prefix: str, header: str, wait: float
) -> None:
    response = FakeResponse(503, text="overloaded", headers={"Retry-After": header})
    f = failure(make, response)
    assert (f.kind, f.retry_after) == ("transient", wait)


@BACKENDS
def test_a_long_multi_line_429_text_is_logged_on_one_capped_line(
    make: Callable[[FakeResponse], AnalysisBackend], prefix: str
) -> None:
    """The whole text still decides the wait: the daily wording sits past the cap."""
    text = "Quota exceeded.\r\nforged log line\n" + "x" * 5000 + " limit per day"
    f = failure(make, FakeResponse(429, {"error": {"message": text}}))
    assert f.kind == "quota"
    assert f.retry_after == DAILY_QUOTA_WAIT
    assert "\n" not in f.message
    assert "\r" not in f.message
    assert len(f.message) == QUOTA_MESSAGE_MAX
    assert f.message.startswith("Quota exceeded. forged log line x")
