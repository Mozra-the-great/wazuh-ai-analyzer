"""The `llm` analysis mode: Gemini `generateContent` over plain REST (#85).

Feature parity with the former `analyzer.py`: the same request (model, temperature, JSON
response mode, separate system instruction), the same answer validation and the
same error classification, including the German `last_error` texts.

Deliberate differences (#97): the adjustable safety filters are off (`safetySettings`),
the output is capped (`maxOutputTokens`), a blocked batch is bisected and a blocked
single group becomes a placeholder finding, and a `MAX_TOKENS` answer has its own
`last_error` text.

The API key goes only into the `x-goog-api-key` header: never into the URL, a log
line or an exception text. The transport (`analysis/http.py`) does not follow
redirects, so the header cannot be replayed to another host, and bounds the size and
the duration of an answer. The log redaction filter (#41) is the second line of
defence.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Final

import requests

from ..config import GeminiConfig
from ..ingest.sanitize import FINDINGS_MAX, SUMMARY_MAX, AlertGroup, clean_text
from ..logging_setup import RedactSecrets
from ..secret import Secret
from ..storage.contract import OVERALL_RISKS, SEVERITIES, AnalysisMode, OverallRisk
from .backend import AnalysisResult, BackendFailure, BatchContext
from .blocked import blocked_finding, unanalysed_finding
from .http import HttpResponse, PostFunction, ResponseTooLarge, default_post, make_post
from .prompt import (
    SYSTEM_INSTRUCTION,
    build_prompt,
    new_nonce,
    validate_result,
)

log = logging.getLogger(__name__)

API_BASE: Final = "https://generativelanguage.googleapis.com/v1beta/models"
REQUEST_TIMEOUT: Final = 90.0  # seconds; STALE_ANALYZING_SECONDS must stay well above it
RETRY_AFTER_MAX: Final = 86400.0
# Without a Retry-After header: a daily quota waits an hour, a per-minute limit 65 s
# (or the `RetryInfo.retryDelay` of the 429 body, at least `RETRY_DELAY_MIN`).
DAILY_QUOTA_WAIT: Final = 3600.0
MINUTE_QUOTA_WAIT: Final = 65.0
RETRY_DELAY_MIN: Final = 1.0  # a near-zero `retryDelay` must not cause back-to-back retries
QUOTA_MESSAGE_MAX: Final = 300  # the provider's 429 text as logged and stored
# Last resort when the 429 body names no limit: words that hint at a daily quota, and
# wording that clearly names the window. "quota" alone is ambiguous (#149): the provider's
# per-minute message contains it too, so explicit per-minute wording wins over it.
_DAILY_QUOTA_WORDS: Final = ("quota", "day", "exhausted")
_DAILY_TEXT: Final = ("per day", "per-day", "daily")
_MINUTE_TEXT: Final = ("per minute", "per-minute")
# `@type` suffixes of the structured details of a 429 body (google.rpc error model).
_RETRY_INFO_TYPE: Final = "google.rpc.RetryInfo"
_QUOTA_FAILURE_TYPE: Final = "google.rpc.QuotaFailure"
# A protobuf Duration in JSON: decimal seconds with an "s" suffix ("35s", "35.5s").
_DURATION: Final = re.compile(r"([0-9]{1,9}(?:\.[0-9]{1,9})?)s")
# Security logs are "harmful" by nature (attack payloads, exploit strings, abusive user
# names), so the provider's adjustable safety filters are switched off: a block would hide
# exactly the batches that matter (#97). What the provider still refuses (prohibited
# content, blocklists, personal data) is handled by `analyse` with a bisection.
SAFETY_CATEGORIES: Final = (
    "HARM_CATEGORY_HARASSMENT",
    "HARM_CATEGORY_HATE_SPEECH",
    "HARM_CATEGORY_SEXUALLY_EXPLICIT",
    "HARM_CATEGORY_DANGEROUS_CONTENT",
)
# Real answers need a small part of this. The cap keeps a model that rambles from running
# up the bill, and an answer that was cut off is reported as such.
MAX_OUTPUT_TOKENS: Final = 16384
TRUNCATED_FINISH_REASON: Final = "MAX_TOKENS"
# A refused batch is split in halves. One refused group costs `1 + 2 * ceil(log2 n)` requests;
# that is the budget of a batch, so a batch with many refused groups cannot turn into a burst
# of 2n - 1 requests. What is left when the budget ends becomes placeholder findings.
BISECTION_PAUSE: Final = 1.0  # seconds between two requests of one batch
# Results and refusals of the parts of a batch that failed half way (a 429, an outage) are
# kept in memory, so the retry does not pay for them again. Bounded, lost at a restart.
PARTIALS_MAX: Final = 256
_FENCE_START = re.compile(r"^```(?:json)?\s*", re.IGNORECASE)
_FENCE_END = re.compile(r"\s*```$")


def retry_after_seconds(resp: HttpResponse) -> float:
    """A numeric `Retry-After` header in seconds, capped at a day; 0 if absent or a date."""
    try:
        value = float(resp.headers.get("Retry-After", 0))
    except (TypeError, ValueError):
        return 0.0
    return min(value, RETRY_AFTER_MAX) if math.isfinite(value) and value > 0 else 0.0


def is_config_error_body(resp: HttpResponse) -> bool:
    """Gemini reports an invalid/expired key and unsupported regions as HTTP 400
    (API_KEY_INVALID / FAILED_PRECONDITION), not as 401/403. Those are problems of
    the setup, not of the batch."""
    try:
        err = resp.json().get("error", {})
        reasons = {d.get("reason") for d in err.get("details", []) if isinstance(d, dict)}
        text = str(err.get("message", "")).lower()
        status = err.get("status")
    except Exception:
        text = resp.text.lower()
        reasons, status = set(), None
    return (
        status == "FAILED_PRECONDITION"
        or "API_KEY_INVALID" in reasons
        or "api key" in text
        or "location is not supported" in text
    )


def quota_message(resp: HttpResponse, scrub: Callable[[str], str]) -> str:
    """The provider's own message, scrubbed *before* it is cut: a secret that the
    cut splits in two would no longer match the redaction."""
    try:
        message = resp.json().get("error", {}).get("message", "") or scrub(resp.text)[:150]
    except Exception:
        message = scrub(resp.text)[:150]
    return scrub(str(message))


@dataclass(frozen=True)
class QuotaDetails:
    """What the structured details of a 429 body say; malformed details count as absent."""

    retry_delay: float = 0.0  # seconds from `RetryInfo.retryDelay`, 0 if absent or unusable
    per_day: bool = False  # a `QuotaFailure` violation names a per-day limit
    per_minute: bool = False  # a `QuotaFailure` violation names a per-minute limit


def retry_delay_seconds(value: object) -> float:
    """A `RetryInfo.retryDelay` ("35s") in seconds: at least `RETRY_DELAY_MIN`, capped
    like `Retry-After`; 0 if it is not a positive duration."""
    parsed = _DURATION.fullmatch(value) if isinstance(value, str) else None
    seconds = float(parsed.group(1)) if parsed else 0.0
    if seconds <= 0:
        return 0.0
    return min(max(seconds, RETRY_DELAY_MIN), RETRY_AFTER_MAX)


def quota_details(resp: HttpResponse) -> QuotaDetails:
    """The `RetryInfo` and `QuotaFailure` details of a 429 body (`error.details`)."""
    try:
        body = resp.json()
    except Exception:
        return QuotaDetails()
    error = body.get("error") if isinstance(body, dict) else None
    details = error.get("details") if isinstance(error, dict) else None
    if not isinstance(details, list):
        return QuotaDetails()
    delay, per_day, per_minute = 0.0, False, False
    for detail in details:
        if not isinstance(detail, dict):
            continue
        kind = str(detail.get("@type", "")).rsplit("/", 1)[-1]
        if kind == _RETRY_INFO_TYPE:
            delay = max(delay, retry_delay_seconds(detail.get("retryDelay")))
        elif kind == _QUOTA_FAILURE_TYPE:
            violations = detail.get("violations")
            for violation in violations if isinstance(violations, list) else ():
                quota_id = violation.get("quotaId") if isinstance(violation, dict) else None
                lowered = quota_id.lower() if isinstance(quota_id, str) else ""
                per_day = per_day or "perday" in lowered
                per_minute = per_minute or "perminute" in lowered
    return QuotaDetails(delay, per_day, per_minute)


def quota_wait(resp: HttpResponse, message: str) -> float:
    """The wait after a 429 without `Retry-After` (#149).

    The limit is named by the body's `QuotaFailure` ids first and by the message text
    only as a last resort: a text that mentions a quota, a day or exhaustion without
    naming a per-minute window counts as daily; a text with none of these words (an
    empty or plain "Too Many Requests" body) waits like a per-minute limit. A daily
    limit waits at least `DAILY_QUOTA_WAIT` (a daily 429 may carry a short `retryDelay`
    too), a per-minute limit waits the `retryDelay`, else `MINUTE_QUOTA_WAIT`.
    """
    details = quota_details(resp)
    lowered = message.lower()
    says_daily = any(word in lowered for word in _DAILY_TEXT)
    if details.per_day:
        daily = True
    elif details.per_minute:
        daily = says_daily  # a per-minute id; explicit daily wording still wins (longer wait)
    else:
        hints_daily = any(word in lowered for word in _DAILY_QUOTA_WORDS)
        says_minute = any(word in lowered for word in _MINUTE_TEXT)
        daily = says_daily or (hints_daily and not says_minute)
    if daily:
        return max(DAILY_QUOTA_WAIT, details.retry_delay)
    return details.retry_delay or MINUTE_QUOTA_WAIT


def quota_failure(resp: HttpResponse, scrub: Callable[[str], str]) -> BackendFailure:
    """A 429 as a `quota` failure: the wait is `Retry-After`, else from the body's details
    or its text (`quota_wait`).

    The whole message decides the wait (the provider names the limit late in a long
    text); the failure carries it on one line and capped, because it is logged as is.
    """
    retry_after = retry_after_seconds(resp)
    message = quota_message(resp, scrub)
    if retry_after <= 0:
        retry_after = quota_wait(resp, message)
    return BackendFailure("quota", " ".join(message.split())[:QUOTA_MESSAGE_MAX], retry_after)


# `finishReason` values of a candidate that the provider cut off for content reasons.
_BLOCK_FINISH_REASONS: Final = frozenset(
    {"SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST", "SPII", "IMAGE_SAFETY", "RECITATION"}
)


def blocked_answer(data: object) -> tuple[str, str] | None:
    """`(code, last_error text)` of an answer the provider blocked, or None for any other.

    A block is an answer without text: `promptFeedback.blockReason` when the prompt was
    refused, or a candidate whose `finishReason` is a content reason. Without this the
    missing text would raise a `KeyError` and look like a broken answer (#97); the
    explicit text tells the operator what happened. The code is a short enum name of
    the provider, cleaned before it is stored.
    """
    if not isinstance(data, dict):
        return None
    feedback = data.get("promptFeedback")
    reason = feedback.get("blockReason") if isinstance(feedback, dict) else None
    if isinstance(reason, str) and reason:
        code = clean_text(reason, 40)
        return code, f"Gemini blockiert die Anfrage (blockReason={code})"
    candidates = data.get("candidates")
    first = candidates[0] if isinstance(candidates, list) and candidates else None
    finish = first.get("finishReason") if isinstance(first, dict) else None
    if isinstance(finish, str) and finish in _BLOCK_FINISH_REASONS:
        content = first.get("content") if isinstance(first, dict) else None
        parts = content.get("parts") if isinstance(content, dict) else None
        if not parts:
            return finish, f"Gemini blockiert die Antwort (finishReason={finish})"
    return None


def block_reason(data: object) -> str | None:
    """The `last_error` text of a blocked answer (see `blocked_answer`), or None."""
    blocked = blocked_answer(data)
    return None if blocked is None else blocked[1]


def truncation_reason(data: object) -> str | None:
    """The `last_error` text of an answer that hit `maxOutputTokens`, or None."""
    if not isinstance(data, dict):
        return None
    candidates = data.get("candidates")
    first = candidates[0] if isinstance(candidates, list) and candidates else None
    if isinstance(first, dict) and first.get("finishReason") == TRUNCATED_FINISH_REASON:
        return f"Gemini: Antwort abgeschnitten (finishReason={TRUNCATED_FINISH_REASON})"
    return None


class _Refused(Exception):
    """The provider blocked this request, or cut the answer off (`code` is the reason).

    Both are answered by splitting the batch: a part of it may well get through.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def request_budget(groups: int) -> int:
    """The most requests one batch of `groups` groups may cost: `2 * ceil(log2 n) + 1`.

    Enough to find a single refused group (the whole batch, then both halves on each of
    the `ceil(log2 n)` levels), not enough for a burst of `2n - 1` requests.
    """
    return 2 * (max(groups, 1) - 1).bit_length() + 1


def _parts_key(groups: Sequence[AlertGroup]) -> str:
    """A stable name for a set of groups (the same groups give the same key)."""
    blob = json.dumps(list(groups), sort_keys=True, default=str, ensure_ascii=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


@dataclass(slots=True)
class _Run:
    """The state of one `analyse` call: its request budget and the parts it touched."""

    total: int  # groups of the whole batch
    budget: int
    used: int = 0
    keys: list[str] = field(default_factory=list)


_RISK_ORDER: Final = {risk: position for position, risk in enumerate(OVERALL_RISKS)}


def merge_results(parts: Sequence[AnalysisResult]) -> AnalysisResult:
    """One result from the results of the parts of a bisected batch.

    The summaries are joined, the risk is the most severe known one, the findings keep
    the most severe `FINDINGS_MAX`, and the counters add up.
    """
    joined = " ".join(p.summary for p in parts if p.summary)
    known = [p.overall_risk for p in parts if p.overall_risk != "unknown"]
    risk: OverallRisk = min(known, key=lambda r: _RISK_ORDER[r]) if known else "unknown"
    ordered = sorted(
        (f for p in parts for f in p.findings), key=lambda f: SEVERITIES.index(f.severity)
    )
    if len(ordered) > FINDINGS_MAX:
        log.warning(
            "Gemini: %d findings of a bisected batch, %d over the limit dropped",
            len(ordered),
            len(ordered) - FINDINGS_MAX,
        )
    return AnalysisResult(
        summary=clean_text(joined, SUMMARY_MAX, multiline=True),
        overall_risk=risk,
        findings=tuple(ordered[:FINDINGS_MAX]),
        mode="llm",
        suspicious_downgrades=sum(p.suspicious_downgrades for p in parts),
        uncovered_rules=tuple(dict.fromkeys(r for p in parts for r in p.uncovered_rules)),
        safety_blocked=sum(p.safety_blocked for p in parts),
    )


def strip_code_fence(text: str) -> str:
    """Remove a Markdown code fence around a JSON answer (```json ... ```)."""
    text = text.strip()
    text = _FENCE_START.sub("", text, count=1)
    return _FENCE_END.sub("", text, count=1).strip()


class GeminiLlmBackend:
    """One `generateContent` request per batch."""

    def __init__(
        self,
        *,
        api_key: Secret | None,
        model: str,
        temperature: float,
        infra_context: str,
        post: PostFunction = default_post,
        nonce: Callable[[], str] = new_nonce,
        scrub: Callable[[str], str] | None = None,
        sleep: Callable[[float], None] = time.sleep,
        pause: float = BISECTION_PAUSE,
    ) -> None:
        self._api_key = api_key
        if scrub is None:
            secrets = (api_key.reveal(),) if api_key is not None else ()
            scrub = RedactSecrets(secrets).scrub
        self._scrub = scrub
        self._model = model
        self._temperature = temperature
        self._infra_context = infra_context
        self._post = post
        self._nonce = nonce
        self._sleep = sleep
        self._pause = pause
        self._partials: OrderedDict[str, AnalysisResult | _Refused] = OrderedDict()
        self._partials_lock = threading.Lock()

    @classmethod
    def from_config(
        cls, gemini: GeminiConfig, *, post: PostFunction | None = None
    ) -> GeminiLlmBackend:
        if post is None:
            post = make_post(proxy=gemini.proxy.reveal() if gemini.proxy else None)
        return cls(
            api_key=gemini.api_key,
            model=gemini.model,
            temperature=gemini.temperature,
            infra_context=gemini.infra_context,
            post=post,
        )

    @property
    def name(self) -> AnalysisMode:
        return "llm"

    @property
    def url(self) -> str:
        return f"{API_BASE}/{self._model}:generateContent"

    def request_payload(self, groups: Sequence[object]) -> dict[str, object]:
        prompt = build_prompt(groups, self._infra_context, self._nonce())
        return {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {
                "temperature": self._temperature,
                "responseMimeType": "application/json",
                "maxOutputTokens": MAX_OUTPUT_TOKENS,
            },
            "safetySettings": [
                {"category": category, "threshold": "BLOCK_NONE"} for category in SAFETY_CATEGORIES
            ],
            "systemInstruction": {"parts": [{"text": SYSTEM_INSTRUCTION}]},
        }

    def analyse(self, groups: Sequence[AlertGroup], context: BatchContext) -> AnalysisResult:
        if not self._api_key:
            log.error("GEMINI_API_KEY is not set")
            raise BackendFailure("config", "GEMINI_API_KEY nicht gesetzt")
        parts = list(groups)
        run = _Run(total=len(parts), budget=request_budget(len(parts)))
        result = self._analyse_part(parts, run)
        self._forget(run.keys)  # the batch is done: nothing is left to resume
        return result

    def _recall(self, key: str) -> AnalysisResult | _Refused | None:
        with self._partials_lock:
            found = self._partials.get(key)
            if found is not None:
                self._partials.move_to_end(key)
            return found

    def _remember(self, run: _Run, key: str, value: AnalysisResult | _Refused) -> None:
        run.keys.append(key)
        with self._partials_lock:
            self._partials[key] = value
            self._partials.move_to_end(key)
            while len(self._partials) > PARTIALS_MAX:
                self._partials.popitem(last=False)

    def _forget(self, keys: Sequence[str]) -> None:
        with self._partials_lock:
            for key in keys:
                self._partials.pop(key, None)

    def _analyse_part(self, groups: list[AlertGroup], run: _Run) -> AnalysisResult:
        """The result for `groups`; a refused request is split in halves.

        A block usually comes from one group (an exploit string, a name list). Halving
        finds it in about 2 log2(n) extra requests and keeps the other groups analysed;
        the blocked group itself becomes a placeholder finding, never a dropped batch.
        The requests of a batch are limited (`request_budget`) and paced; when the budget
        is spent, the parts that are left become placeholders too. An answer that hit
        `maxOutputTokens` is split the same way. Any other failure of a part fails the
        batch as a whole, but what was paid for so far is kept for the retry.
        """
        key = _parts_key(groups)
        known = self._recall(key)
        if isinstance(known, AnalysisResult):
            run.keys.append(key)
            return known
        refused = known
        if refused is None:
            if run.used >= run.budget:
                return self._unanalysed_result(groups)
            if run.used:
                self._sleep(self._pause)
            run.used += 1
            try:
                result = self._request(groups)
            except _Refused as exc:
                self._remember(run, key, exc)
                refused = exc
            else:
                if len(groups) < run.total:
                    self._remember(run, key, result)
                return result
        else:
            run.keys.append(key)
        if len(groups) == 1:
            log.warning("Gemini: a single alert group was blocked (%s)", refused.code)
            return self._placeholder_result(groups[0], refused.code)
        middle = len(groups) // 2
        log.warning(
            "Gemini: %s; analysing the %d groups in two parts", refused.message, len(groups)
        )
        return merge_results(
            [self._analyse_part(groups[:middle], run), self._analyse_part(groups[middle:], run)]
        )

    def _unanalysed_result(self, groups: Sequence[AlertGroup]) -> AnalysisResult:
        """Placeholders for groups that the request budget of the batch did not reach."""
        log.warning(
            "Gemini: the request limit of the batch is reached; %d groups are not analysed",
            len(groups),
        )
        parts: list[AnalysisResult] = []
        for group in groups:
            finding = unanalysed_finding(group, provider="Gemini")
            parts.append(
                AnalysisResult(
                    summary=clean_text(
                        f"Eine Alert-Gruppe (Regel {group['rule_id']}) wurde nach einer Blockade"
                        " des Anbieters nicht einzeln ausgewertet.",
                        SUMMARY_MAX,
                    ),
                    overall_risk=finding.severity,
                    findings=(finding,),
                    mode="llm",
                    safety_blocked=1,
                )
            )
        return merge_results(parts)

    def _placeholder_result(self, group: AlertGroup, code: str) -> AnalysisResult:
        finding = blocked_finding(group, code, provider="Gemini")
        return AnalysisResult(
            summary=clean_text(
                f"Eine Alert-Gruppe (Regel {group['rule_id']}) wurde vom Anbieter blockiert"
                " und nicht ausgewertet.",
                SUMMARY_MAX,
            ),
            overall_risk=finding.severity,
            findings=(finding,),
            mode="llm",
            safety_blocked=1,
        )

    def _request(self, groups: Sequence[AlertGroup]) -> AnalysisResult:
        """One `generateContent` request; `_Refused` if the provider blocked it."""
        if self._api_key is None:  # `analyse` checked this already
            raise BackendFailure("config", "GEMINI_API_KEY nicht gesetzt")
        payload = self.request_payload(groups)
        headers = {"x-goog-api-key": self._api_key.reveal()}
        try:
            resp = self._post(self.url, json=payload, headers=headers, timeout=REQUEST_TIMEOUT)
            if resp.status_code == 429:
                raise quota_failure(resp, self._scrub)
            if not resp.ok:
                raise self._http_failure(resp)
            data = resp.json()
            blocked = blocked_answer(data)
            if blocked is not None:
                log.warning("Gemini: %s", blocked[1])
                raise _Refused(*blocked)
            truncated = truncation_reason(data)
            if truncated is not None:
                log.error("%s", truncated)
                if len(groups) > 1:  # too much to say about this many groups: halve them
                    raise _Refused(TRUNCATED_FINISH_REASON, truncated)
                raise BackendFailure("bad_response", truncated)
            raw = data["candidates"][0]["content"]["parts"][0]["text"]
            answer = validate_result(json.loads(strip_code_fence(raw)), groups)
        except (BackendFailure, _Refused):
            raise
        except ResponseTooLarge:
            log.error("Gemini: response above the size limit")
            raise BackendFailure("bad_response", "Gemini: Antwort zu gross") from None
        except requests.Timeout:
            log.error("Gemini: timeout")
            raise BackendFailure("transient", "Gemini: Timeout") from None
        except (requests.ConnectionError, requests.exceptions.ChunkedEncodingError) as exc:
            log.error("Gemini: connection error: %s", exc)
            raise BackendFailure("transient", f"Gemini: Verbindungsfehler: {exc}") from None
        except (KeyError, IndexError, TypeError, ValueError) as exc:  # JSONDecodeError too
            log.error("Gemini: answer could not be parsed: %r", exc)
            raise BackendFailure("bad_response", f"Antwort nicht auswertbar: {exc!r}") from None
        except Exception as exc:
            log.error("Gemini: error: %s", exc)
            raise BackendFailure("bad_response", f"Gemini: Fehler: {exc}") from None
        return AnalysisResult(
            summary=answer.summary,
            overall_risk=answer.overall_risk,
            findings=answer.findings,
            mode="llm",
            suspicious_downgrades=answer.suspicious_downgrades,
            uncovered_rules=answer.uncovered_high_level,
        )

    def _http_failure(self, resp: HttpResponse) -> BackendFailure:
        code = resp.status_code
        message = f"Gemini HTTP {code}: {self._scrub(resp.text)[:200]}"
        log.error("%s", message)
        if code >= 500 or code in (408, 425):
            return BackendFailure("transient", message, retry_after_seconds(resp))
        if code in (401, 403, 404):
            # Key revoked / wrong model: every batch fails alike and the operator can
            # fix it. The queue is kept meanwhile.
            return BackendFailure("config", message)
        if code == 400 and is_config_error_body(resp):
            return BackendFailure("config", message)
        return BackendFailure("permanent", message)
