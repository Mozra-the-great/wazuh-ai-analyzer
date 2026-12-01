"""The `llm` analysis mode: Gemini `generateContent` over plain REST (#85).

Feature parity with `analyzer.py`: the same request (model, temperature, JSON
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

import json
import logging
import math
import re
from collections.abc import Callable, Sequence
from typing import Final

import requests

from ..config import GeminiConfig
from ..ingest.sanitize import FINDINGS_MAX, SUMMARY_MAX, AlertGroup, clean_text
from ..logging_setup import RedactSecrets
from ..secret import Secret
from ..storage.contract import OVERALL_RISKS, SEVERITIES, AnalysisMode, OverallRisk
from .backend import AnalysisResult, BackendFailure, BatchContext
from .blocked import blocked_finding
from .http import HttpResponse, PostFunction, ResponseTooLarge, default_post, make_post
from .prompt import (
    SYSTEM_INSTRUCTION,
    build_prompt,
    new_nonce,
    validate_result,
    with_omission_note,
)

log = logging.getLogger(__name__)

API_BASE: Final = "https://generativelanguage.googleapis.com/v1beta/models"
REQUEST_TIMEOUT: Final = 90.0  # seconds; STALE_ANALYZING_SECONDS must stay well above it
RETRY_AFTER_MAX: Final = 86400.0
# Without a Retry-After header: a daily quota waits an hour, a per-minute limit 65 s.
DAILY_QUOTA_WAIT: Final = 3600.0
MINUTE_QUOTA_WAIT: Final = 65.0
_DAILY_QUOTA_WORDS: Final = ("quota", "day", "exhausted")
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


def quota_failure(resp: HttpResponse, scrub: Callable[[str], str]) -> BackendFailure:
    """A 429 as a `quota` failure: the wait is `Retry-After`, else a day's or a minute's worth."""
    retry_after = retry_after_seconds(resp)
    message = quota_message(resp, scrub)
    if retry_after <= 0:
        lowered = message.lower()
        daily = any(word in lowered for word in _DAILY_QUOTA_WORDS)
        retry_after = DAILY_QUOTA_WAIT if daily else MINUTE_QUOTA_WAIT
    return BackendFailure("quota", message, retry_after)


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
    """The provider blocked this request (`code` is the reason it named)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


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
        uncovered_high_level=sum(p.uncovered_high_level for p in parts),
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
        return self._analyse_part(list(groups))

    def _analyse_part(self, groups: list[AlertGroup]) -> AnalysisResult:
        """The result for `groups`; a blocked request is split in halves.

        A block usually comes from one group (an exploit string, a name list). Halving
        finds it in about 2 log2(n) extra requests and keeps the other groups analysed;
        the blocked group itself becomes a placeholder finding, never a dropped batch.
        Any other failure of a part fails the batch as a whole, as before.
        """
        try:
            return self._request(groups)
        except _Refused as refused:
            if len(groups) == 1:
                log.warning("Gemini: a single alert group was blocked (%s)", refused.code)
                return self._placeholder_result(groups[0], refused.code)
            middle = len(groups) // 2
            log.warning(
                "Gemini: %s; analysing the %d groups in two parts", refused.message, len(groups)
            )
            return merge_results(
                [self._analyse_part(groups[:middle]), self._analyse_part(groups[middle:])]
            )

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
            summary=with_omission_note(answer.summary, answer.uncovered_high_level),
            overall_risk=answer.overall_risk,
            findings=answer.findings,
            mode="llm",
            suspicious_downgrades=answer.suspicious_downgrades,
            uncovered_high_level=len(answer.uncovered_high_level),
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
