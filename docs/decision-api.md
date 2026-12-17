# Gemini Decision 1 (`decision` mode)

`ANALYSIS_MODE=decision` analyses every alert group with Google's Gemini Decision 1
(`gemini-decision-1`) through the Decisions API. The model returns calibrated
probabilities and no text, so titles, descriptions and recommendations are built from
facts and from the versioned definitions (#88). This page records what is verified about
the API, how the analyzer uses it, and what is still open.

## Verified facts

Read on 2026-11-26 from the official pages (Gemini Developer API only, not Vertex):

- Decisions API guide: <https://aistudio.google.com/docs/decisions-api>
- Model page: <https://aistudio.google.com/docs/models/gemini-decision-1>
- Rate limits: <https://aistudio.google.com/docs/rate-limits>
- Pricing and the launch post are listed in the plan comment of #81.
- Python SDK walk-through (not used here): <https://codelabs.developers.google.com/getting-started-with-gemini-decisions-api>

| Topic | Fact |
| --- | --- |
| Endpoint | `POST https://generativelanguage.googleapis.com/v1beta/decisions`, header `x-goog-api-key`, JSON body. Only `v1beta` is documented. |
| Request | `model`, `input` (string, one content block or a list of blocks), `questions` (1 to 1000 entries, keys `[A-Za-z0-9_-]{1,64}`). |
| Question | `type` (`noul` yes/no, `choice`, `score`), `instructions` (text), `criteria` (`noul`: optional `true_description` / `false_description`; `choice`: option key to description, 2 to 255 options; `score`: ordered list of 2 to 255 levels). |
| Response | `answers.<key>`: `noul` is a probability in 0.01 to 0.99; `choice` has `choice`, `probabilities` (sum 1); `score` has `score`, `legend`, `probabilities`; every answer has `confidence`. `usage` counts input tokens only (output is always 0). |
| Confidence | "Estimated probability that the top answer is right". For a yes/no question it is `max(noul, 1 - noul)`, so only the `choice` confidence carries extra information. |
| Calibration | A vendor claim. No method or accuracy figure is published; the docs tell users to set thresholds from their own labelled traffic (#89 does that). |
| Limits | 262,144 input tokens per request (input plus all questions), JSON nesting depth 100, no output tokens. No caching, no Batch API. |
| Free tier | 200 RPM, 50,000 TPM, 10,000 RPD (limits are per project, TPM counts input tokens, RPD resets at midnight Pacific). Tier 1: 1,500 / 1,000,000 / 50,000. |
| Price | Free tier: no charge. Paid: $0.10 per 1M input tokens, output not billed. |
| Safety blocks | HTTP 400 `{"error": {"code": "<reason>", "message": "..."}}`, `code` one of `safety`, `prohibited_content`, `blocklist`, `image_safety`, `content_blocked`, and no `answers`. |
| Limit violations and key errors | HTTP 400 with a message that names the rule. No `code` value is documented; a request without questions answered `code: "invalid_request"` (observed, see below). |

### Not documented (do not rely on it)

- The body, `Retry-After` header and per-minute versus per-day wording of an HTTP 429.
  The rate-limit page only describes `429 RESOURCE_EXHAUSTED` for spend limits.
- The shape of 5xx answers.
- The release stage (preview or stable) and any deprecation date. The model id therefore
  comes from `DECISION_MODEL` and is never hard-coded in a request path; `llm` mode stays
  the documented fallback.
- Data retention for this API. Check the terms of your provider for the key you configure.

The analyzer treats everything undocumented defensively: a 429 uses `Retry-After` when
present and otherwise the same waits as `llm` mode. Those read the body's `error.details`
first: a `google.rpc.QuotaFailure` whose `quotaId` names a per-day limit waits at least an
hour, one that names a per-minute limit waits the `google.rpc.RetryInfo` `retryDelay`
(at least 1 second, at most a day) or 65 seconds. Without usable details the text decides:
explicit per-minute wording waits like a per-minute limit, any other mention of a daily
or quota limit waits an hour, anything else 65 seconds. The text is logged and stored on one
line and capped at 300 characters, after it has decided the wait. A 5xx (and a 408 or 425) is
`transient` whatever its body says, also a body that mentions a quota: only a 429 closes the
quota gate. Its text is scrubbed, then cut to 200 characters, and a numeric `Retry-After` is
honoured up to a day. A 400 that mentions the API key or a failed precondition is `config`;
any other 400 is `permanent`. Both modes share this classification; the tests pin it for
every plausible body shape (`google.rpc` error JSON, a proxy's HTML page, an empty body:
`tests/v2/unit/test_upstream_errors.py`, the 429 cases in `tests/v2/quota_support.py`).
`python -m wazuh_ai_analyzer probe-decision` records the real answers (below).

## How a batch is analysed

- One request per alert group: the cleaned group is the shared `input`, a JSON document
  `{"kind": "wazuh_alert_group", "untrusted_log_data": {...}}`. Log text can only be a
  JSON string value. Every instruction lives in `questions[*].instructions`, and the
  `INFRA_CONTEXT` of the operator is appended to the questions marked `infra_context`.
- The questions are in `wazuh_ai_analyzer/analysis/decisions/v1.json`: `relevant`
  (yes/no), `severity` (choice: `info`, `low`, `medium`, `high`, `critical`, each with a
  written definition), and the rubric items `known_benign`, `already_blocked`,
  `needs_action_now` (yes/no). The file is validated at startup; a broken file stops the
  start with exit code 78.
- `decision_version` is `<version>-<12 hex digits of the SHA-256 of the file's canonical JSON>`
  (for example `1-3f9a0c1d2b4e`). It is stored in `batches.decision_version`, and changing
  any definition changes it even if `version` is not bumped.
- A group becomes a finding when `relevant >= DECISION_THRESHOLDS[severity]` (defaults:
  critical 0.3, high 0.5, medium 0.7, low 0.8, info never). Otherwise it is counted in
  the batch summary only.
- `findings.confidence` is the confidence of the `severity` answer. `findings.decision` holds
  the validated answers and the thresholds used. `batches.mode` is `decision`.
- The title is the Wazuh rule description plus ` (N×)` for more than one alert; the
  description lists the facts (rule, level, agents, sample time span, sample addresses and
  users) and the rubric answers in words; the recommendation is the first of
  `needs_action_now`, `already_blocked`, `known_benign` that is likely (probability of at
  least `rubric_true_at`, 0.5), else the default. `already_blocked` and `known_benign` do
  not change the severity in v1.
- Safety guard: a group with Wazuh level 12 or higher that ends with no finding, or with
  `info` or `low`, is counted in `suspicious_downgrades` and named in the batch summary.
  It is never silently changed.
- A safety block (HTTP 400 with a safety `code`) is not an error of the batch. The group
  becomes a placeholder finding "Nicht analysierbar (vom Anbieter blockiert)" rated by its
  Wazuh level (0-3 info, 4-6 low, 7-11 medium, 12-14 high, 15 critical), counted in the new
  runtime counter `safety_blocked`.
- The batch is the retry unit. The answers of the groups that are done are kept in
  `batches.decision_partial` (schema v3), so a retry after a 429 or an outage asks only for
  the missing groups. The column is cleared when the batch is done, is never returned by the
  web API, and is ignored by the previous release.
- The key goes only into the `x-goog-api-key` header; redirects are not followed; error
  texts and log lines are scrubbed before they are cut.

## The real call (probe)

Not part of CI. With the key in a file (mode 0600/0400, owned by the service user):

```sh
GEMINI_API_KEY_FILE=/path/to/key python -m wazuh_ai_analyzer probe-decision
GEMINI_API_KEY_FILE=/path/to/key python -m wazuh_ai_analyzer probe-decision --invalid
```

The first command sends one made-up alert group (documentation address, no production
data) and prints the HTTP status, the `Retry-After` and `Content-Type` headers, the
scrubbed response body, the latency, and what the analyzer makes of it (the finding, or the
failure kind and the `last_error` text). The second sends a request without questions that
the API must refuse, to record the body of a 400. On a service host the systemd credential
`gemini` is read as usual. The key is never printed and never taken from the command line.

On a service host, run it as a transient unit with the environment of the instance (the
package lives in the release directory, so `WorkingDirectory=` is needed, #106):

```sh
sudo systemd-run --quiet --pipe --wait --collect \
  -p User=wazuh-ai-analyzer-shadow \
  -p WorkingDirectory=/opt/wazuh-ai-analyzer/current-shadow \
  -p Environment=PYTHONDONTWRITEBYTECODE=1 \
  -p LoadCredential=gemini:/etc/wazuh-ai-analyzer/gemini-shadow \
  -p EnvironmentFile=/etc/wazuh-ai-analyzer-shadow.env \
  /opt/wazuh-ai-analyzer/current-shadow/venv/bin/python -m wazuh_ai_analyzer probe-decision
```

### Results of the first real calls (2026-11-26)

Release `2.0.0-rc.1`, shadow instance on a Debian 12 Wazuh manager
(free tier of the same Gemini project that serves `llm` mode), model `gemini-decision-1`,
the five questions of `decisions/v1.json` (`decision_version` `1-fbd930b4635b`).

| Call | Result |
| --- | --- |
| `probe-decision`, 21 calls in a row | 21 × HTTP 200, `content-type: application/json`, no `Retry-After`. The first call was checked in full: all five answers present, the analyzer accepted them. |
| Latency (client side, request to parsed answer, n = 21) | p50 411 ms, p95 702 ms, min 270 ms, max 1395 ms |
| Usage of the probe group (1 group, 1 sample, 5 questions) | `total_input_tokens` 1130, `total_output_tokens` 0, one modality entry `text` |
| `probe-decision --invalid` (no questions) | HTTP 400 in 112 ms, `content-type: application/json; charset=UTF-8`, body `{"error":{"message":"Request must contain at least one question.","code":"invalid_request"}}`; classified `permanent` |
| Shadow service | first batch (4 alerts, history) analysed; the production `llm` service kept running on the same key |

The answer of the probe group: `relevant` 0.17, `severity` `low` (confidence 0.60; medium
0.32, high 0.04, info 0.03, critical 0.01), `needs_action_now` 0.13, `already_blocked` 0.04,
`known_benign` 0.21, so no finding (below the `low` threshold 0.7). The response carries an
extra field that the guide does not list: `usage.input_tokens_by_modality`. The analyzer
accepted the answer with it.

Volume from the production database (live batches 2026-11-19 to 2026-11-25): 97 to 167 batches
a day (about 122 on average), 1.85 alert groups per batch on average (p95 4, max 6), so about
230 Decision requests a day plus history batches. At the probe's 1130 input tokens per group
that is roughly 0.26 M input tokens a day: far below the free tier (10,000 RPD, 50,000 TPM), and
about $0.03 a day at the paid price. Groups with more samples cost more tokens, so this is a
lower bound; the shadow run (#81) gives the real request count.

Still open: no HTTP 429 and no 5xx of the Decisions API was seen, so their bodies and a
`Retry-After` remain unverified against the real API (provoking a 429 would mean exceeding
200 RPM on the shared project, which was not done). The analyzer does not depend on them:
the classification above is defensive and covered by tests for both modes. The calibration of the thresholds stays with #89.

## Safety blocks in `llm` mode (#97)

Security logs look harmful (exploit strings, abusive user names), so `llm` mode sends
`safetySettings` with the threshold `BLOCK_NONE` for the four adjustable categories
(harassment, hate speech, sexually explicit, dangerous content) and caps the answer with
`maxOutputTokens` (16384). What the provider still refuses (prohibited content, blocklists,
personal data) is recognised (`promptFeedback.blockReason`, or a candidate without parts
whose `finishReason` is `SAFETY`, `PROHIBITED_CONTENT`, `BLOCKLIST`, `SPII`, `IMAGE_SAFETY`
or `RECITATION`) and handled like in `decision` mode: the batch is split in halves
(recursively), the halves are analysed on their own and merged, and a single group that is
still blocked becomes a placeholder finding rated by its Wazuh level
(`Nicht analysierbar (vom Anbieter blockiert): ...`) and counted in `runtime.safety_blocked`.
Nothing is dropped.

The search is bounded. One batch of n groups may send at most `2 * ceil(log2 n) + 1` requests,
which is enough to find one blocked group (3 requests for 2 groups, 7 for 5 to 8, 13 for 33 to
64) but not a burst of 2n - 1 requests when many groups are blocked. Consecutive requests of a
batch are one second apart. When the limit is reached, the parts that are still unresolved become
placeholder findings as well (`Nicht analysiert (Anfragelimit nach Blockade): ...`, rated by the
Wazuh level, also counted in `runtime.safety_blocked`).

Any other failure of one part (a 429, an outage) fails the whole batch as before and the batch is
retried as a whole. What was paid for is not lost: the answers and refusals of the parts are kept in
memory (at most 256 parts, dropped when the batch succeeds, lost at a restart), so the retry
requests only the parts that are still open.

An answer that hit `maxOutputTokens` (`finishReason=MAX_TOKENS`) for a batch of several groups is
split in halves in the same way (within the same limit); it is not counted as blocked. For a single
group it stays a `bad_response` with the text
`Gemini: Antwort abgeschnitten (finishReason=MAX_TOKENS)`.

## Rules the `llm` answer leaves out (#97)

The model can leave a rule of Wazuh level 12 or higher out of its answer entirely: no finding
names it, so neither the severity check nor any counter sees it. `llm` mode now lists the rule ids
of such groups (a finding that names a rule covers it, whatever its severity: a too low rating is
`suspicious_downgrades`). They are counted in `runtime.uncovered_high_level`, logged as a warning
and named in the batch summary (`Achtung: Wazuh-Level 12 oder höher, aber vom Modell nicht bewertet
(kein Finding nennt sie): Regel ...`). No finding is invented: a synthetic finding would change the
finding counters that external alerting reads. A finding that lists no `rule_ids` covers nothing, so
the note can appear for a rule the model did describe in prose; the log line and the counter are
for a human to look at the batch.

## Notes for operators and rollback

- Findings beyond `FINDINGS_MAX` (50) in one batch are counted in the summary; a group with
  Wazuh level 12 or higher that is cut is also counted in `suspicious_downgrades`. A group
  below the thresholds despite Wazuh level 7 or higher is named in the summary.
- A non-safety HTTP 400 for one group fails the whole batch as `permanent` (counted in
  `dropped_permanent`, with the usual streak guard that turns three in a row into `config`).
  This is deliberate: a request that the API refuses systematically must show up in the
  error-rate monitoring of the operator instead of filling the dashboard with placeholders.
- After a rollback to the former `analyzer.py`, its `SELECT b.*` on `/api/batches` also returns the
  scratch column `decision_partial` (validated probabilities only, `NULL` once a batch is
  done or failed).
