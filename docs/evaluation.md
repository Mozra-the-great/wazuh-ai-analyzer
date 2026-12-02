# Evaluating `decision` against `llm` (#89)

`scripts/evaluate.py` produces the numbers that decide whether `decision` mode becomes the default:
agreement with the LLM mode, precision and recall per severity, a threshold sweep, tokens, cost per day
and latency. It runs on a workstation, on a **read-only copy** of an `analyses.db` of an installation
that ran `llm` mode. Alert data leaves the machine only towards the Gemini API (the two modes under
test) and towards the judge (below). Commit the aggregated report only, never a group.

The API key is read like the service reads it (`GEMINI_API_KEY`, `GEMINI_API_KEY_FILE` or the systemd
credential) and is never a command line argument or part of any output.

## Steps

```sh
# 1. a stratified sample of 150 groups to label (LLM severity and Wazuh level; high/critical oversampled)
python scripts/evaluate.py sample --db analyses.db --sample 150 --out eval/

# 2. the labels, by an independent judge (see "Judge")
#    -> eval/labels.csv with label_relevant, label_severity and label_reason filled in

# 3. answers of the decision API for all groups (the sample first); cached, so it resumes after a stop
GEMINI_API_KEY_FILE=/path/to/keyfile python scripts/evaluate.py run --db analyses.db --out eval/
#    optional: the LLM mode per group as well (one request per group; uses the quota of the key)
GEMINI_API_KEY_FILE=... python scripts/evaluate.py run --db analyses.db --out eval/ --rerun-llm

# 4. the report
python scripts/evaluate.py report --db analyses.db --labels eval/labels.csv --out eval/ \
    [--thresholds high=0.45,medium=0.6] [--llm-price-in 0.10 --llm-price-out 0.40]
```

`run` paces itself at `--rpm` (default 120, the free tier allows 200), stops on a quota or
configuration failure and after five failures in a row, and continues where it stopped the next time
(`eval/cache/`). The cache name holds the model and the version of the decision definitions, so changed
definitions start a new cache.

## Judge

The labels come from an independent LLM judge (a Claude agent), not from either mode under test. It
gets `eval/labels.csv` (the cleaned group in `group_json`) and `eval/rubric.md` (the same criteria the
decision questions use) and nothing else: no answer of either mode, not `sample-meta.json`, not the
report. It sets `label_relevant` to `true` or `false`, `label_severity` to one of
`critical, high, medium, low, info` for a relevant group (empty otherwise) and a short
`label_reason`. Precision and recall are therefore measured against this judge, **not against human
ground truth**, and on a stratified sample, not on the population.

## What the report says

* **Agreement** on every group with a decision answer: confusion matrix (rows LLM, columns decision,
  `none` = no finding), same severity, same finding or not. The LLM severity is the one stored in the
  database (production, batches of several groups) unless `--rerun-llm` was used.
* **Precision, recall, F1** per severity against the judge, one class against the rest, plus
  `high+critical` together.
* **Default mode** (rule D7 of #81): `decision` becomes the default when, on `high+critical`, its
  recall and its precision are both at least those of the LLM mode.
* **Threshold sweep**: one global threshold on the `relevant` probability from 0.1 to 0.9, with the
  severity as the model chose it (no calibration), against the judge.
* **Cost and latency**: input tokens per group from the real calls, the real daily volume of groups from
  the database, the decision price (0.10 USD per million input tokens) and, with prices given, the LLM
  mode; latency p50 and p95 (client side).
* `already_blocked` on SSH-related groups the LLM mode rated high or critical (for #80).

The decision severity is the one the service would store: the thresholds first (`--thresholds`, default
the shipped ones), then the calibration of `analysis/calibration.py` on the group alone
(`--no-calibration` turns it off). The calibration of earlier batches (package activity of the last
day) is not available outside the database, so the report is a little stricter on the decision side
than production.

## Reports

* [2026-12-02](evaluation/2026-12-02.md): first run on a production database (150 labelled groups, 2,150 decision
  answers). Rule D7 not met, `llm` stays the default; `DECISION_THRESHOLDS` default changed to
  `medium=0.7,low=0.8`.
