# wazuh-ai-analyzer

## Type
Python service: reads Wazuh `alerts.json`, batches alerts, has Gemini analyse them,
stores the result in SQLite and serves a login-protected dashboard.

## Where changes land
Analyzer changes are made and tracked **in this repo** (issues/PRs here).
Deployments install a release tarball of this repo and carry no analyzer code of
their own. A change to the service reaches a deployment only with a new release.
CI-only changes (workflows, lint config, tests) need no release.

## Stack
Package `wazuh_ai_analyzer/` (the rewrite of epic #81): Python >= 3.11, Flask behind
waitress, requests, SQLite (WAL), dashboard in `ui/` (Svelte 5 + kern), installed from the
release tarball as a sandboxed systemd service. Code, tests and docs are English, typed
(`mypy --strict`) and linted with the stricter `wazuh_ai_analyzer/ruff.toml`. The README is
German; keep it that way. The legacy single-file service (`analyzer.py`, root `install.sh`,
`checksums.sha256`, `scripts/release.sh`, `static/`) was removed after v2.2.0 (#91); the
tag `v2.2.0` is the last one that has it.

## Structure
```
wazuh_ai_analyzer/   the service: config.py, secret.py, permissions.py, logging_setup.py,
                     storage/ (db, schema = versioned additive migrations, repo, retention,
                     contract = frozen read interface); ingest/ (live tail, backlog,
                     watermark.json in the frozen legacy layout, sanitize = the only gate for alert
                     fields); analysis/ (AnalysisBackend protocol, prompt + answer validation,
                     llm = Gemini over plain REST, decision = Gemini Decision 1 with the
                     versioned definitions in decisions/v1.json, text_templates, probe);
                     pipeline/ (retry queue, quota/upstream gates,
                     workers); metrics/runtime.py (the `runtime` block of /api/stats);
                     service.py (startup order, supervision, clean stop); instance_lock.py
                     (flock on data_dir/.lock, one service per data dir); web/ (waitress + Flask:
                     auth, server-side sessions, CSRF, CSP, JSON API, static files; web/ui/ holds the
                     generated dashboard build, git-ignored, see docs/web.md). `python -m wazuh_ai_analyzer check-config|migrate|run`
docs/configuration.md  every environment variable, defaults, valid ranges
docs/decision-api.md   Gemini Decision 1: verified API facts, mapping to findings, probe command
docs/web.md          web layer: auth, sessions, CSRF, headers, API, rules for the UI (P5)
pyproject.toml       project metadata, pytest and mypy configuration (no build backend)
ui/                  the dashboard: Vite + Svelte 5 + kern (source, lockfile, Vitest, Playwright e2e
                     with ui/e2e/server.py); `npm run build` writes wazuh_ai_analyzer/web/ui/ (git-ignored)
deploy/              release tarball files of the rewrite: hardened systemd unit (LoadCredential, /var/ossec hidden except the
                     alert dir), unprivileged-LXC and no-ossec-mask drop-ins, settings example, install.sh (tarball
                     installer: releases/<version> + current symlink, ACL access to the alerts, `--instance` for a shadow run)
scripts/evaluate.py  decision vs llm evaluation (sample, run, report; docs/evaluation.md)
scripts/build_release.py  reproducible release tarball (stdlib only); docs/release.md = build, release and sandbox
                     notes, docs/install.md = install/upgrade notes (shipped in the tarball as INSTALL.md)
requirements.in/.txt direct deps / fully hash-pinned lock (pip-compile --generate-hashes)
requirements-lint.*  ruff, mypy, pip-audit for the CI jobs (same scheme)
requirements-test.*  pytest for the CI test jobs (same scheme)
ruff.toml            pinned base lint rule set; wazuh_ai_analyzer/ruff.toml extends it
CHANGELOG.md         unreleased changes, the source of the next release notes
tests/v2/            tests: unit/, contract/ (frozen DB interface, exporter SQL, legacy schema,
                     watermark.json layout and API keys recorded from the removed analyzer.py)
.github/workflows/   tests (pytest 3.11/3.12, mypy, lint), ui (dashboard build +
                     Playwright under the real CSP), release (tarball built twice + systemd sandbox test on the runner;
                     publishes on `v*` tags only), dependency-audit, workflow-lint, secret-scan, claude (@claude), claude-code-review
```

## Commands
```sh
pip install --require-hashes -r requirements.txt -r requirements-test.txt
python -m pytest -q                      # tests (no network, no real Gemini key)
pip install --require-hashes -r requirements-lint.txt && ruff check . && mypy
pip-audit --require-hashes --disable-pip -r requirements.txt
(cd ui && npm ci && npm run lint && npm run check && npm test && npm run build)   # dashboard
(cd ui && E2E_PYTHON=python npm run e2e)  # needs the build, the backend requirements, `npx playwright install chromium`
shellcheck deploy/install.sh
(cd ui && npm ci && npm run build) && python scripts/build_release.py --output dist   # release tarball
```
Bump a dependency: change the pin in the `.in` file, then run the `pip-compile`
command from its header with **Python 3.12** and keep the file header intact (Dependabot
reads the Python version and the options from it). Compile on Linux: on Windows pip-compile
adds `colorama`, which has to be removed by hand. `requirements-test.in` lists
`exceptiongroup` and `tomli` explicitly because the former 3.10 job needed them (they can go at the next recompile) and pip-compile on
3.12 would drop them.

## Rules that are easy to break
- Required check names (ruleset "Schütz mein Baum", active since 2026-10-21): `pytest (3.11)`,
  `pytest (3.12)`, `lint`, `CodeQL` (GitHub default setup), `workflow-lint`, `gitleaks`.
  Do not rename the jobs and do not add a `paths:` filter to workflows that provide them.
  `pytest (3.10)` was replaced by `pytest (3.11)` on 2026-11-26 (Python 3.10 dropped).
  A new check becomes required only after it has been green on `main`.
  `claude-review` is not required yet; add it once `CLAUDE_CODE_OAUTH_TOKEN` is set.
- **The database schema is a public read interface** (an external metrics exporter reads
  `batches`, `findings`, `sqlite_sequence` and the German `last_error` prefixes). Only
  additive changes, and every change goes through `storage/contract.py` and
  `tests/v2/contract/`. Final `last_error` texts are built only by the `contract.error_*`
  helpers and are pinned word for word in `tests/v2/contract/test_exporter_queries.py`.
- **`watermark.json` keeps the layout of the removed `analyzer.py`** (upgrades from old
  installations, rollback to `v2.2.0` or older): keep its keys, their order and the
  first-line digest (`ingest/archives.line_digest`) unchanged;
  `tests/v2/contract/test_watermark_layout.py` pins them.
- The Gemini API key lives in the systemd credential file (or the service environment)
  only. Never print the environment, never commit `.env*`, never put real keys in tests (`conftest.py` uses a
  dummy).
- Workflows: actions pinned by full SHA with a `# vX.Y.Z` comment, minimal
  `permissions`, no `${{ github.event.* }}` inside `run:` (pass it via `env:`). Validate
  with `actionlint` and `zizmor` before pushing. The Claude workflows skip green
  while `CLAUDE_CODE_OAUTH_TOKEN` is not set.

---

## Working rules

These rules apply regardless of what's above. They mirror the operator's global
Claude Code configuration so this repo behaves consistently even if opened on a
different machine or by a collaborator.

### Language
- Chat responses: German
- Everything that goes into the repo (commit messages, branch names, PR
  descriptions, CHANGELOG): English. Existing German docs and comments in this repo
  stay German.

### Approach
Understand the task fully, think through edge cases and blast radius, then implement it
completely. No placeholders, no `TODO` without a resolution. Ask once if something
fundamental is unclear.

### Git workflow
- Never commit directly to `main` - always a feature branch (`feat/...`, `fix/...`, `ci/...`)
- Conventional Commits: `feat:`, `fix:`, `chore:`, `docs:`, `refactor:`, `test:`
- Before every push: check `git status` and `git diff --staged`
- No `git push --force` on main

### Security
- `.env`, `.env.*`, `*.pem`, `*.key`, `*.secret` - never read, log, or commit
- No credentials/tokens/passwords in code
