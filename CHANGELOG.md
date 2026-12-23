# Changelog

Release notes of every version are on the
[release page](https://github.com/Mozra-the-great/wazuh-ai-analyzer/releases). This file
collects what is merged but not released yet, so the next release notes can be written from it.

## Unreleased

### Before you upgrade

- **The legacy single-file service is gone.** `analyzer.py`, `static/index.html`, the
  root `install.sh`, `scripts/release.sh` and `checksums.sha256` were removed after the
  cutover (#91). The last tag that contains them is `v2.2.0`; its raw files stay
  downloadable from that tag. Installations that are still pinned to an older commit or
  tag and run `analyzer.py` keep working as they are, but get no fixes any more. Upgrade
  them with the release tarball (`INSTALL.md`, section "Upgrade"); the existing
  `/etc/wazuh-ai-analyzer.env` keeps working.
- **Rollback to `analyzer.py` is no longer tested.** Until 2.2.0 a test suite ran the old
  service on a migrated database. The database schema is still version 4, which the old
  service ignored, but for a database migrated by a later release restore the backup
  taken before the upgrade instead (`INSTALL.md`, section "Roll back").

### Changed

- `deploy/unprivileged-lxc.conf` switches off only the four options that an unprivileged
  container without nesting refuses; `PrivateDevices`, `ProtectKernelLogs`,
  `ProtectKernelModules` and `ProtectClock` stay on (exposure 1.8 instead of 2.6). A container
  with nesting runs the full unit. An upgrade keeps an installed drop-in: pass
  `--unprivileged-lxc` again to get the new one (#90).
- `DECISION_THRESHOLDS` defaults to `critical=0.3,high=0.5,medium=0.7,low=0.8,info=never`
  (medium and low were 0.6 and 0.7), from the evaluation report in
  `docs/evaluation/2026-12-02.md` (#140). An explicit setting is unaffected.
- A 429 is classified by its `google.rpc.QuotaFailure` / `RetryInfo` details before its
  wording: a per-day limit waits at least an hour, a per-minute limit its `retryDelay` (#154).
- A 429 text is logged and stored on one line and capped at 300 characters (the full text
  still decides the wait).
- The compatibility guarantees that the differential tests against `analyzer.py` used to
  check are now pinned as recorded values: the legacy database schema, the
  `watermark.json` layout and the JSON keys of `/api/stats`, `/api/findings` and
  `/api/batches` (`tests/v2/contract/`).
- Tests pin the handling of server errors (5xx, 408, 425) in both modes for every
  plausible body shape (#82).
