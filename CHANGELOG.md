# Changelog

Release notes of every version are on the
[release page](https://github.com/Mozra-the-great/wazuh-ai-analyzer/releases). This file
collects what is merged but not released yet, so the next release notes can be written from it.

## Unreleased

### Changed

- File-integrity alerts that prove unchanged content (only `mtime` or `inode` differ, SHA-256
  present and equal) are rated at most like their Wazuh rule level, also on sensitive paths.
  Before, a file rewritten with the same content could stay `critical` (#170, see
  `docs/calibration.md`).
- The line below the product name on the login page and in the dashboard header is gone; the
  heading stands alone. The demo data of the UI tests uses neutral names.
- The dashboard is built with kern 0.19.0 (was 0.14.0). No visible change; the hash of the
  theme script in the Content-Security-Policy stays the same. The dashboard page loads about
  8.5 kB more (gzip), because kern's `ThemeToggle` now carries its optional season button,
  which the dashboard does not use.
