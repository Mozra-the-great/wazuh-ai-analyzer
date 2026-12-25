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
- The severity calibration looks at every agent in the alert groups of a finding, not only at
  the ones the finding names. Before, a replaced system program or a change of `/etc/shadow` on
  an agent that the model left out, or that was beyond the 20 agents a group names, was ignored
  and the finding was lowered. In LLM mode the same holds for a suspicious file change under a
  rule the finding leaves out. Alert groups have a new field `agents_more` (only when agents are
  missing in the list), and the description of a finding in decision mode counts them (#172).
- In LLM mode the caps for vulnerabilities, package states, failed logins and block records notice
  when a finding leaves out the rule of a more severe alert of the same agent, or names an agent
  that has no alert under its rules. Before, such a finding could be lowered to `medium`, `low` or
  `info`. One finding per rule is rated as before (#175, see `docs/calibration.md`).
- When a finding keeps its rating only because of an agent or a rule it does not name, its
  description says which one, with the file, CVE or package (#174).
- The line below the product name on the login page and in the dashboard header is gone; the
  heading stands alone. The demo data of the UI tests uses neutral names.
- The dashboard is built with kern 0.19.0 (was 0.14.0). No visible change; the hash of the
  theme script in the Content-Security-Policy stays the same. The dashboard page loads about
  8.5 kB more (gzip), because kern's `ThemeToggle` now carries its optional season button,
  which the dashboard does not use.
