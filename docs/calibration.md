# Severity calibration

The model (LLM mode) or the thresholds (decision mode) rate what an alert *says*.
They cannot see what it is *about*: a scheduled file-integrity change after a package
upgrade looks like tampering, a vulnerability alert for a package that was just updated
looks like a live CVE, a dpkg state in the middle of an upgrade looks like a broken
package. `analysis/calibration.py` checks every finding of every backend against facts
of the batch and of the last day, and only ever **lowers** a severity.

Rules that hold for every check:

* Nothing is dropped. A downgraded finding keeps its place, its title and its
  rule ids. The reason is appended to the description (`Automatische
  Plausibilitätsprüfung: ...`), the check that settles the question is put in front of
  the recommendation, and in decision mode the change is recorded in
  `findings.decision["calibration"]` (`rule`, `from`, `to`).
* Evidence of tampering switches a check off. Missing data does as well: a group
  without facts is never downgraded, and a group whose facts were cut off counts as
  unknown wherever the cut-off part could matter (see "Facts").
* A finding is judged by **all** facts of its groups, also those of agents it does not name.
  `affected_agents` cannot rule an agent out: a language model may leave one out, and a group
  names at most 20 (`agents_more` counts the others, only when there are any). A change on such
  an agent keeps the rating unless the same check would lower it as well. The other way round,
  facts of other agents are no evidence for a named one: when one of the named agents has no
  fact in these groups, the facts lower nothing (the severity of a vulnerability rule still
  caps the finding).
* When only something the finding does not name keeps the rating up, one sentence in the
  description says what (#174): the agent, the rule and, if there is one, the file, CVE or
  package. The checks are run again for the named agents and rules alone; if the rating were
  lower then, the unnamed ones are added one by one until one of them explains the rating. When
  none does because the lists are cut off, the sentence gives the number of agents and facts that
  are not shown. It names one reason and says "unter anderem" when it found more; without a
  result, or after 300 tries, it says that the reason was not determined. There is no sentence
  when a named agent keeps the rating under a named rule, when the finding names no agent, or
  when it mixes kinds of rules (file changes and CVEs, for example), because no check applies to
  it then. A solved CVE is never given as the reason. The sentence never changes the severity.
  Text from alerts in it is cleaned, shortened (agent and rule 80, others 120 characters) and
  freed of quotation marks, backticks and angle brackets.
* A failing check never fails the batch; the pipeline keeps the backend's result and
  logs the error. Every change is logged at INFO (`Calibration: ... (tag)`).
* After a downgrade `overall_risk` may not stay above the most severe finding left, and
  the summary says how many findings were lowered.

## Facts

`ingest/sanitize.group_alerts` adds a `facts` list (at most 60, plus `facts_more` for
the number that did not fit) to the groups of three alert families. Groups of all other
alerts are exactly the groups of the former `analyzer.py` (removed after v2.2.0). Every value is whitelisted or cleaned;
the facts are stored in `batches.raw_groups` and read back through `sanitize_group`.

| kind | source | fields |
|------|--------|--------|
| `fim` | top-level `syscheck` object | `path`, `ev` (added/modified/deleted), `mode`, `chg` (changed attributes), `ind` (indicator, see below), `content` (`unchanged` when proven, see below) |
| `pkg` | alerts of a `dpkg.log` source (status and action lines) | `pkg`, `st` (state or action), `ver`, `ts` |
| `vuln` | `data.vulnerability` of alerts from `vulnerability-detector` | `cve`, `sev`, `status`, `pkg`, `ver`, `cond` |

The dpkg and vulnerability facts are only built from the log source that really writes
them: the same words in any other log are attacker-writable and give no fact.
When a group has more facts than the cap, the ones that speak against a downgrade are
kept first, also while the alerts are being grouped: file changes with an indicator
(those with unchanged content after the real ones), the
most severe CVEs, unfinished package states. An indicator or a critical CVE can
therefore never be pushed out by ordinary facts that came earlier. Among equally important
facts every agent gets one before any agent gets a second, so an update of up to 60 agents
stays visible for each of them. With `BATCH_MAX` far above its default of 25, an ordinary
update of more than 60 agents in one batch keeps its rating, also `critical`. `facts_more` counts
what was left out and the file-integrity alerts without a path, and a group with `facts_more` is treated as incomplete where the
missing part matters: no CVE severity from the facts (the rule decides), no `info` for a
package list, no "no package activity" cap for file changes.

## File integrity (#118)

Applies to a finding whose rules are all syscheck rules with facts. Nothing happens if
any file change has an **indicator** (except a path indicator on a file whose content is
proven to be unchanged, see below): a sensitive path (`authorized_keys`, `sudoers`,
`/etc/ssh`, PAM, `passwd`/`shadow`, cron, systemd units, ...), a path no package installs
to (`/tmp`, `/home`, `/usr/local`, `/opt`, Windows paths), a change of owner, permissions
or attributes, a changed hash without a changed size or mtime, or a modification without
known changed attributes. The same holds if another alert of level 12 or higher exists
for the same agent in the batch, or for an agent that may be among those its group does not
name.

The rating also stays when an agent of the finding's groups has no fact at all (more than 60
agents, or an alert without a path), so nobody can tell what changed there. A finding of a
language model may leave out a rule as well as an agent. In LLM mode the rating therefore
also stays when another rule has a suspicious file change of the same agents: one with an
indicator, or one in a system directory without package activity. A cut-off list of another
rule counts as suspicious unless all agents have package activity. In decision mode every
group is its own finding, so this does not apply.

Without indicator, the least restrictive of the caps of all changes counts:

* package activity on the agent (any dpkg fact in the batch or in a batch of the last
  24 hours): at most `medium`, recommendation starts with `dpkg -V <package>`;
* no package activity, scheduled mode, path outside the system binary directories: at
  most one step above the rule level (level 7 = `medium`, so `high`);
* no package activity in any other case (in particular a program or library in a
  system directory): the rating stays as it is.

### Content unchanged (#170)

A program that rewrites its own file with the same content gives an alert in which only
`mtime` and `inode` differ. When the alert **proves** that, the path is no reason to keep
the rating: such a change is capped at the severity of the rule level (level 7 = `medium`),
also on a sensitive path, outside the package directories and without package activity.
Where the package rule above applies as well, the lower cap counts.

The proof needs all of these; anything missing, malformed or contradictory means "not
proven", and the rules above apply unchanged:

* event `modified` with a known mode;
* `changed_attributes` names `mtime` and/or `inode` and nothing else. Size, hashes, owner,
  permissions, attributes and any unknown name rule it out;
* a well-formed `sha256_after`. Without a SHA-256 the file may not have been hashed at all.
  MD5 and SHA-1 do not count. The hash of empty content does not count either, because the
  Wazuh agent also reports it for files above its size limit and for symbolic links;
* a `..._before` value for each named attribute and for no other one, and no content `diff`;
* the current permissions, owner and group (Windows: `win_perm_after` and the owner). The agent
  can be told not to check them, and then a change of them is not reported.

A file on a sensitive path or outside the package directories stays at least `low`, also for a
rule of level 0 to 3.

In a finding with other changes, unchanged files do not count as an indicator and the others
are rated as if they were alone; the most severe cap of all files counts, and the description
says that such files are included. The property is ignored, and the rules above apply as if it
did not exist, when:

* a list of file changes was cut off, in the finding's groups or in another group that holds
  or may hold the same agent;
* the same agent has a suspicious file change under any other rule in the batch: one with an
  indicator, or one in a system directory without package activity.

Limits:

* A change that was reverted before the scan looks the same. The description says so.
* The Wazuh agent does not compare file capabilities, POSIX ACLs, other extended attributes or
  SELinux labels, so a change of these next to a new `mtime` is not visible here.
* With `prefilter_cmd` the agent hashes the output of that command, not the file. A change
  that the command removes, and that keeps the size, looks unchanged.
* All values come from the agent. Whoever controls it as root can forge them and gets the
  file changes of that agent rated at the rule level, but can also stop the alerts altogether.

Limit of the package rule: the check cannot tell which package owns a file. A trojaned binary replaced
during an unrelated upgrade on the same agent is capped at `medium` and the
recommendation tells the reader to verify it with `dpkg -V` first.

## Rules a finding leaves out (#175)

In LLM mode the model writes `rule_ids` and `affected_agents`, so its text can be about an alert
whose rule it does not name. For the vulnerability, package-state, block-record and failed-login
checks a rule counts as **left out** when it has alerts of the same agents and no other finding
of the result reports it. A finding reports a rule when it names the rule and the agent and is
rated at least as severe as the alert (Wazuh level, or CVE severity). One finding per rule, the
usual answer of a model, is therefore calibrated like before.

* A left-out rule of level 12 or higher keeps the rating. Alerts that only hold file changes,
  package states or CVEs do not count here. For failed logins neither do other failed logins and
  block records, for block records neither do other block records. Give your own rules for serious
  events level 12 or higher: below that, an alert under a left-out rule does not keep a rating.
* For failed logins and block records a suspicious file change (one with an
  indicator, or in a system directory without package activity) or a cut-off list of file changes
  under a left-out rule keeps the rating as well. For vulnerabilities and package states it does
  not: a package update brings both, and every such finding would stay `critical`.
* CVEs under a left-out rule raise the cap of a vulnerability finding to their severity. They
  never lift it further, and "solved" and "feed lag" do not apply then. They only raise a cap that
  the finding's own alerts give: without one, the rating stays.
* A named agent without any alert under the named rules: failed logins and block records keep the
  rating; for vulnerabilities the CVEs of that agent under the other rules count, and the rating
  stays if it has none.

In decision mode a finding is exactly one alert group, so nothing can be left out.

## Vulnerabilities (#119)

Applies to a finding whose rules are all vulnerability rules.

* The finding is capped at the most severe CVE it covers (`sev` of the facts, else the
  rule: 23504 medium, 23505 high, 23506 critical). Only a critical CVE yields `critical`.
* An alert without CVE data next to others that have it counts with the severity of its rule as
  soon as anything else sets a cap.
* All CVEs `Solved`: `info`.
* A CVE with the condition `Package default status` (no fixed version recorded) gets
  a note and the first recommendation "compare the installed version with the
  distribution's security tracker".
* If every such CVE is for a package version the package manager installed in the last
  24 hours: at most `medium` (probable feed lag).

## Transient dpkg states (#120)

Applies to a finding whose groups only hold `half-configured`, `half-installed`,
`unpacked`, `triggers-pending` or `triggers-awaited` facts. If every package has a
final state (`installed`, `not-installed`, `config-files`) at or after the transient one
for the same agent, in the batch or in a batch of the last 24 hours: `info`. Otherwise
the final state is unknown: at most `medium`, recommendation starts with
`dpkg --audit`. A list of packages that was cut off never gives `info`.

## Blocked lines and failed logins (#80)

* **Records of a response.** An alert whose description starts with a block verb
  (`blocked`, `ban`, `banned`, `drop`, `reject`, `deny`, `rate-limit`, `throttle`, with an
  optional tool label such as `Fail2Ban:` or `[crowdsec]`) is the log line of a blocking
  tool, not an event of the attack: `low`. The finding keeps its title and rules. In
  decision mode this is what the `already_blocked` answer asks as well; the description
  check also covers LLM mode and does not depend on the answer.
* **Failed logins alone.** A finding whose rules are all failed-authentication rules
  (sshd 5710/5711/5712/5716/5720/5758/5760/5763, PAM 5503/5551, syslog 2501/2502, 40111,
  Windows 60122/60204, or a description that says so) is `medium` at most, unless the
  batch holds a successful login of an agent of these rules (or of one that may be among the
  agents a group does not name; sshd 5715, PAM 5501, Windows 60106,
  or a description like "Accepted password"). Level 3 rules do not reach the analyzer with
  the default `MIN_LEVEL=5`, so a success is only visible when the operator lowered it
  or a composite rule fired.
* **Merge per agent and rule.** Findings of one result with the same set of agents and
  the same set of rule ids become one finding, rated like the most severe member (after
  the checks above), with the others' titles listed in the description. 35 CVE findings
  of one agent and rule are one finding.

Not done on purpose: suppressing the repeat of a finding across batches (see issue #80);
it trades fewer alerts for a continuing attack that is reported once.

## Prompt

For batches with facts the LLM prompt gets the matching notes after the data block (so
the model rates correctly in the first place). A batch without facts gets the base prompt
(`analysis/prompt.py`), which was taken over word for word from the former `analyzer.py`
(removed after v2.2.0; the comparison test went with it, the prompt is not a frozen interface).

## History

`Repository.recent_fact_batches` reads the `raw_groups` of the last 24 hours that
contain facts (no schema change). Backlog (`history`) batches are checked against their
own alerts only.
