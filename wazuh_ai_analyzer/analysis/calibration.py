"""Deterministic severity calibration of finished findings (#118, #119, #120).

The model (or the decision thresholds) rate what an alert says, but they cannot see
what the alert is *about*: a scheduled file-integrity change after a package upgrade
looks like tampering, a vulnerability alert for a package that was just updated looks
like a live CVE, and a dpkg state in the middle of an upgrade looks like a broken
package. The checks here use the facts that `ingest.sanitize` attaches to the groups
(`ingest/facts.py`) plus the facts of earlier batches, and they only ever *lower* a
severity:

* A downgrade is never silent. The reason is appended to the description, the
  recommendation starts with the check that settles the question, and in decision
  mode the change is recorded in `findings.decision["calibration"]`.
* Nothing is dropped. A finding keeps its place; at worst it ends up as `info`.
* Evidence beats rating: whatever speaks for real tampering (a sensitive path, a
  path no package installs to, changed owner/permissions, a changed hash without a
  changed size or mtime, other high-level alerts of the same agent, a change in a
  system directory without any package activity) switches the downgrade off. The path
  does not count for a file whose content the alert proves to be unchanged (#170).
* Missing data switches it off as well. A group without facts is never downgraded. When
  a group has more facts than fit, the ones that speak against a downgrade (file
  changes with an indicator, the most severe CVEs, unfinished package states) are kept
  first (`sanitize`); checks that would otherwise rely on the missing ones (the CVE
  severity, the end of a package list, "no package activity") treat a cut-off group as
  unknown and leave the rating alone.

The module works on the result of any backend, so the LLM and the decision mode get
the same treatment. It never raises for odd input; the pipeline additionally keeps the
uncalibrated result if a check fails.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, replace
from typing import Final, Protocol, cast

from ..ingest import facts as fx
from ..ingest.sanitize import (
    FIELD_MAX,
    SUMMARY_MAX,
    TEXT_MAX,
    TITLE_MAX,
    AlertFact,
    AlertGroup,
    clean_text,
    sanitize_group,
)
from ..storage.contract import SEVERITIES, OverallRisk, Severity
from ..storage.repo import NewFinding
from .backend import AnalysisResult
from .prompt import SUSPICIOUS_LEVEL

log = logging.getLogger(__name__)

# How far back package activity of earlier batches counts as "nearby" for a change that
# a scheduled scan reports only some time after it happened.
PACKAGE_WINDOW_HOURS: Final = 24.0
HISTORY_BATCHES_MAX: Final = 400
NOTE_TITLE: Final = "Automatische Plausibilitätsprüfung"

_LEVEL_SEVERITY: Final[tuple[tuple[int, Severity], ...]] = (
    (15, "critical"),
    (12, "high"),
    (7, "medium"),
    (4, "low"),
)


class History(Protocol):
    """Where the facts of earlier batches come from (`Repository`)."""

    def recent_fact_batches(self, *, exclude_batch: int, hours: float, limit: int) -> list[str]:
        """The `raw_groups` documents of batches of the last `hours` that hold facts."""
        ...


def rank(severity: str) -> int:
    """0 for critical ... 4 for info: lower is more severe."""
    return SEVERITIES.index(severity)


def severity_for_level(level: int) -> Severity:
    """Wazuh's own level as a severity (0-3 info, 4-6 low, 7-11 medium, 12-14 high, 15 critical)."""
    for minimum, severity in _LEVEL_SEVERITY:
        if level >= minimum:
            return severity
    return "info"


def one_step_above(severity: Severity) -> Severity:
    return cast(Severity, SEVERITIES[max(rank(severity) - 1, 0)])


def lowered(severity: Severity, cap: Severity) -> Severity:
    """`severity`, but no more severe than `cap`."""
    return cap if rank(severity) < rank(cap) else severity


def less_severe(a: Severity, b: Severity) -> Severity:
    return a if rank(a) >= rank(b) else b


def more_severe(a: Severity, b: Severity) -> Severity:
    return a if rank(a) <= rank(b) else b


@dataclass(frozen=True, slots=True)
class Adjustment:
    """What one check wants for a finding.

    `cap` is the most severe rating the finding may keep (None: no change of the
    severity, only the note and the recommendation). `reason` is one German sentence,
    `first_step` the check that has to come first.
    """

    tag: str
    reason: str
    cap: Severity | None = None
    first_step: str = ""


# ── what the checks can see ──────────────────────────────────────────────────
class Evidence:
    """The groups of the batch plus, lazily, the package facts of the last day."""

    def __init__(
        self,
        groups: Sequence[AlertGroup],
        history: History | None,
        batch_id: int,
        findings: Sequence[NewFinding] = (),
    ) -> None:
        self.groups = list(groups)
        self.findings = list(findings)  # of the whole result, as the backend rated them
        self._history = history
        self._batch_id = batch_id
        self._package_facts: list[AlertFact] | None = None
        self._package_agents: set[str] | None = None

    def with_groups(self, groups: Sequence[AlertGroup]) -> Evidence:
        """The same package facts and findings next to other groups."""
        other = Evidence(groups, None, self._batch_id, self.findings)
        other._package_facts = self.package_facts()
        other._package_agents = self._package_agents
        return other

    def package_facts(self) -> list[AlertFact]:
        if self._package_facts is None:
            found = [f for g in self.groups for f in g.get("facts", []) if f["k"] == fx.FACT_PKG]
            for group in self._history_groups():
                found.extend(f for f in group.get("facts", []) if f["k"] == fx.FACT_PKG)
            self._package_facts = found
        return self._package_facts

    def _history_groups(self) -> list[AlertGroup]:
        if self._history is None:
            return []
        try:
            documents = self._history.recent_fact_batches(
                exclude_batch=self._batch_id,
                hours=PACKAGE_WINDOW_HOURS,
                limit=HISTORY_BATCHES_MAX,
            )
        except Exception:
            log.warning(
                "Calibration: the facts of earlier batches could not be read", exc_info=True
            )
            return []
        groups: list[AlertGroup] = []
        for document in documents:
            try:
                parsed = json.loads(document)
            except (ValueError, RecursionError):
                continue
            if isinstance(parsed, list):
                groups.extend(sanitize_group(g) for g in parsed if isinstance(g, dict))
        return groups

    def has_package_activity(self, agent: str) -> bool:
        if self._package_agents is None:
            self._package_agents = {f.get("agent", "") for f in self.package_facts()}
        return agent in self._package_agents

    def finished_after(self, agent: str, package: str, stamp: str) -> bool:
        """A final dpkg state of `package` on `agent` at or after `stamp`."""
        base = fx.package_base_name(package)
        return any(
            f.get("agent") == agent
            and fx.package_base_name(f.get("pkg", "")) == base
            and f.get("st") in fx.PKG_FINAL_STATES
            and bool(stamp)
            and f.get("ts", "") >= stamp
            for f in self.package_facts()
        )

    def installed_version(self, agent: str, package: str, version: str) -> bool:
        """The package manager put exactly this version on `agent` (batch or last day)."""
        base = fx.package_base_name(package)
        return bool(version) and any(
            f.get("agent") == agent
            and fx.package_base_name(f.get("pkg", "")) == base
            and f.get("ver") == version
            and f.get("st") in {"installed", "install", "upgrade"}
            for f in self.package_facts()
        )


@dataclass(frozen=True, slots=True)
class Scope:
    """The part of the batch one finding is about."""

    finding: NewFinding
    groups: list[AlertGroup]

    def facts(self, kind: str) -> list[AlertFact]:
        """Every fact of the covered groups, also of agents the finding does not name (#172).

        `affected_agents` cannot tell that an agent is not affected: a language model may
        leave one out, and a group names at most `AGENTS_MAX`.

        Empty when a named agent has no fact: the finding is then about something these
        groups do not show, and the facts of other agents say nothing about it.
        """
        found = [f for g in self.groups for f in g.get("facts", []) if f["k"] == kind]
        if not set(self.finding.affected_agents) <= {f.get("agent", "") for f in found}:
            return []
        return found

    @property
    def agents(self) -> set[str]:
        """The agents the finding or one of its groups names (see `unnamed_agents`)."""
        return set(self.finding.affected_agents) | {a for g in self.groups for a in g["agents"]}

    @property
    def unnamed_agents(self) -> bool:
        """A covered group has more agents than it names."""
        return any(g.get("agents_more", 0) > 0 for g in self.groups)

    @property
    def every_agent_has_facts(self) -> bool:
        """No agent of the covered groups, named or not, is missing in their facts."""
        return all(
            len({f.get("agent", "") for f in g.get("facts", [])})
            >= len(g["agents"]) + g.get("agents_more", 0)
            for g in self.groups
        )

    def only_kind(self, kind: str) -> bool:
        """Every covered group has facts, and all of them are of `kind`."""
        return bool(self.groups) and all(
            g.get("facts") and all(f["k"] == kind for f in g["facts"]) for g in self.groups
        )

    @property
    def truncated(self) -> bool:
        return any(g.get("facts_more", 0) > 0 for g in self.groups)


def _may_hold(group: AlertGroup, agents: set[str]) -> bool:
    """One of `agents` is in `group`, or could be among those the group does not name."""
    return group.get("agents_more", 0) > 0 or bool(agents & set(group["agents"]))


def _known_agents(group: AlertGroup) -> tuple[set[str], bool]:
    """The agents that `group` or its facts name, and whether these are all of them."""
    known = set(group["agents"]) | {f.get("agent", "") for f in group.get("facts", [])}
    return known, len(known) >= len(group["agents"]) + group.get("agents_more", 0)


@dataclass(frozen=True, slots=True)
class LeftOut:
    """A group under a rule the finding does not name, and the agents both have in common."""

    group: AlertGroup
    agents: set[str]
    hidden: bool  # the lists of agents are cut off: there may be more of them


def _left_out(scope: Scope, evidence: Evidence) -> Iterator[LeftOut]:
    """The other groups that may be about the same agents (#175).

    Only a language model can leave a rule out; in decision mode a finding is one group.
    """
    if scope.finding.decision is not None:
        return
    own = {id(g) for g in scope.groups}
    agents = set(scope.finding.affected_agents)
    complete = True
    for group in scope.groups:
        known, every = _known_agents(group)
        agents |= known
        complete = complete and every
    for group in evidence.groups:
        if id(group) in own:
            continue
        known, every = _known_agents(group)
        hidden = not complete or not every
        if agents & known or hidden:
            yield LeftOut(group, agents & known, hidden)


def _reported(evidence: Evidence, group: AlertGroup, agent: str | None, severity: Severity) -> bool:
    """Another finding names the rule of `group` for `agent` and is at least `severity`.

    Without this, one finding per rule (the usual answer of a model) would look as if every
    finding left the other rules out. A less severe finding does not count: the alert would
    then be rated lower than it is. An agent that is not in the list of the group (None: not
    known at all) cannot be named by any finding, so the rule is enough.
    """
    return any(
        group["rule_id"] in f.rule_ids
        and rank(f.severity) <= rank(severity)
        and (agent not in group["agents"] or not f.affected_agents or agent in f.affected_agents)
        for f in evidence.findings
    )


def _left_out_alert(
    scope: Scope,
    evidence: Evidence,
    *,
    same: Callable[[AlertGroup], bool],
    files: bool = False,
) -> bool:
    """Whether a severe alert of the same agents is under a rule that the finding leaves out
    and that no other finding reports. Groups for which `same` holds do not count.

    Severe is a high Wazuh level (not for file changes, package states and vulnerabilities,
    which have checks of their own) and, with `files`, a suspicious file change.
    """
    for left in _left_out(scope, evidence):
        group = left.group
        if same(group):
            continue
        agents: set[str | None] = set()
        if group["max_level"] >= SUSPICIOUS_LEVEL and not _only_observations(group):
            agents |= left.agents
            agents |= {None} if left.hidden else set()
        if files:
            changes = [f for f in group.get("facts", []) if f["k"] == fx.FACT_FIM]
            if changes and group.get("facts_more", 0) > 0:
                agents |= left.agents
                agents |= {None} if left.hidden else set()
            agents |= {
                f.get("agent", "")
                for f in changes
                if f.get("agent", "") in left.agents and _is_suspicious(f, evidence)
            }
        severity = severity_for_level(group["max_level"])
        if any(not _reported(evidence, group, agent, severity) for agent in agents):
            return True
    return False


def _names_other_agents(scope: Scope) -> bool:
    """A named agent is in none of the groups: the finding is about something else as well."""
    known = {a for g in scope.groups for a in _known_agents(g)[0]}
    return not set(scope.finding.affected_agents) <= known


def _only_observations(group: AlertGroup) -> bool:
    """The group only holds file changes, package states or vulnerabilities."""
    kinds = {f["k"] for f in group.get("facts", [])}
    return bool(kinds) and kinds <= {fx.FACT_FIM, fx.FACT_PKG, fx.FACT_VULN}


def _is_suspicious(fact: AlertFact, evidence: Evidence) -> bool:
    """A file change with an indicator, or in a system directory without package activity."""
    return (
        fact["k"] == fx.FACT_FIM
        and "content" not in fact
        and (
            "ind" in fact
            or (
                fx.is_system_binary_path(fact["path"])
                and not evidence.has_package_activity(fact.get("agent", ""))
            )
        )
    )


def _scope(finding: NewFinding, groups: Sequence[AlertGroup]) -> Scope:
    rules = set(finding.rule_ids)
    return Scope(finding, [g for g in groups if g["rule_id"] in rules])


# ── #119: vulnerability alerts ───────────────────────────────────────────────
VULN_FIRST_STEP: Final = (
    "Die installierte Paketversion mit der behobenen Version im Security-Tracker der"
    " Distribution vergleichen (Debian: security-tracker.debian.org). Ist die installierte"
    " Version dort als behoben geführt, ist der Alert ein Feed-Rückstand."
)


def _group_vuln_severities(group: AlertGroup) -> set[str] | None:
    """The severities a vulnerability group can stand for, or None if that is unknown.

    Facts decide when they are complete; otherwise the rule's own severity does.
    """
    facts = [f for f in group.get("facts", []) if f["k"] == fx.FACT_VULN]
    from_rule = fx.VULN_RULE_SEVERITY.get(group["rule_id"])
    if facts and not group.get("facts_more"):
        active = [f for f in facts if f.get("status", "").lower() != fx.VULN_STATUS_SOLVED]
        severities: set[str] = set()
        for fact in active:
            label = fact.get("sev", "") or (from_rule or "")
            if not label:
                return None
            severities.add(label)
        return severities
    return {from_rule} if from_rule else None


def _is_vulnerability(group: AlertGroup) -> bool:
    return group["rule_id"] in fx.VULN_RULE_SEVERITY or any(
        f["k"] == fx.FACT_VULN for f in group.get("facts", [])
    )


def _left_out_vulnerabilities(scope: Scope, evidence: Evidence) -> set[str] | None:
    """The severities of the vulnerabilities the rating may be about although the finding
    leaves their rule out, or None if that is unknown.

    Those of the same agents that no other finding reports, and all of an agent that is
    named but has no alert under the named rules.
    """
    if _left_out_alert(scope, evidence, same=_is_vulnerability):
        return None
    known = {a for g in scope.groups for a in _known_agents(g)[0]}
    elsewhere = set(scope.finding.affected_agents) - known
    explained: set[str] = set()
    severities: set[str] = set()
    for left in _left_out(scope, evidence):
        group = left.group
        if not _is_vulnerability(group):
            continue
        explained |= left.agents
        agents: set[str | None] = set(left.agents)
        agents |= {None} if left.hidden else set()
        for agent in agents:
            own = [f for f in group.get("facts", []) if agent is None or f.get("agent") == agent]
            found = _group_vuln_severities({**group, "facts": own})
            if found is None:
                return None
            if not found:
                continue  # all solved
            highest = cast(Severity, min(found, key=rank))
            if agent in elsewhere or not _reported(evidence, group, agent, highest):
                severities.add(highest)
    return severities if elsewhere <= explained else None


def check_vulnerability(scope: Scope, evidence: Evidence) -> list[Adjustment]:
    """Cap at the severity the alerts carry; a CVE marked `Solved` is info; flag feed lag."""
    if not scope.groups or not all(_is_vulnerability(g) for g in scope.groups):
        return []
    left_out = _left_out_vulnerabilities(scope, evidence)
    facts = scope.facts(fx.FACT_VULN)
    active = [f for f in facts if f.get("status", "").lower() != fx.VULN_STATUS_SOLVED]
    complete = (
        bool(facts)
        and not scope.truncated
        and scope.every_agent_has_facts
        and all(any(f["k"] == fx.FACT_VULN for f in g.get("facts", [])) for g in scope.groups)
    )
    adjustments: list[Adjustment] = []

    solved = complete and not active
    if solved and left_out == set():
        return [
            Adjustment(
                "vuln-solved",
                "Alle betroffenen Schwachstellen sind im Alert als „Solved“ markiert, das Paket"
                " ist also bereits behoben.",
                cap="info",
            )
        ]

    levels: set[str] = set()
    known = left_out is not None
    undescribed: set[str] = set()  # rules of alerts without CVE data next to others that have it
    for group in scope.groups:
        found = _group_vuln_severities(group)
        from_rule = fx.VULN_RULE_SEVERITY.get(group["rule_id"])
        described = Scope(scope.finding, [group]).every_agent_has_facts
        if found is None or (not described and from_rule is None):
            known = False
            break
        levels |= found
        if not described and from_rule is not None:
            undescribed.add(from_rule)
    if levels or solved:  # these two only raise a cap, they never give one of their own
        levels |= undescribed | (left_out or set())
    cap: Severity | None = None
    if known and levels:
        cap = cast(Severity, min(levels, key=rank))
        adjustments.append(
            Adjustment(
                "vuln-severity",
                f"Die Alerts selbst nennen höchstens den Schweregrad „{cap}“"
                " (Wazuh-Schwachstellenerkennung); eine höhere Einstufung ist nicht belegt.",
                cap=cap,
            )
        )

    default_status = [f for f in active if f.get("cond", "").lower() == fx.VULN_CONDITION_DEFAULT]
    if default_status:
        adjustments.append(
            Adjustment(
                "vuln-no-fixed-version",
                "Der Alert nennt keine behobene Version bei „Package default status“. Nach einem"
                " Paket-Update ist das häufig ein Rückstand des Schwachstellen-Feeds und kein"
                " Hinweis auf eine verwundbare Version.",
                first_step=VULN_FIRST_STEP,
            )
        )
    if (
        complete
        and left_out == set()
        and active
        and all(
            f.get("cond", "").lower() == fx.VULN_CONDITION_DEFAULT
            and evidence.installed_version(f.get("agent", ""), f.get("pkg", ""), f.get("ver", ""))
            for f in active
        )
    ):
        adjustments.append(
            Adjustment(
                "vuln-fresh-package",
                "Die betroffenen Paketversionen wurden laut dpkg-Log in den letzten"
                f" {PACKAGE_WINDOW_HOURS:g} Stunden installiert; ohne bekannte behobene Version"
                " ist das wahrscheinlich ein Feed-Rückstand.",
                cap="medium",
                first_step=VULN_FIRST_STEP,
            )
        )
    return adjustments


# ── #120: transient dpkg states ──────────────────────────────────────────────
AUDIT_FIRST_STEP: Final = (
    "Auf dem Agent `dpkg --audit` ausführen. Ist die Ausgabe leer und das Paket installiert,"
    " war der Zustand nur ein Zwischenschritt während eines Updates."
)


def check_transient_package_state(scope: Scope, evidence: Evidence) -> list[Adjustment]:
    """A half-configured package that a later `installed` line settled is only a snapshot."""
    if not scope.only_kind(fx.FACT_PKG):
        return []
    facts = scope.facts(fx.FACT_PKG)
    if not facts or any(f.get("st") not in fx.PKG_TRANSIENT_STATES for f in facts):
        return []
    if _left_out_alert(scope, evidence, same=lambda group: False):
        return []
    unresolved = [
        f
        for f in facts
        if not evidence.finished_after(f.get("agent", ""), f.get("pkg", ""), f.get("ts", ""))
    ]
    if not unresolved and not scope.truncated and scope.every_agent_has_facts:
        return [
            Adjustment(
                "pkg-transient-resolved",
                "Für jedes gemeldete Paket folgt im dpkg-Log ein Eintrag „installed“: der Zustand"
                " war nur ein Zwischenschritt während eines Updates.",
                cap="info",
            )
        ]
    return [
        Adjustment(
            "pkg-transient-unknown",
            "Der Endzustand der Pakete ist aus den Alerts nicht bekannt (es folgte kein Eintrag"
            " „installed“ oder die Liste ist unvollständig); ein Zwischenstand während eines"
            " Updates ist wahrscheinlicher als ein defektes Paket.",
            cap="medium",
            first_step=AUDIT_FIRST_STEP,
        )
    ]


# ── #118: file integrity changes ─────────────────────────────────────────────
FIM_FIRST_STEP: Final = (
    "Zuerst prüfen: Paket der Datei mit `dpkg -S <Pfad>` ermitteln und mit `dpkg -V <Paket>`"
    " (rpm: `rpm -V <Paket>`) verifizieren, ob die Datei dem Paket entspricht, und die Änderung"
    " mit dem dpkg-Log vergleichen. Erst wenn die Prüfung abweicht, den Host eindämmen."
)


FIM_UNCHANGED_FIRST_STEP: Final = (
    "Zuerst prüfen: Welcher Dienst oder welche Automatisierung hat die Datei zur neuen"
    " Änderungszeit neu geschrieben? Passt nichts dazu, die Anmeldungen und Logs des Hosts um"
    " diese Zeit ansehen."
)


def _suspicious_elsewhere(scope: Scope, evidence: Evidence, agents: set[str]) -> bool:
    """Whether a rule the finding does not name has a suspicious file change of `agents`: one
    with an indicator, or one in a system directory without package activity."""
    covered = {id(g) for g in scope.groups}
    return any(
        f.get("agent", "") in agents and _is_suspicious(f, evidence)
        for g in evidence.groups
        if id(g) not in covered
        for f in g.get("facts", [])
    )


def _cut_off_elsewhere(scope: Scope, evidence: Evidence, agents: set[str]) -> list[AlertGroup]:
    """The incomplete lists of file changes of other rules that may hold one of `agents`."""
    covered = {id(g) for g in scope.groups}
    return [
        g
        for g in evidence.groups
        if id(g) not in covered
        and g.get("facts_more", 0) > 0
        and any(f["k"] == fx.FACT_FIM for f in g.get("facts", []))
        and _may_hold(g, agents)
    ]


def _left_out_rule(scope: Scope, evidence: Evidence, agents: set[str]) -> bool:
    """Whether the rating may be about a file change under a rule the finding does not name.

    Only a language model can leave a rule out; in decision mode a finding is one group.
    """
    if scope.finding.decision is not None:
        return False
    if _suspicious_elsewhere(scope, evidence, agents):
        return True
    explained = all(evidence.has_package_activity(a) for a in agents)
    # Indicators are kept first: only a list full of them can have lost another one.
    return any(
        not explained or all("ind" in f for f in g["facts"])
        for g in _cut_off_elsewhere(scope, evidence, agents)
    )


def _unchanged_is_trusted(scope: Scope, evidence: Evidence, agents: set[str]) -> bool:
    """Whether "content unchanged" may count for a finding about file changes of `agents`.

    Only when nothing else in the batch could be the reason for the rating. The other file
    changes of the finding's own groups are judged next to the unchanged ones; besides that,
    the agents have no suspicious file change under any other rule, and no list of file
    changes that may hold these agents was cut off.
    """
    return (
        not scope.truncated
        and not _suspicious_elsewhere(scope, evidence, agents)
        and not _cut_off_elsewhere(scope, evidence, agents)
    )


def _other_high_alerts(evidence: Evidence, scope: Scope, agents: set[str]) -> bool:
    """Alerts of the same agent that are neither file changes nor package activity but severe."""
    covered = {id(g) for g in scope.groups}
    for group in evidence.groups:
        if id(group) in covered or group["max_level"] < SUSPICIOUS_LEVEL:
            continue
        if _only_observations(group):
            continue
        if _may_hold(group, agents):
            return True
    return False


def check_file_integrity(scope: Scope, evidence: Evidence) -> list[Adjustment]:
    """Scheduled changes after package activity are medium at most, and never rise by more
    than one step above the rule level without an indicator of tampering. A file whose content
    is proven to be unchanged (#170) stays at the rule level, also on a sensitive path.

    All changes of the finding's groups are judged, also those of agents it does not name."""
    if not scope.only_kind(fx.FACT_FIM):
        return []
    facts = scope.facts(fx.FACT_FIM)
    agents = {f.get("agent", "") for f in facts}
    trusted = _unchanged_is_trusted(scope, evidence, agents)
    unchanged = [trusted and "content" in f for f in facts]
    if not facts or any("ind" in f and not u for f, u in zip(facts, unchanged, strict=True)):
        return []
    if not scope.every_agent_has_facts:
        return []  # an agent of which nothing but the alert is known
    if _other_high_alerts(evidence, scope, agents) or _left_out_rule(scope, evidence, agents):
        return []
    if scope.truncated and not all(evidence.has_package_activity(a) for a in agents):
        return []
    rule_level = severity_for_level(max(g["max_level"] for g in scope.groups))
    anchor = one_step_above(rule_level)
    caps: list[Severity] = []
    explained = False
    for fact, same in zip(facts, unchanged, strict=True):
        packages = evidence.has_package_activity(fact.get("agent", ""))
        if same:
            # Never rated above a real change in the same place: package activity still counts.
            if "ind" in fact:  # worth a look even if the rule has no level to speak of
                caps.append(more_severe(rule_level, "low"))
            else:
                caps.append(less_severe(rule_level, "medium") if packages else rule_level)
        elif packages:
            caps.append("medium")
            explained = True
        elif (
            fact.get("mode", "") == "scheduled"
            and not scope.truncated  # a cut-off fact may be a system binary
            and not fx.is_system_binary_path(fact["path"])
        ):
            caps.append(anchor)
        else:
            # A change in a system directory without any package activity stays as rated.
            return []
    cap = min(caps, key=rank)  # the least restrictive one: the most severe cap
    if all(unchanged):
        return [
            Adjustment(
                "fim-content-unchanged",
                "Der Inhalt der gemeldeten Dateien ist laut Prüfsumme unverändert, nur"
                " Änderungszeit oder Inode sind neu. Das passt zu einem Programm, das seine Datei"
                " mit gleichem Inhalt neu schreibt. Nicht erkennbar ist eine Änderung, die vor der"
                " Prüfung wieder zurückgenommen wurde. Die Einstufung ist deshalb auf"
                f" „{cap}“ begrenzt.",
                cap=cap,
                first_step=FIM_UNCHANGED_FIRST_STEP,
            )
        ]
    # Said in the text, because the reasons below describe the other files only.
    exempt = any("ind" in f for f in facts)
    note = (
        " Darunter sind auch Dateien auf sensiblen Pfaden oder außerhalb der Paketverzeichnisse;"
        " ihr Inhalt ist laut Prüfsumme unverändert."
        if exempt
        else ""
    )
    subject = "den übrigen Änderungen" if exempt else "den Änderungen"
    if explained:
        return [
            Adjustment(
                "fim-package-activity",
                f"Auf dem Agent gab es zeitnah Paketaktivität (dpkg-Log), und an {subject}"
                " ist nichts auffällig: weder sensible Pfade noch Pfade außerhalb der"
                " Paketverzeichnisse, noch geänderte Rechte oder Eigentümer, noch ein geänderter"
                " Hash bei gleicher Größe und Änderungszeit. Das spricht für ein Paket-Update;"
                " ein Beleg für Manipulation liegt nicht vor." + note,
                cap=cap,
                first_step=FIM_FIRST_STEP,
            )
        ]
    return [
        Adjustment(
            "fim-level-anchor",
            "Eine geplante Integritätsprüfung nennt nicht, wann die Änderung stattfand, und es"
            " gibt keinen weiteren Hinweis auf Manipulation. Die Einstufung steigt deshalb"
            f" höchstens eine Stufe über das Wazuh-Level der Regel (hier „{cap}“)." + note,
            cap=cap,
            first_step=FIM_FIRST_STEP,
        )
    ]


# ── #80: records of a response and failed logins alone ───────────────────────
# The description of a log line of a blocking tool (fail2ban, CrowdSec, a firewall, a
# rate limiter) starts with the verb: "blocked <ip> for 4h", "Ban <ip>". The optional label
# in front is the tool or decoder name ("Fail2Ban: ...").
_BLOCK_RECORD = re.compile(
    r"^\W*(?:\[[\w .\-]{1,30}\]\s*|[\w .\-]{1,30}:\s*)?"
    r"(?:block(?:ed|ing)?|ban(?:ned|ning)?|drop(?:ped)?|reject(?:ed)?|deny|denied"
    r"|rate[- ]?limit(?:ed|ing)?|throttl(?:ed|ing))\b",
    re.IGNORECASE,
)
# Wazuh rules for failed authentication (sshd, PAM, syslog, Windows).
FAILED_LOGIN_RULES: Final = frozenset(
    {"2501", "2502", "5503", "5551", "5710", "5711", "5712", "5716", "5720", "5758", "5760"}
    | {"5763", "40111", "60122", "60204"}
)
_FAILED_LOGIN_TEXT = re.compile(
    r"\b(?:authentication (?:failure|failed)|failed (?:password|login|logon)|login failed"
    r"|logon failure|invalid user|illegal user|non-?existent user|missed the password)\b",
    re.IGNORECASE,
)
LOGIN_SUCCESS_RULES: Final = frozenset({"5501", "5715", "60106"})
_LOGIN_SUCCESS_TEXT = re.compile(
    r"\b(?:accepted (?:password|publickey)|login success|logon success|successful login"
    r"|session opened)\b",
    re.IGNORECASE,
)
FAILED_LOGIN_CAP: Final[Severity] = "medium"
BLOCK_RECORD_CAP: Final[Severity] = "low"


def is_block_record(group: AlertGroup) -> bool:
    """The alert is the log line of a blocking tool, not an event of the attack itself."""
    return _BLOCK_RECORD.match(group["description"]) is not None


def is_failed_login(group: AlertGroup) -> bool:
    return group["rule_id"] in FAILED_LOGIN_RULES or bool(
        _FAILED_LOGIN_TEXT.search(group["description"])
    )


def is_login_success(group: AlertGroup) -> bool:
    return group["rule_id"] in LOGIN_SUCCESS_RULES or bool(
        _LOGIN_SUCCESS_TEXT.search(group["description"])
    )


def _is_harmless_login_alert(group: AlertGroup) -> bool:
    return is_failed_login(group) or is_block_record(group)


def check_block_record(scope: Scope, evidence: Evidence) -> list[Adjustment]:
    """A "blocked <ip>" line says the source was stopped: low, not a successful attack."""
    if not scope.groups or not all(is_block_record(g) for g in scope.groups):
        return []
    if _names_other_agents(scope) or _left_out_alert(
        scope, evidence, same=is_block_record, files=True
    ):
        return []
    return [
        Adjustment(
            "block-record",
            "Die Alerts sind Protokolleinträge einer Sperre (Ban, Block oder Rate-Limit): die"
            " Quelle wurde bereits blockiert, ein erfolgreicher Angriff ist daraus nicht"
            " abzulesen. Der Angriff selbst steht in den Findings zu den Alerts davor.",
            cap=BLOCK_RECORD_CAP,
        )
    ]


def check_failed_logins(scope: Scope, evidence: Evidence) -> list[Adjustment]:
    """Failed logins alone are background noise at internet-facing hosts: medium at most.

    The cap is off when a successful login of the same agent is in the batch (the
    alerts then may describe a burst of failures that ended in access). An agent of the
    rules that the finding or the group does not name counts as well.
    """
    if not scope.groups or not all(
        is_failed_login(g) and not is_block_record(g) for g in scope.groups
    ):
        return []
    for group in evidence.groups:
        if is_login_success(group) and (scope.unnamed_agents or _may_hold(group, scope.agents)):
            return []
    if _names_other_agents(scope) or _left_out_alert(
        scope, evidence, same=_is_harmless_login_alert, files=True
    ):
        return []
    return [
        Adjustment(
            "failed-logins",
            "Fehlgeschlagene Anmeldungen allein sind Hintergrundrauschen an erreichbaren Hosts;"
            " im Batch gibt es keine erfolgreiche Anmeldung desselben Agents, die auf einen"
            " Einbruch hindeutet.",
            cap=FAILED_LOGIN_CAP,
        )
    ]


CHECKS: Final[tuple[Callable[[Scope, Evidence], list[Adjustment]], ...]] = (
    check_vulnerability,
    check_transient_package_state,
    check_file_integrity,
    check_block_record,
    check_failed_logins,
)


# ── #174: what kept the rating ───────────────────────────────────────────────
KEPT_NOTE: Final = "Die Einstufung wurde nicht weiter gesenkt"
KEPT_AGENT_MAX: Final = 80
KEPT_DETAIL_MAX: Final = 120
KEPT_SEARCH_MAX: Final = 300  # how many agents and facts are tried per finding
# Characters that could end the quotation or be read as markup by whoever shows the text.
_NOT_QUOTED: Final = str.maketrans("", "", '„“”"`<>')
_FACT_LABEL: Final = {
    fx.FACT_FIM: ("Datei", "path"),
    fx.FACT_VULN: ("Schwachstelle", "cve"),
    fx.FACT_PKG: ("Paket", "pkg"),
}


def _quoted(value: object, limit: int) -> str:
    """Text of an alert inside a sentence of ours: cleaned, short and in quotation marks."""
    text = clean_text(value, FIELD_MAX).translate(_NOT_QUOTED)
    return f"„{text if len(text) <= limit else text[: limit - 1] + '…'}“"


def _part_of(group: AlertGroup, agents: set[str]) -> AlertGroup:
    """`group` as if it only had alerts of `agents`, and all of them were visible."""
    part = AlertGroup(
        rule_id=group["rule_id"],
        description=group["description"],
        count=group["count"],
        max_level=group["max_level"],
        agents=[a for a in group["agents"] if a in agents],
        locations=group["locations"],
        samples=[],
    )
    facts = [f for f in group.get("facts", []) if f.get("agent", "") in agents]
    if facts:
        part["facts"] = facts
    return part


def _parts_of(groups: Sequence[AlertGroup], agents: set[str]) -> list[AlertGroup]:
    parts = [_part_of(g, agents) for g in groups]
    return [g for g in parts if g["agents"] or "facts" in g]


def _is_one_kind(finding: NewFinding, groups: list[AlertGroup]) -> bool:
    """One of the checks is meant for these groups. No check applies to a finding that mixes, for
    example, file changes and vulnerabilities, whichever agents it names."""
    scope = Scope(finding, groups)
    return (
        scope.only_kind(fx.FACT_FIM)
        or scope.only_kind(fx.FACT_PKG)
        or all(_is_vulnerability(g) for g in groups)
        or all(is_block_record(g) for g in groups)
        or all(is_failed_login(g) and not is_block_record(g) for g in groups)
    )


def _is_solved(part: AlertGroup) -> bool:
    """Nothing but solved vulnerabilities: never a reason to keep a rating."""
    facts = part.get("facts", [])
    return bool(facts) and all(
        f["k"] == fx.FACT_VULN and f.get("status", "").lower() == fx.VULN_STATUS_SOLVED
        for f in facts
    )


def _severity_with(
    finding: NewFinding, groups: Sequence[AlertGroup], evidence: Evidence
) -> Severity:
    """The rating of `finding` if the batch had only `groups`."""
    scope = _scope(finding, groups)
    seen = evidence.with_groups(groups)
    severity: Severity = finding.severity
    for adjustment in (a for check in CHECKS for a in check(scope, seen)):
        if adjustment.cap is not None:
            severity = lowered(severity, adjustment.cap)
    return severity


def explain_kept(
    finding: NewFinding, evidence: Evidence, adjustments: Sequence[Adjustment]
) -> list[Adjustment]:
    """A note when only something the finding does not name keeps its rating up (#174).

    The checks are asked again for the named agents and rules alone. If the rating were lower
    then, they are asked once more with one unnamed agent or rule after the other, until one of
    them brings the rating back up. The severity itself never changes here.
    """
    named = set(finding.affected_agents)
    severity: Severity = finding.severity
    for adjustment in adjustments:
        if adjustment.cap is not None:
            severity = lowered(severity, adjustment.cap)
    rules = set(finding.rule_ids)
    covered = [g for g in evidence.groups if g["rule_id"] in rules]
    if not _is_one_kind(finding, covered):
        return []
    alone = _severity_with(finding, _parts_of(covered, named), evidence)
    if rank(alone) <= rank(severity):
        return []

    def keeps(agent: str, extra: AlertGroup) -> bool:
        if extra["rule_id"] in rules:
            groups = [g for g in covered if g["rule_id"] != extra["rule_id"]]
            same = [g for g in covered if g["rule_id"] == extra["rule_id"]]
            parts = [*_parts_of(groups, named), *(_joined(_part_of(g, named), extra) for g in same)]
        else:
            # What the agent has under the named rules did not keep the rating by itself.
            parts = [*_parts_of(covered, named | {agent}), extra]
        return rank(_severity_with(finding, parts, evidence)) <= rank(severity)

    tried = 0

    def reasons() -> Iterator[tuple[str, AlertGroup, AlertFact | None]]:
        """Every agent with a rule, and a fact if one is enough, that keeps the rating."""
        nonlocal tried
        for group in sorted(evidence.groups, key=lambda g: g["rule_id"] not in rules):
            others = _known_agents(group)[0]
            for agent in sorted(others - named if group["rule_id"] in rules else others):
                tried += 1
                if tried > KEPT_SEARCH_MAX:
                    return
                part = _part_of(group, {agent})
                if _is_solved(part) or not keeps(agent, part):
                    continue
                single = False
                for fact in part.get("facts", []):
                    if _is_solved({**part, "facts": [fact]}):
                        continue
                    tried += 1
                    if tried > KEPT_SEARCH_MAX:
                        break
                    if keeps(agent, {**part, "facts": [fact]}):
                        single = True
                        yield agent, group, fact
                if not single:
                    yield agent, group, None

    found = reasons()
    first = next(found, None)
    if first is not None:
        agent, group, fact = first
        what = ""
        if fact is not None:
            label, key = _FACT_LABEL[fact["k"]]
            value = cast(dict[str, object], fact).get(key, "")
            what = f", {label} {_quoted(value, KEPT_DETAIL_MAX)}" if value else ""
        others = "unter anderem " if next(found, None) is not None else ""
        return [
            Adjustment(
                "kept-by-unnamed",
                f"{KEPT_NOTE}, weil {others}ein Alert dagegen spricht, den das Finding nicht nennt:"
                f" Agent {_quoted(agent, KEPT_AGENT_MAX)}, Regel"
                f" {_quoted(group['rule_id'], KEPT_AGENT_MAX)}{what}.",
            )
        ]
    cut = covered
    if not any(g.get("agents_more", 0) or g.get("facts_more", 0) for g in cut):
        cut = evidence.groups
    agents_more = sum(g.get("agents_more", 0) for g in cut)
    facts_more = sum(g.get("facts_more", 0) for g in cut)
    if tried > KEPT_SEARCH_MAX or not (agents_more or facts_more):
        return [Adjustment("kept-unknown", f"{KEPT_NOTE}; der Grund dafür wurde nicht ermittelt.")]
    return [
        Adjustment(
            "kept-by-hidden",
            f"{KEPT_NOTE}, weil die Alert-Gruppen nicht vollständig"
            f" sichtbar sind: nicht genannte Agents: {agents_more}, nicht gezeigte Einzelangaben"
            f" (Dateien, Pakete, Schwachstellen): {facts_more}.",
        )
    ]


def _joined(group: AlertGroup, extra: AlertGroup) -> AlertGroup:
    """`group` with the agents and facts of `extra`, another part of the same group."""
    joined: AlertGroup = {**group, "agents": [*group["agents"], *extra["agents"]]}
    facts = [*group.get("facts", []), *extra.get("facts", [])]
    if facts:
        joined["facts"] = facts
    return joined


# ── applying ─────────────────────────────────────────────────────────────────
def apply_adjustments(finding: NewFinding, adjustments: Sequence[Adjustment]) -> NewFinding:
    """`finding` with the lowest cap applied, the reasons in the description, the first
    steps in front of the recommendation and the change recorded in `decision`."""
    # A cap above the current rating changes nothing and needs no explanation.
    adjustments = [a for a in adjustments if a.cap is None or rank(finding.severity) < rank(a.cap)]
    if not adjustments:
        return finding
    severity: Severity = finding.severity
    for adjustment in adjustments:
        if adjustment.cap is not None:
            severity = lowered(severity, adjustment.cap)
    lines = [a.reason for a in adjustments]
    if severity != finding.severity:
        lines.insert(0, f"Einstufung von „{finding.severity}“ auf „{severity}“ herabgestuft.")
    note = f"\n\n{NOTE_TITLE}: " + " ".join(lines)
    description = clean_text(finding.description, TEXT_MAX - len(note), multiline=True) + note
    steps = [a.first_step for a in adjustments if a.first_step]
    recommendation = finding.recommendation
    if steps:
        prefix = " ".join(dict.fromkeys(steps)) + "\n\n"
        recommendation = prefix + clean_text(
            finding.recommendation, TEXT_MAX - len(prefix), multiline=True
        )
    decision = finding.decision
    if decision is not None and severity != finding.severity:
        entries = [
            {"rule": a.tag, "from": finding.severity, "to": severity}
            for a in adjustments
            if a.cap is not None
        ]
        decision = {**decision, "calibration": entries}
    return replace(
        finding,
        severity=severity,
        description=clean_text(description, TEXT_MAX, multiline=True),
        recommendation=clean_text(recommendation, TEXT_MAX, multiline=True),
        decision=decision,
    )


# ── #80: one finding per agent and rule set ──────────────────────────────────
MERGED_LIST_MAX: Final = 40
MERGED_TITLE_MAX: Final = 100


def merge_findings(findings: Sequence[NewFinding]) -> list[NewFinding]:
    """Findings of the same agents and the same rules become one, rated like the most severe.

    A burst of 35 CVE alerts for one agent is one situation, not 35. The merged finding
    keeps the most severe member's text and lists the titles of the others in the
    description. Findings without rule ids or agents are never merged (the key would
    say nothing).
    """
    keyed: dict[tuple[frozenset[str], frozenset[str]], list[int]] = {}
    for index, finding in enumerate(findings):
        if finding.rule_ids and finding.affected_agents:
            key = (frozenset(finding.rule_ids), frozenset(finding.affected_agents))
            keyed.setdefault(key, []).append(index)
    merged_into: dict[int, NewFinding] = {}
    absorbed: set[int] = set()
    for indexes in keyed.values():
        if len(indexes) < 2:
            continue
        members = sorted((findings[i] for i in indexes), key=lambda f: rank(f.severity))
        lead, rest = members[0], members[1:]  # the sort is stable: equal ones keep their order
        others = [clean_text(f.title, MERGED_TITLE_MAX) for f in rest]
        listed = others[:MERGED_LIST_MAX]
        more = len(others) - len(listed)
        lines = [f"- {title}" for title in listed]
        if more:
            lines.append(f"- ... und {more} weitere")
        note = (
            f"\n\nZusammengefasst: {len(members)} Findings mit gleichem Agent und gleichen"
            " Regeln, hier mit dem Titel des schwersten:\n" + "\n".join(lines)
        )
        suffix = f" (+{len(rest)} weitere)"
        recommendations = list(dict.fromkeys(f.recommendation for f in members if f.recommendation))
        decision = lead.decision
        if decision is not None:
            decision = {**decision, "merged": len(members)}
        merged_into[indexes[0]] = replace(
            lead,
            title=clean_text(lead.title, TITLE_MAX - len(suffix)) + suffix,
            description=clean_text(lead.description, TEXT_MAX - len(note), multiline=True) + note,
            recommendation=clean_text("\n\n".join(recommendations), TEXT_MAX, multiline=True),
            decision=decision,
        )
        absorbed.update(indexes[1:])
    return [merged_into.get(i, f) for i, f in enumerate(findings) if i not in absorbed]


def _highest(findings: Sequence[NewFinding]) -> Severity | None:
    return min((f.severity for f in findings), key=rank, default=None)


def _overall(result: AnalysisResult, findings: Sequence[NewFinding]) -> OverallRisk:
    """The batch risk follows the findings: it may not stay above the most severe one left."""
    if result.overall_risk == "unknown":
        return "unknown"
    highest = _highest(findings) or "info"
    return less_severe(result.overall_risk, highest)


def calibrate(
    result: AnalysisResult,
    groups: Sequence[AlertGroup],
    *,
    history: History | None = None,
    batch_id: int = 0,
) -> AnalysisResult:
    """`result` with the severities of its findings checked against the facts of the batch.

    `history` supplies the package activity of the last day (None: the batch alone).
    Returns `result` itself when nothing changed.
    """
    evidence = Evidence(groups, history, batch_id, result.findings)
    findings: list[NewFinding] = []
    touched = False
    for finding in result.findings:
        scope = _scope(finding, groups)
        adjustments = [a for check in CHECKS for a in check(scope, evidence)]
        try:
            adjustments += explain_kept(finding, evidence, adjustments)
        except Exception:
            # Only a sentence is missing then; the ratings of the batch must not depend on it.
            log.warning("Calibration: no reason found for %r", finding.title, exc_info=True)
        updated = apply_adjustments(finding, adjustments)
        if updated is not finding:
            touched = True
            log.info(
                "Calibration: %r %s -> %s (%s)",
                finding.title,
                finding.severity,
                updated.severity,
                ", ".join(a.tag for a in adjustments),
            )
        findings.append(updated)
    lowered_count = sum(
        1 for a, b in zip(result.findings, findings, strict=True) if a.severity != b.severity
    )
    merged = merge_findings(findings)
    merged_count = len(findings) - len(merged)
    if merged_count:
        log.info(
            "Calibration: %d findings merged into others of the same agent and rules", merged_count
        )
        # Most severe first, as the prompt asks of the model; equal ones keep their order.
        merged.sort(key=lambda f: rank(f.severity))
    if not touched and not merged_count:
        return result
    notes: list[str] = []
    if lowered_count:
        notes.append(
            f"{lowered_count} Finding(s) wurden automatisch herabgestuft; der Grund steht jeweils"
            " in der Beschreibung."
        )
    if merged_count:
        notes.append(
            f"{merged_count} Finding(s) mit gleichem Agent und gleichen Regeln wurden"
            " zusammengefasst."
        )
    summary = result.summary
    if notes:
        note = " " + " ".join(notes)
        summary = clean_text(summary, SUMMARY_MAX - len(note), multiline=True) + note
    return replace(
        result,
        summary=summary,
        overall_risk=_overall(result, merged) if lowered_count else result.overall_risk,
        findings=tuple(merged),
        calibrated=lowered_count,
    )
