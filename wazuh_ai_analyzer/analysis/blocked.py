"""The placeholder for an alert group the provider refused to look at (#97, #88).

A refused group is never dropped: it becomes a finding rated by its Wazuh level, with
a text that says it was not analysed, and is counted in `runtime.safety_blocked`. Both
backends use it (decision mode when the API answers HTTP 400 with a safety code, `llm`
mode when a request with a single group is blocked).
"""

from __future__ import annotations

from collections.abc import Mapping

from ..ingest.sanitize import TEXT_MAX, TITLE_MAX, AlertGroup, clean_text
from . import text_templates as texts
from .backend import Finding
from .calibration import severity_for_level


def blocked_finding(
    group: AlertGroup,
    code: str,
    *,
    provider: str,
    decision: Mapping[str, object] | None = None,
) -> Finding:
    """The finding for `group`, which the provider blocked with `code`."""
    suffix = texts.title_suffix(group["count"])
    room = TITLE_MAX - len(texts.BLOCKED_TITLE_PREFIX) - len(suffix)
    return Finding(
        title=texts.BLOCKED_TITLE_PREFIX + clean_text(texts.title_base(group), room) + suffix,
        severity=severity_for_level(group["max_level"]),
        description=clean_text(
            texts.blocked_description(group, code, provider=provider), TEXT_MAX, multiline=True
        ),
        recommendation=texts.BLOCKED_RECOMMENDATION,
        affected_agents=tuple(group["agents"]),
        rule_ids=(group["rule_id"],),
        confidence=None,
        decision=None if decision is None else dict(decision),
    )


def unanalysed_finding(group: AlertGroup, *, provider: str) -> Finding:
    """The finding for `group`, which was not looked at because the search for the blocked
    group of its batch ran out of requests (it need not be the blocked one itself)."""
    suffix = texts.title_suffix(group["count"])
    room = TITLE_MAX - len(texts.UNANALYSED_TITLE_PREFIX) - len(suffix)
    return Finding(
        title=texts.UNANALYSED_TITLE_PREFIX + clean_text(texts.title_base(group), room) + suffix,
        severity=severity_for_level(group["max_level"]),
        description=clean_text(
            texts.unanalysed_description(group, provider=provider), TEXT_MAX, multiline=True
        ),
        recommendation=texts.UNANALYSED_RECOMMENDATION,
        affected_agents=tuple(group["agents"]),
        rule_ids=(group["rule_id"],),
        confidence=None,
        decision=None,
    )
