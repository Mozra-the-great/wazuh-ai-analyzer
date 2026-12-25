"""Vocabulary and pure classification helpers of the alert facts (#118, #119, #120).

An alert group only carries the rule description and up to three truncated log
samples. That is not enough to tell a package upgrade from tampering, a fixed CVE
from a live one or a transient dpkg state from a broken package, so `sanitize`
adds a short list of *facts* to the groups of three alert families:

* `fim`   syscheck (file integrity) alerts: path, event, mode, changed attributes,
          whether the content is proven to be unchanged
* `pkg`   dpkg log alerts: package, state or action, version
* `vuln`  vulnerability-detector alerts: CVE, severity, status, package, condition

This module holds what both sides share: the closed vocabularies (every value of a
fact is whitelisted or cleaned, so a fact can never carry text that reads as an
instruction) and the classification that does not depend on any other alert: which
paths are sensitive, what a package manager can and cannot have changed. It has no
imports from the rest of the package, so `sanitize` (the only gate for alert
fields) and `analysis.calibration` (the consumer) can both use it.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Mapping
from typing import Final

FACT_FIM: Final = "fim"
FACT_PKG: Final = "pkg"
FACT_VULN: Final = "vuln"
FACT_KINDS: Final = frozenset({FACT_FIM, FACT_PKG, FACT_VULN})

# ── package facts (dpkg log) ─────────────────────────────────────────────────
# `status <state> <package> <version>` lines of /var/log/dpkg.log.
PKG_TRANSIENT_STATES: Final = frozenset(
    {"half-configured", "half-installed", "unpacked", "triggers-pending", "triggers-awaited"}
)
# States after which dpkg is done with a package.
PKG_FINAL_STATES: Final = frozenset({"installed", "not-installed", "config-files"})
# Action lines (`install|upgrade|remove|purge <package> <old> <new>`).
PKG_ACTIONS: Final = frozenset({"install", "upgrade", "remove", "purge"})
PKG_STATES: Final = PKG_TRANSIENT_STATES | PKG_FINAL_STATES | PKG_ACTIONS
DPKG_LOG_BASENAME: Final = "dpkg.log"

_DPKG_LINE = re.compile(
    r"^(?:\d{4}-\d\d-\d\d \d\d:\d\d:\d\d )?(?P<verb>status|install|upgrade|remove|purge) "
    r"(?P<rest>[^\n]{1,300})$"
)
_PACKAGE_NAME = re.compile(r"^[a-z0-9][a-z0-9+.\-]{0,100}(?::[a-z0-9\-]{1,20})?$")
_VERSION = re.compile(r"^[A-Za-z0-9.+~:_\-]{1,100}$")


def parse_dpkg_line(text: str) -> tuple[str, str, str] | None:
    """`(state or action, package, version)` of one dpkg.log line, or None.

    The package name and the version have to look like Debian ones; anything else
    (and every unknown state) is not a fact. The version of an action line is the
    new one.
    """
    first = text.strip().split("\n", 1)[0]
    match = _DPKG_LINE.match(first)
    if match is None:
        return None
    parts = match["rest"].split()
    if match["verb"] == "status":
        if len(parts) < 2 or parts[0] not in PKG_TRANSIENT_STATES | PKG_FINAL_STATES:
            return None
        state, package, version = parts[0], parts[1], (parts[2] if len(parts) > 2 else "")
    else:
        if not parts:
            return None
        state, package, version = match["verb"], parts[0], parts[-1] if len(parts) > 1 else ""
    if _PACKAGE_NAME.match(package) is None:
        return None
    return state, package, version if _VERSION.match(version) else ""


def package_base_name(package: str) -> str:
    """`libc-bin:amd64` -> `libc-bin`."""
    return package.split(":", 1)[0]


# ── vulnerability facts ──────────────────────────────────────────────────────
# `location` of the alerts the manager's vulnerability detector writes.
VULN_LOCATION: Final = "vulnerability-detector"
VULN_SEVERITIES: Final = ("critical", "high", "medium", "low")
VULN_STATUS_ACTIVE: Final = "active"
VULN_STATUS_SOLVED: Final = "solved"
# `data.vulnerability.package.condition` when the feed records no fixed version.
VULN_CONDITION_DEFAULT: Final = "package default status"
# Rules of the vulnerability detector and the highest severity each one stands for.
VULN_RULE_SEVERITY: Final = {"23504": "medium", "23505": "high", "23506": "critical"}


def vuln_severity(label: str) -> str:
    """`High` -> `high`; "" for labels that are no severity of ours (Unknown, Untriaged, ...)."""
    lowered = label.strip().lower()
    return lowered if lowered in VULN_SEVERITIES else ""


# ── file integrity facts ─────────────────────────────────────────────────────
FIM_EVENTS: Final = frozenset({"added", "modified", "deleted"})
FIM_MODES: Final = frozenset({"scheduled", "realtime", "whodata"})
# Wazuh rules of the syscheck group (files and the Windows registry).
FIM_RULES: Final = frozenset(
    {"550", "551", "552", "553", "554", "555", "594", "595", "596", "597", "598"}
    | {"750", "751", "752", "753", "754"}
)
# What a package manager rewrites: a new file has a new inode, content and mtime, and
# the size usually changes with it. Anything else (owner, permissions, attributes) is
# not an effect of an upgrade.
FIM_PACKAGE_ATTRIBUTES: Final = frozenset({"size", "mtime", "inode", "md5", "sha1", "sha256"})
_FIM_HASHES: Final = frozenset({"md5", "sha1", "sha256"})

IND_SENSITIVE: Final = "sensitive-path"
IND_OUTSIDE: Final = "outside-package-paths"
IND_ATTRIBUTES: Final = "perm-or-owner"
IND_HASH_ONLY: Final = "hash-only"
IND_UNKNOWN_CHANGE: Final = "unknown-change"
FIM_INDICATORS: Final = frozenset(
    {IND_SENSITIVE, IND_OUTSIDE, IND_ATTRIBUTES, IND_HASH_ONLY, IND_UNKNOWN_CHANGE}
)

# The only value of the fact key `content`: the alert proves that the content is the same.
FIM_CONTENT_UNCHANGED: Final = "unchanged"
# What may differ when the content does not: an allowlist, so an attribute that is not
# known here (or a new one of a later Wazuh version) means "not proven".
FIM_METADATA_ATTRIBUTES: Final = frozenset({"mtime", "inode"})
_UNIX_PERMISSIONS = re.compile(r"[r-][w-][xsS-][r-][w-][xsS-][r-][w-][xtT-]")
_NUMERIC_ID = re.compile(r"[0-9]{1,10}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
# Hash of no content. The Wazuh agent also reports it for files above its size limit and
# for symbolic links, whose content it never read, so it proves nothing.
_SHA256_EMPTY: Final = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

# Files an attacker changes to get in or to stay in: a package upgrade does not
# explain a change here, so such a change is never downgraded. The one exception is a
# file whose content the alert proves to be unchanged (`fim_content_unchanged`).
_SENSITIVE_EXACT: Final = frozenset(
    {
        "/etc/passwd",
        "/etc/shadow",
        "/etc/group",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/ld.so.preload",
        "/etc/crontab",
        "/etc/rc.local",
    }
)
_SENSITIVE_PREFIXES: Final = (
    "/etc/sudoers.d/",
    "/etc/ssh/",
    "/etc/pam.d/",
    "/etc/security/",
    "/etc/cron",
    "/etc/systemd/system/",
    "/etc/profile.d/",
    "/etc/ld.so.conf.d/",
    "/etc/apt/",
    "/var/spool/cron/",
)
# Directories a Debian/RPM package installs into. Everything else (/tmp, /home, /opt,
# /usr/local, the web root, Windows paths, ...) is not changed by an upgrade.
_PACKAGE_PREFIXES: Final = (
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/lib/",
    "/usr/lib64/",
    "/usr/libexec/",
    "/usr/share/",
    "/usr/include/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib32/",
    "/lib64/",
    "/etc/",
    "/boot/",
)
# Where programs and libraries live: a change here without any package activity is
# the case that must stay at the model's rating.
SYSTEM_BINARY_PREFIXES: Final = (
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/lib/",
    "/usr/lib64/",
    "/usr/libexec/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib32/",
    "/lib64/",
    "/boot/",
)


def normalise_path(path: str) -> str:
    """`..` and `//` resolved, so a crafted path cannot slip past a prefix check."""
    return posixpath.normpath(path) if path.startswith("/") else path


def is_sensitive_path(path: str) -> bool:
    norm = normalise_path(path)
    return (
        norm in _SENSITIVE_EXACT
        or norm.startswith(_SENSITIVE_PREFIXES)
        or "/.ssh/" in norm
        or norm.endswith("/.ssh")
    )


def is_package_path(path: str) -> bool:
    return normalise_path(path).startswith(_PACKAGE_PREFIXES)


def is_system_binary_path(path: str) -> bool:
    return normalise_path(path).startswith(SYSTEM_BINARY_PREFIXES)


def fim_content_unchanged(syscheck: Mapping[str, object]) -> bool:
    """The raw `syscheck` object proves that only `mtime` and/or `inode` of the file changed.

    A "yes" lowers a rating, so everything missing, malformed or contradictory is a "no":

    * the event is `modified` and the mode a known one;
    * `changed_attributes` is a list that names `mtime` and/or `inode` and nothing else;
    * `sha256_after` is a real hash (see `_SHA256_EMPTY`). Without it the agent may simply not
      have hashed the file, and then no hash can show up as changed. MD5 and SHA-1 are not
      accepted instead, because two contents with the same hash can be made for them;
    * the old values fit the list: Wazuh writes `<attribute>_before` only for an attribute that
      changed, so there is one for each named attribute and none for any other;
    * permissions and owner are in the alert (`_metadata_was_checked`);
    * there is no content `diff`.

    The values are compared as they are, without cleaning: text that needs cleaning is not
    what Wazuh writes.
    """
    changed = syscheck.get("changed_attributes")
    if not isinstance(changed, list) or not all(isinstance(name, str) for name in changed):
        return False
    names = set(changed)
    mode = syscheck.get("mode")
    digest = syscheck.get("sha256_after")
    return (
        syscheck.get("event") == "modified"
        and isinstance(mode, str)
        and mode in FIM_MODES
        and bool(names)
        and names <= FIM_METADATA_ATTRIBUTES
        and isinstance(digest, str)
        and _SHA256.fullmatch(digest) is not None
        and digest != _SHA256_EMPTY
        and {key for key in syscheck if key.endswith("_before")}
        == {f"{name}_before" for name in names}
        and _metadata_was_checked(syscheck)
        and "diff" not in syscheck
    )


def _metadata_was_checked(syscheck: Mapping[str, object]) -> bool:
    """The agent compares permissions, owner and group for this file.

    Each of these checks can be switched off. Then a change of it is not in
    `changed_attributes`, and the current value is missing from the alert.
    """

    def matches(key: str, pattern: re.Pattern[str]) -> bool:
        value = syscheck.get(key)
        return isinstance(value, str) and pattern.fullmatch(value) is not None

    path = syscheck.get("path")
    if isinstance(path, str) and path.startswith("/"):
        return (
            matches("perm_after", _UNIX_PERMISSIONS)
            and matches("uid_after", _NUMERIC_ID)
            and matches("gid_after", _NUMERIC_ID)
        )
    # Windows: a list of access entries and a SID, no group.
    permissions, owner = syscheck.get("win_perm_after"), syscheck.get("uid_after")
    return (
        isinstance(permissions, list)
        and bool(permissions)
        and isinstance(owner, str)
        and owner.startswith("S-1-")
    )


def fim_claim_fits(event: str, mode: str, changed: frozenset[str]) -> bool:
    """Whether a stored fact may say `content: unchanged` at all, by its own other fields."""
    return (
        event == "modified"
        and mode in FIM_MODES
        and bool(changed)
        and changed <= FIM_METADATA_ATTRIBUTES
    )


def fim_indicator(path: str, event: str, changed: frozenset[str]) -> str:
    """Why a file change is not explained by a package upgrade, or "" if nothing speaks against it.

    The first matching reason wins: a sensitive path, a path outside the package
    directories, a change of owner/permissions/attributes, a changed hash without a
    changed size or mtime, or a modification whose changed attributes are not known.
    """
    if is_sensitive_path(path):
        return IND_SENSITIVE
    if not is_package_path(path):
        return IND_OUTSIDE
    if event == "modified":
        if not changed:
            return IND_UNKNOWN_CHANGE
        if changed - FIM_PACKAGE_ATTRIBUTES:
            return IND_ATTRIBUTES
        if changed & _FIM_HASHES and not changed & {"size", "mtime"}:
            return IND_HASH_ONLY
    return ""
