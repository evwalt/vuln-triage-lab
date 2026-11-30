"""Configuration baseline checks against an image filesystem.

Each rule is SCAP-style (one check, pass/fail/not-applicable) and cites the NIST SP 800-53
control it supports. These are a small hand-written subset in the spirit of DISA STIG and
CIS Linux rules, not an official STIG or CIS profile.
"""

import re
import stat
from dataclasses import dataclass
from typing import Callable

from .models import Finding
from .registry import ImageFS

PASS, FAIL, NA = "pass", "fail", "n/a"

# setuid/setgid programs a minimal Debian image normally needs.
APPROVED_SUID = {
    "usr/bin/su", "bin/su", "usr/bin/passwd", "usr/bin/chsh", "usr/bin/chfn",
    "usr/bin/newgrp", "usr/bin/gpasswd", "usr/bin/mount", "bin/mount",
    "usr/bin/umount", "bin/umount", "usr/bin/chage", "usr/bin/expiry",
    "usr/sbin/unix_chkpwd", "sbin/unix_chkpwd",
}
WRITABLE_OK_PREFIXES = ("tmp/", "var/tmp/", "dev/shm/", "run/lock/", "var/lock/")


@dataclass(frozen=True)
class Rule:
    id: str
    control: str  # NIST SP 800-53
    severity: str
    title: str
    check: Callable[[ImageFS], tuple[str, str]]  # -> (status, evidence)


def _login_defs(fs: ImageFS) -> dict[str, str]:
    out = {}
    for line in fs.files.get("etc/login.defs", "").splitlines():
        parts = line.split()
        if len(parts) >= 2 and not line.lstrip().startswith("#"):
            out[parts[0]] = parts[1]
    return out


def pass_max_days(fs: ImageFS):
    if "etc/login.defs" not in fs.files:
        return NA, "no /etc/login.defs"
    v = _login_defs(fs).get("PASS_MAX_DAYS")
    if v is None:
        return FAIL, "PASS_MAX_DAYS not set"
    return (PASS if int(v) <= 60 else FAIL), f"PASS_MAX_DAYS={v} (policy: 60 or less)"


def pass_min_days(fs: ImageFS):
    if "etc/login.defs" not in fs.files:
        return NA, "no /etc/login.defs"
    v = _login_defs(fs).get("PASS_MIN_DAYS", "0")
    return (PASS if int(v) >= 1 else FAIL), f"PASS_MIN_DAYS={v} (policy: 1 or more)"


def single_uid0(fs: ImageFS):
    users = [l.split(":") for l in fs.files.get("etc/passwd", "").splitlines() if l.count(":") >= 6]
    uid0 = [u[0] for u in users if u[2] == "0"]
    return (PASS if uid0 == ["root"] else FAIL), f"UID 0 accounts: {', '.join(uid0) or 'none'}"


def no_empty_passwords(fs: ImageFS):
    if "etc/shadow" not in fs.files:
        return NA, "no /etc/shadow"
    empty = [l.split(":")[0] for l in fs.files["etc/shadow"].splitlines()
             if l.count(":") >= 1 and l.split(":")[1] == ""]
    return (PASS if not empty else FAIL), f"empty password fields: {', '.join(empty) or 'none'}"


def system_accounts_no_shell(fs: ImageFS):
    bad = []
    for l in fs.files.get("etc/passwd", "").splitlines():
        u = l.split(":")
        if len(u) >= 7 and u[0] != "root" and u[2].isdigit() and int(u[2]) < 1000 \
                and not re.search(r"(nologin|false|sync|shutdown|halt)$", u[6]):
            bad.append(f"{u[0]}={u[6]}")
    return (PASS if not bad else FAIL), f"system accounts with a login shell: {', '.join(bad) or 'none'}"


def suid_inventory(fs: ImageFS):
    found = sorted(p for p, m in fs.modes.items()
                   if not p.endswith("/") and m & (stat.S_ISUID | stat.S_ISGID))
    extra = [p for p in found if p not in APPROVED_SUID]
    return (PASS if not extra else FAIL), f"{len(found)} setuid/setgid files; unapproved: {', '.join('/' + p for p in extra) or 'none'}"


def no_world_writable(fs: ImageFS):
    bad = sorted(p for p, m in fs.modes.items()
                 if m & stat.S_IWOTH and not (p.endswith("/") and m & stat.S_ISVTX)
                 and not p.startswith(WRITABLE_OK_PREFIXES))
    return (PASS if not bad else FAIL), f"world-writable paths: {', '.join('/' + p for p in bad[:5]) or 'none'}" + (" ..." if len(bad) > 5 else "")


def sshd_no_root_login(fs: ImageFS):
    conf = fs.files.get("etc/ssh/sshd_config")
    if conf is None:
        return NA, "sshd not installed"
    m = re.search(r"^\s*PermitRootLogin\s+(\S+)", conf, re.M)
    v = m.group(1) if m else "(default prohibit-password)"
    return (PASS if v == "no" else FAIL), f"PermitRootLogin {v}"


RULES = [
    Rule("BL-01", "IA-5", "MEDIUM", "Password maximum age is 60 days or less", pass_max_days),
    Rule("BL-02", "IA-5", "LOW", "Password minimum age is at least 1 day", pass_min_days),
    Rule("BL-03", "AC-6", "HIGH", "Only root has UID 0", single_uid0),
    Rule("BL-04", "IA-5", "HIGH", "No account has an empty password", no_empty_passwords),
    Rule("BL-05", "CM-7", "MEDIUM", "System accounts have no login shell", system_accounts_no_shell),
    Rule("BL-06", "AC-6", "MEDIUM", "Only approved setuid/setgid programs", suid_inventory),
    Rule("BL-07", "CM-6", "MEDIUM", "No world-writable files outside temp directories", no_world_writable),
    Rule("BL-08", "AC-17", "HIGH", "SSH root login disabled", sshd_no_root_login),
]


def evaluate(asset: str, fs: ImageFS) -> tuple[list[dict], list[Finding]]:
    results, findings = [], []
    for rule in RULES:
        status, evidence = rule.check(fs)
        results.append({"asset": asset, "rule": rule.id, "control": rule.control,
                        "title": rule.title, "status": status, "evidence": evidence})
        if status == FAIL:
            findings.append(Finding(asset=asset, source="baseline", rule_id=rule.id,
                                    severity=rule.severity, title=rule.title,
                                    package=f"NIST 800-53 {rule.control}", detail=evidence))
    return results, findings
