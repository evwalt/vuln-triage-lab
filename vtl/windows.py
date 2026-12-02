"""Windows security baseline check on settings exported by scripts/collect-windows.ps1.

Each rule is a CIS-style hardening check mapped to a NIST SP 800-53 control. A failed or
missing setting becomes a "windows-baseline" finding, so it is prioritized, tracked
across runs, and verified closed by the next export like any other finding.
"""

import json
from pathlib import Path

from .models import Finding

# rule id, NIST control, severity, title, check(settings) -> bool (True = pass)
RULES = [
    ("WIN-01", "IA-5", "MEDIUM", "Minimum password length is 14 or more",
     lambda s: (s.get("min_password_length") or 0) >= 14),
    ("WIN-02", "AC-7", "MEDIUM", "Account lockout after 1 to 5 failed attempts",
     lambda s: 1 <= (s.get("lockout_threshold") or 0) <= 5),
    ("WIN-03", "AC-2", "MEDIUM", "Guest account disabled", lambda s: s.get("guest_enabled") is False),
    ("WIN-04", "CM-7", "HIGH", "SMBv1 server protocol disabled", lambda s: s.get("smb1_enabled") is False),
    ("WIN-05", "SC-7", "HIGH", "Firewall enabled on Domain, Private, and Public profiles",
     lambda s: all((s.get("firewall_enabled") or {}).get(p) is True for p in ("Domain", "Private", "Public"))),
    ("WIN-06", "IA-2", "HIGH", "RDP requires Network Level Authentication", lambda s: s.get("rdp_nla_required") is True),
    ("WIN-07", "CM-7", "MEDIUM", "LLMNR disabled", lambda s: s.get("llmnr_disabled") is True),
    ("WIN-08", "SI-3", "HIGH", "Defender real-time protection on", lambda s: s.get("defender_realtime") is True),
    ("WIN-09", "SC-28", "HIGH", "BitLocker protection on the OS drive", lambda s: s.get("bitlocker_os_protection") == "On"),
]


def evaluate(path: Path) -> tuple[str, list[dict], list[Finding]]:
    """Returns (host, per-rule results, findings for failed rules)."""
    s = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    host = s["host"]
    results, findings = [], []
    for rule, control, sev, title, check in RULES:
        ok = bool(check(s))
        results.append({"asset": host, "rule": rule, "control": control, "title": title,
                        "status": "pass" if ok else "fail", "evidence": ""})
        if not ok:
            findings.append(Finding(asset=host, source="windows-baseline", rule_id=rule, severity=sev,
                                    title=title, package=host, fixed="configuration change",
                                    detail=f"NIST SP 800-53 {control}"))
    return host, results, findings
