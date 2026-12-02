"""Import Tenable Nessus scan exports (.nessus, NessusClientData_v2 XML).

Each ReportItem with severity 1 to 4 becomes a Finding: one per CVE, or one per plugin
when the item lists no CVE. Severity 0 (informational) is skipped. A patch publication
date marks the finding as fixable.

Coverage is checked against the expected host inventory, because a host that never
appears in the export, or appears only from an unauthenticated scan, is a blind spot:
- expected but absent from the export   -> "not-scanned" (HIGH)
- scanned without credentials            -> "uncredentialed-scan" (MEDIUM)
- in the export but not in the inventory -> "unmanaged-asset" (HIGH)
"""

import xml.etree.ElementTree as ET
from pathlib import Path

from .models import Finding

NESSUS_SEVERITY = {"4": "CRITICAL", "3": "HIGH", "2": "MEDIUM", "1": "LOW"}


def parse(path: Path) -> tuple[list[dict], list[Finding]]:
    """Returns (hosts, findings). Each host: name, ip, os, credentialed."""
    root = ET.parse(path).getroot()
    hosts, findings = [], []
    for host in root.iter("ReportHost"):
        props = {t.get("name"): (t.text or "") for t in host.iter("tag")}
        name = host.get("name", "")
        hosts.append({
            "name": name,
            "ip": props.get("host-ip", ""),
            "os": props.get("operating-system", ""),
            "credentialed": props.get("Credentialed_Scan", "false").lower() == "true",
        })
        for item in host.iter("ReportItem"):
            sev = NESSUS_SEVERITY.get(item.get("severity", "0"))
            if not sev:
                continue
            plugin = item.get("pluginID", "")
            port = f"{item.get('port', '0')}/{item.get('protocol', 'tcp')}"
            cves = [c.text for c in item.findall("cve") if c.text] or [f"NESSUS-{plugin}"]
            fixed = "patch available" if item.findtext("patch_publication_date") else ""
            for cve in cves:
                findings.append(Finding(
                    asset=name, source="nessus", rule_id=cve, severity=sev,
                    title=item.get("pluginName", ""), package=f"{name}:{port}",
                    fixed=fixed, detail=(item.findtext("solution") or "").strip(),
                    refs=(f"nessus-plugin:{plugin}",),
                ))
    return hosts, findings


def coverage(hosts: list[dict], expected: list[str]) -> list[Finding]:
    """Coverage gaps as findings, so they are prioritized and tracked like any other."""
    scanned = {h["name"]: h for h in hosts}
    gaps = []
    for name in expected:
        if name not in scanned:
            gaps.append(Finding(asset=name, source="coverage", rule_id="not-scanned", severity="HIGH",
                                title="Inventoried asset missing from the scan", package=name))
        elif not scanned[name]["credentialed"]:
            gaps.append(Finding(asset=name, source="coverage", rule_id="uncredentialed-scan",
                                severity="MEDIUM", package=name,
                                title="Scanned without credentials: missing patches go undetected"))
    for name in scanned:
        if name not in expected:
            gaps.append(Finding(asset=name, source="coverage", rule_id="unmanaged-asset", severity="HIGH",
                                title="Host found by the scan but absent from the inventory", package=name))
    return gaps
