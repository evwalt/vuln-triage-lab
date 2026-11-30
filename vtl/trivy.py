"""Run Trivy and normalize its JSON into Findings.

Images are pulled straight from the registry by Trivy (no Docker daemon). Dependency
manifests are scanned with `trivy fs`, which reads lockfiles and requirements files.
"""

import json
import subprocess
from pathlib import Path

from .models import Finding


def run_trivy(kind: str, target: str, out: Path) -> dict:
    """kind: "image" or "deps". Writes raw JSON to `out` and returns it parsed."""
    out.parent.mkdir(parents=True, exist_ok=True)
    if kind == "image":
        cmd = ["trivy", "image", "--quiet", "--format", "json", "--scanners", "vuln",
               "--image-config-scanners", "misconfig", "--output", str(out), target]
    elif kind == "deps":
        # trivy fs wants a directory; scan only the named manifest by skipping its siblings.
        path = Path(target)
        skip = [str(p) for p in path.parent.iterdir() if p.is_file() and p != path]
        cmd = ["trivy", "fs", "--quiet", "--format", "json", "--scanners", "vuln",
               "--output", str(out), str(path.parent)]
        for s in skip:
            cmd += ["--skip-files", s]
    else:
        raise ValueError(f"unknown kind {kind}")
    subprocess.run(cmd, check=True)
    return json.loads(out.read_text())


def parse(asset: str, report: dict) -> list[Finding]:
    findings: list[Finding] = []
    for result in report.get("Results") or []:
        source = "trivy-os" if result.get("Class") == "os-pkgs" else "trivy-lang"
        for v in result.get("Vulnerabilities") or []:
            findings.append(Finding(
                asset=asset,
                source=source,
                rule_id=v["VulnerabilityID"],
                severity=(v.get("Severity") or "UNKNOWN").upper(),
                title=(v.get("Title") or v["VulnerabilityID"])[:200],
                package=v.get("PkgName", ""),
                installed=v.get("InstalledVersion", ""),
                fixed=v.get("FixedVersion", "") or "",
                detail=result.get("Target", ""),
                refs=tuple((v.get("References") or [])[:3]),
            ))
        for m in result.get("Misconfigurations") or []:
            if m.get("Status") != "FAIL":
                continue
            findings.append(Finding(
                asset=asset,
                source="image-config",
                rule_id=m.get("AVDID") or m.get("ID", "misconfig"),
                severity=(m.get("Severity") or "UNKNOWN").upper(),
                title=m.get("Title", ""),
                package="image config",
                detail=m.get("Resolution", ""),
            ))
    # Trivy can list the same CVE twice for one package (several binaries); keep one.
    unique = {f.key: f for f in findings}
    return list(unique.values())
