# Vulnerability Triage Lab

Vulnerability Triage Lab scans Linux images, application dependencies, and host ports, then checks configurations against security baselines. It ranks findings by risk, verifies remediation across scan runs, and reports the results to leadership.

## Overview

Scanners can produce thousands of findings. The lab identifies which findings need immediate action, verifies which fixes worked, and documents the findings that remain open.

## Architecture

1. **Asset scanning.** The pipeline scans each asset in `targets/inventory.toml`.
   - [Trivy](https://trivy.dev) pulls Debian container images directly from the registry without a Docker daemon. It scans OS packages and bundled language libraries, and checks image configuration for issues such as running as root.
   - `trivy fs` scans `requirements.txt` for vulnerabilities in third-party libraries.
   - [Nmap](https://nmap.org) scans host TCP ports with `-sT -sV` for service and version detection. The pipeline parses the XML output and flags open ports the inventory does not approve, as well as cleartext protocols. When Nmap is unavailable, a built-in Python TCP connect scanner collects service banners.
   - The filesystem baseline (`vtl/baseline.py`) applies SCAP-style pass/fail rules mapped to NIST SP 800-53 controls. It checks password aging, a single UID 0 account, empty passwords, login shells on system accounts, the approved setuid/setgid list, world-writable files, and SSH root login. The lab reads image layers from the registry and applies OCI whiteouts.
2. **Risk prioritization.** The pipeline assigns each finding a priority (`vtl/prioritize.py`).
   - P1 requires immediate action and covers findings in the [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog, fixable critical findings on exposed assets, and unapproved cleartext services.
   - P2 is due in the current patch cycle.
   - P3 requires tracking and a compensating control.
   - P4 follows the routine patch cycle.
3. **Remediation tracking.** SQLite stores findings across runs (`vtl/store.py`). When a finding is absent from a later scan of the same asset, the pipeline marks it fixed in that run. This produces counts of closed and new findings per run. The exceptions table records risk acceptances with a compensating control, an approver, and an expiry date.
4. **AI-assisted triage.** For P1 through P3 findings without a vendor fix, Claude drafts a risk summary, an exploit precondition, a compensating control, and a recommended action (`vtl/triage.py`). The API constrains the output to a JSON schema, and Pydantic validates it again before storage. The output is a draft for analyst review. Exception approval is manual.
5. **Tenable Nessus import.** The importer (`vtl/nessus.py`, `python -m vtl import-nessus FILE --run LABEL`) reads `.nessus` (NessusClientData_v2) files and applies the same KEV prioritization and run tracking. It creates one finding per CVE, or one per plugin when the export lists no CVE, and skips informational items. It checks coverage against the host inventory (`targets/nessus/inventory.toml`) and records each gap as a finding. Gaps include an inventoried host missing from the scan, a host scanned without credentials, and a discovered host absent from the inventory (an unmanaged asset).
6. **SIEM export.** The exporter (`vtl/siem.py`, `python -m vtl siem --run LABEL [--url URL]`) writes one JSON event per new, still-open, or closed finding in the run to a `.jsonl` file. Each event includes priority, KEV status, fix availability, and exception status. With `--url`, the exporter sends the events as NDJSON in an HTTP POST to a collector and uses the bearer token from `VTL_SIEM_TOKEN`.
7. **Windows baseline assessment.** A read-only PowerShell script (`scripts/collect-windows.ps1`) exports a host's password and lockout policy, Guest account, SMBv1, firewall profiles, RDP Network Level Authentication, LLMNR, Defender real-time protection, and BitLocker status. The assessor (`vtl/windows.py`, `python -m vtl assess-windows FILE --run LABEL`) applies nine CIS-style rules mapped to NIST SP 800-53. Each failure becomes a tracked finding, and the next export verifies closure.
8. **ServiceNow incident tracking.** The integration (`vtl/servicenow.py`, `python -m vtl servicenow --run LABEL --instance URL`) creates one incident through the Table API per P1 finding or coverage gap. It assigns the incident to the asset owner's group and uses the finding key as the correlation ID. Reruns avoid duplicate incidents. Resolution requires a later run to confirm the finding is gone.
9. **SLA aging.** The aging report (`vtl/aging.py`, `python -m vtl aging --db DB`) shows how many days each finding has been open, the overdue count by owner group, and each group's oldest finding. The lab's SLA is 15 days for P1, 30 for P2, 90 for P3, and 180 for P4.
10. **Remediation reporting.** The report (`reports/report.md`) includes open findings by severity and priority, KEV and fixable counts, baseline compliance, closed and new findings since the last run, a per-asset table with owners, the P1 list, baseline evidence, draft triage, and exceptions awaiting approval.

### Detection rules and alert tuning

The SIEM-style rules in `detections/rules.toml` evaluate the event feed from `vtl siem` for open CISA KEV findings, open high-priority findings, unapproved network services, scan coverage gaps, and new baseline failures. Each tuned rule retains its original version for comparison. `python -m vtl detect <feed.jsonl>...` runs both rule sets and verifies that the tuned rules alert on every open P1 finding. Each finding generates at most one alert, from the most severe matching rule.

## Design decisions

- **Exploit activity takes precedence over severity.** CISA KEV status outranks CVSS. An actively exploited medium-severity finding takes precedence over a critical finding without known exploitation. Exposure and fix availability then guide the response.
- **Findings without a fix need a compensating control.** A high-severity finding without a fixed version becomes P3 and is a candidate for a compensating control or a time-limited exception with a named approver.
- **Finding identity is stable across runs.** Asset, source, rule, and component identify a finding. The pipeline verifies remediation by comparing successive scans of the same asset, independently of ticket status.
- **Port scans stay within the lab.** The port scan is scoped to the lab range on localhost. Images come from a public registry.
- **AI output is validated twice.** The API enforces the JSON response schema, and local validation rejects out-of-range values. The pipeline counts and skips refused or incomplete responses.

## Getting started

### Prerequisites

- Python 3.12+
- `trivy` on PATH
- Optional `nmap` on PATH or configured with `NMAP=/path/to/nmap`
- Network access to Docker Hub and cisa.gov

### Install, run, and test

```sh
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
scripts/demo.sh                  # before scan, remediation, after scan, report
.venv/bin/python -m pytest -q
.venv/bin/python scripts/measure.py
```

`demo.sh` starts a cleartext HTTP service on the unapproved port at 127.0.0.1:8080 and scans the initial state. It stops the service and scans again after each image moves to its patched base and the dependency pins move to current releases.

### Run AI triage

Run `.venv/bin/python -m vtl triage` to generate triage drafts. The lab uses the Anthropic API when `ANTHROPIC_API_KEY` is set. Otherwise, it runs the Claude Code CLI (`claude -p` with the same JSON schema and no tools). The default model is `claude-opus-5-5`. Set `VTL_MODEL` to override it.

### Run the Nessus import and SIEM export

```sh
.venv/bin/python -m vtl import-nessus targets/nessus/sample-before.nessus --run before
.venv/bin/python -m vtl siem --run before --db data/nessus.db
.venv/bin/python -m vtl import-nessus targets/nessus/sample-after.nessus --run after
.venv/bin/python -m vtl siem --run after --db data/nessus.db
```

## Results

### Vulnerability scanning and remediation

The 2026-11-29 run used Trivy 0.76.2 (vulnerability DB updated 2026-11-30 01:09 UTC) and Nmap 7.993 on macOS 13.7 (x86_64). It covered four assets, including two Debian images, one dependency manifest, and the lab host.

| | Before | After remediation |
|---|---|---|
| Open findings | 1,381 | 653 |
| P1 (fix now) | 14 (1.0% of raw findings) | 0 |
| Critical / high | 26 / 411 | 4 / 139 |
| CISA KEV | CVE-2023-4911 (glibc) on 2 images | none |
| Fixable now | 443 | 28 |
| Baseline compliance | 57.1% | 71.4% |
| Closed since previous run | n/a (first scan) | 798 |

- **Prioritization.** Of 1,381 raw findings, 14 were P1. They included the KEV-listed glibc flaw on both images, fixable critical findings in libexpat, GnuTLS, Kerberos, and PyYAML on exposed assets, and the unapproved cleartext HTTP port. Nmap identified Python SimpleHTTPServer 0.6 on port 8080 with `-sV`.
- **Remediation.** Upgrading the base images from Debian 11 to Debian 12 and updating the dependency pins closed 798 findings, including every P1. The upgrade removed the setgid `/usr/bin/wall` from the scanned images, which improved baseline compliance.
- **Open findings.** Most remaining findings were Debian packages awaiting fixes (P3/P4), the expected state between updates. Password aging still fails the baseline because the base images leave it unset.

Results change as the vulnerability database updates.

### Windows baseline assessment

The synthetic fixtures `targets/windows/ws-north-12-before.json` and `-after.json` match the export format of `collect-windows.ps1`. The collector has passed a PowerShell 7 syntax check. Execution on a Windows host remains pending.

Before hardening, 2 of 9 checks passed, producing 7 findings. These included enabled SMBv1, a disabled Public firewall profile, disabled RDP NLA, and disabled BitLocker. After hardening, 9 of 9 checks passed and all 7 findings closed.

### Nessus import and SIEM export

The synthetic importer fixtures `targets/nessus/sample-before.nessus` and `sample-after.nessus` use the Nessus v2 export format. They model four Northern-site hosts, including a Windows server, a Windows workstation, a Cisco switch, and a printer, and contain real CISA KEV CVEs. The results below are from 2026-12-01.

| | Before | After |
|---|---|---|
| Hosts scanned with credentials | 2 of 4 | 4 of 4 |
| P1 (fix now) | 4 (PrintNightmare, Zerologon, EternalBlue, Cisco IOS XE Web UI) | 0 |
| Coverage gaps | 3: one host never scanned, one uncredentialed, one unmanaged printer | 1: the unmanaged printer, still open until verified removed |
| SIEM events | 10 new | 6 closed, 4 open |

### Detection and alert tuning

The alert counts below are recorded in `reports/detect.txt`.

| Feed | Untuned alerts | Tuned alerts | Open P1 findings missed |
|---|---|---|---|
| Container images, after remediation | 143 | 12 | 0 of 0 |
| Nessus import, before remediation | 8 | 7 | 0 of 4 (all CISA KEV) |

Tuning narrowed the severity rule from “any open high or critical finding” to “open P1 or P2 finding with a fix available.” Unfixable and low-priority findings remain in the aging report, keeping the alert queue focused on findings that meet the tuned criteria.

### AI triage validation

In the 2026-11-30 run, validation passed responses for 8 findings and caught 6 answers that exceeded field length limits.

## Roadmap

- Move AI triage from the Claude Code CLI to the API with a structured-output schema.
- Connect the ServiceNow integration, tested against a local Table API mock, to a live instance. Connect the SIEM feed, tested against a local HTTP collector, to Microsoft Sentinel or Splunk.
- Add authenticated host scanning. Windows endpoints and network devices currently come in through Nessus exports.
- Load official DISA STIG or CIS content through OpenSCAP alongside the baseline mapped to NIST SP 800-53.
- Add SYN scans, OS detection, and NSE scripts to the Nmap stage.
- Add detection rules for authentication and network logs, and deliver alerts to a live SIEM.
