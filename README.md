# vuln-triage-lab

A small vulnerability management pipeline: scan Linux images, application dependencies, and a host's open ports, check configuration against a baseline, rank findings by real risk, track remediation across scan runs, and report the results to leadership.

Scanners produce thousands of findings. The job is deciding which few to fix first, proving they got fixed, and writing up the rest. That is what this lab does.

## What it does

1. **Scans** each asset in `targets/inventory.toml`:
   - Linux container images (Debian), for OS packages and bundled language libraries, with [Trivy](https://trivy.dev), pulled straight from the registry with no Docker daemon. Trivy also checks the image config, for example whether it runs as root.
   - Application dependencies (`requirements.txt`) with `trivy fs`, for third-party library vulnerabilities.
   - A host's TCP ports with [Nmap](https://nmap.org) (`-sT -sV`, service and version detection, XML output parsed), flagging any open port the inventory does not approve and any cleartext protocol. A built-in Python connect scan with banner grab runs when Nmap is not installed.
   - A configuration baseline on each image's filesystem (`vtl/baseline.py`): SCAP-style pass/fail rules mapped to NIST SP 800-53 controls (password aging, single UID 0, empty passwords, login shells on system accounts, an approved setuid/setgid list, world-writable files, SSH root login). Image layers are read from the registry with OCI whiteouts applied.
2. **Prioritizes** every finding (`vtl/prioritize.py`):
   - P1 means fix now: the finding is in the [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog, is a fixable critical on an exposed asset, or is an unapproved cleartext service.
   - P2 means this patch cycle.
   - P3 means track it and apply a compensating control.
   - P4 means the routine patch cycle.
3. **Tracks** findings in SQLite across runs (`vtl/store.py`). A finding missing from a later scan of the same asset is marked fixed in that run, which gives closed and new counts per run. An exceptions table records risk acceptances with a compensating control, an approver, and an expiry date.
4. **Triages with AI** (`vtl/triage.py`) the P1 to P3 findings that have no vendor fix. Claude drafts a risk summary, the exploit precondition, a compensating control, and a recommended action. The API constrains the output to a JSON schema, and Pydantic validates it again before anything is stored. Output is a draft for an analyst, never an automatic exception.
5. **Imports Tenable Nessus exports** (`vtl/nessus.py`, `python -m vtl import-nessus FILE --run LABEL`): reads `.nessus` (NessusClientData_v2) files into the same KEV prioritization and run tracking, one finding per CVE (or per plugin when no CVE is listed), skipping informational items. It also checks scan coverage against a host inventory (`targets/nessus/inventory.toml`) and records each gap as a finding: an inventoried host missing from the scan, a host scanned without credentials, or a host the scan found that no inventory lists (an unmanaged asset).
6. **Exports to a SIEM** (`vtl/siem.py`, `python -m vtl siem --run LABEL [--url URL]`): writes one JSON event per finding that is new, still open, or closed in the run, with priority, KEV status, fix availability, and exception status, to a `.jsonl` file. With `--url`, it POSTs the events as NDJSON to an HTTP collector, with a bearer token from `VTL_SIEM_TOKEN`.
7. **Checks Windows hosts against a security baseline** (`scripts/collect-windows.ps1`, `vtl/windows.py`, `python -m vtl assess-windows FILE --run LABEL`): a read-only PowerShell script exports a host's password and lockout policy, Guest account, SMBv1, firewall profiles, RDP Network Level Authentication, LLMNR, Defender real-time protection, and BitLocker status. Nine CIS-style rules mapped to NIST SP 800-53 score the export, and each failure becomes a tracked finding that the next export verifies closed.
8. **Opens and resolves ServiceNow incidents** (`vtl/servicenow.py`, `python -m vtl servicenow --run LABEL --instance URL`): one incident per P1 finding or coverage gap through the Table API, assigned to the asset owner's group with the finding key as its correlation ID. An incident is resolved only when a later run shows the finding gone, and reruns never open duplicates.
9. **Reports aging against an SLA** (`vtl/aging.py`, `python -m vtl aging --db DB`): days open per finding, SLA by priority (P1 15 days, P2 30, P3 90, P4 180, this lab's policy), and overdue counts and the oldest finding by owner group.
10. **Reports** (`reports/report.md`): open findings by severity and priority, KEV count, fixable count, baseline compliance, closed and new findings since the last run, a per-asset table with owners, the P1 list, baseline evidence, draft triage, and exceptions awaiting approval.

## Design decisions

- **Priority beats raw severity.** The CISA KEV catalog outranks CVSS: a medium that is exploited in the wild matters more than a critical nobody exploits. Exposure and fix availability come next, because they decide what to do, not only how bad the finding is.
- **No fix means a compensating control, not a dead end.** A high-severity finding with no fixed version becomes P3, a candidate for a compensating control or a time-limited exception with a named approver.
- **A finding's identity is asset, source, rule, and component.** Remediation is measured by what disappears between runs on the same asset, not by trusting a ticket's status.
- **The lab never touches anything outside it.** The port scan covers only the lab range on localhost. Images come from a public registry.
- **AI output is constrained twice.** The API's JSON schema keeps the shape. Local validation rejects anything out of range. A refused or incomplete response is counted and skipped.

## Run it

Requirements: Python 3.12+, `trivy` on PATH, optionally `nmap` (on PATH or `NMAP=/path/to/nmap`), and network access to Docker Hub and cisa.gov.

```sh
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
scripts/demo.sh                  # before scan, remediation, after scan, report
.venv/bin/python -m pytest -q
.venv/bin/python scripts/measure.py
```

`demo.sh` starts a cleartext HTTP service on 127.0.0.1:8080 (the unapproved port), scans the "before" state, stops the service, and rescans the "after" state, where each image moves to its patched base and the dependency pins move to current releases. AI triage runs with `.venv/bin/python -m vtl triage`. It uses the Anthropic API when `ANTHROPIC_API_KEY` is set, and otherwise the Claude Code CLI (`claude -p` with the same JSON schema and no tools). The model is `claude-opus-5-5` by default, overridable with `VTL_MODEL`.

## Measured results

Run on 2026-11-29 with Trivy 0.76.2 (vulnerability DB updated 2026-11-30 01:09 UTC) and Nmap 7.993, on macOS 13.7 (x86_64). The four assets are two Debian images, one dependency manifest, and the lab host.

| | Before | After remediation |
|---|---|---|
| Open findings | 1,381 | 653 |
| P1 (fix now) | 14 (1.0% of raw findings) | 0 |
| Critical / high | 26 / 411 | 4 / 139 |
| CISA KEV | CVE-2023-4911 (glibc) on 2 images | none |
| Fixable now | 443 | 28 |
| Baseline compliance | 57.1% | 71.4% |
| Closed since previous run | n/a (first scan) | 798 |

- **Prioritization:** 1,381 raw findings came down to 14 P1 items. They are the KEV-listed glibc flaw on both images, fixable criticals in libexpat, GnuTLS, and Kerberos plus PyYAML on exposed assets, and the unapproved cleartext HTTP port (Nmap `-sV`: Python SimpleHTTPServer 0.6 on 8080).
- **Remediation:** moving the bases from Debian 11 to Debian 12 and updating the pins closed 798 findings and every P1. The setgid `/usr/bin/wall` left with Debian 11, which raised baseline compliance.
- **What remains:** the open findings after remediation are mostly Debian packages with no fix released yet (P3/P4), which is the normal steady state. Password aging still fails the baseline because base images don't set it.

Results change as the vulnerability database updates.

### Windows baseline (synthetic export)

`targets/windows/ws-north-12-before.json` and `-after.json` are **synthetic** exports in the shape `collect-windows.ps1` writes; the script is syntax-checked with PowerShell 7 but has not run on a real Windows host. Before: 2 of 9 checks pass (7 findings, including SMBv1 on, Public firewall off, no RDP NLA, BitLocker off). After hardening: 9 of 9 pass, and all 7 findings close.

### Nessus import and SIEM export (synthetic sample)

`targets/nessus/sample-before.nessus` and `sample-after.nessus` are **synthetic** files in the Nessus v2 export format, written to exercise the importer. They are not output from a real Nessus scan. They model four Northern-site hosts (a Windows server, a Windows workstation, a Cisco switch, and a printer) with real CISA KEV CVEs. Run on 2026-12-01:

| | Before | After |
|---|---|---|
| Hosts scanned with credentials | 2 of 4 | 4 of 4 |
| P1 (fix now) | 4 (PrintNightmare, Zerologon, EternalBlue, Cisco IOS XE Web UI) | 0 |
| Coverage gaps | 3: one host never scanned, one uncredentialed, one unmanaged printer | 1: the unmanaged printer, still open until verified removed |
| SIEM events | 10 new | 6 closed, 4 open |

```sh
.venv/bin/python -m vtl import-nessus targets/nessus/sample-before.nessus --run before
.venv/bin/python -m vtl siem --run before --db data/nessus.db
.venv/bin/python -m vtl import-nessus targets/nessus/sample-after.nessus --run after
.venv/bin/python -m vtl siem --run after --db data/nessus.db
```

## Not built

- AI triage has run through the Claude Code CLI, not the API path. In the 2026-11-30 run, 8 findings passed validation and 6 were rejected; the logged rejections were answers over the field length limits, which the API schema doesn't set, so Pydantic catches them.
- No authenticated host scanning of its own, no agents. Windows endpoints and network devices appear only through imported Nessus exports, and the included exports are synthetic. Enterprise tools (Tenable, Defender, Tanium, Rapid7, Qualys, SCCM, Intune) do the scanning at scale.
- The ServiceNow integration is tested against a local mock of the Table API, not a live instance.
- The SIEM export is a JSON event feed tested against a local HTTP collector. It has not been connected to a live SIEM such as Microsoft Sentinel or Splunk.
- The baseline is a hand-written subset mapped to NIST SP 800-53. It is not an official DISA STIG or CIS profile, and it does not consume SCAP content (no OpenSCAP).
- Nmap runs as an unprivileged connect scan (`-sT`) on the lab range only. No SYN scans, OS detection, or NSE scripts.

## Detection rules and alert tuning

`detections/rules.toml` holds SIEM-style detection rules over the event feed that `vtl siem` exports: open CISA KEV findings, open high-priority findings, unapproved network services, scan coverage gaps, and new baseline failures. Each tuned rule keeps its first, untuned version for comparison. `python -m vtl detect <feed.jsonl>...` runs both sets and checks that tuning dropped no event that must alert (every open P1 finding). Each finding raises at most one alert, from the most severe matching rule.

Results on this lab's feeds (`reports/detect.txt`):

| Feed | Untuned alerts | Tuned alerts | Open P1 findings missed |
|---|---|---|---|
| Container images, after remediation | 143 | 12 | 0 of 0 |
| Nessus import, before remediation | 8 | 7 | 0 of 4 (all CISA KEV) |

The main change: "any open high or critical finding" became "open P1 or P2 finding with a fix available", so that unfixable and low-priority findings stay in the aging report instead of the alert queue. Not built: rules over authentication or network logs (this lab has none), and alert delivery to a real SIEM.
