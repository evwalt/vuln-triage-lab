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
5. **Reports** (`reports/report.md`): open findings by severity and priority, KEV count, fixable count, baseline compliance, closed and new findings since the last run, a per-asset table with owners, the P1 list, baseline evidence, draft triage, and exceptions awaiting approval.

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

## Not built

- AI triage has run through the Claude Code CLI, not the API path. In the 2026-11-30 run, 8 findings passed validation and 6 were rejected; the logged rejections were answers over the field length limits, which the API schema doesn't set, so Pydantic catches them.
- No authenticated host scanning, no agents, no Windows endpoints, no network devices. Enterprise tools (Defender, Tanium, Rapid7, Qualys, SCCM, Intune) do this at scale.
- The baseline is a hand-written subset mapped to NIST SP 800-53. It is not an official DISA STIG or CIS profile, and it does not consume SCAP content (no OpenSCAP).
- Nmap runs as an unprivileged connect scan (`-sT`) on the lab range only. No SYN scans, OS detection, or NSE scripts.
