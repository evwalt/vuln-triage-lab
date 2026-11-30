# Vulnerability management report

## Summary by scan run

| Metric | before | after |
|---|---|---|
| Open findings | 1381 | 653 |
| Critical / High | 26 / 411 | 4 / 139 |
| P1 (fix now) | 14 | 0 |
| P2 (this patch cycle) | 151 | 15 |
| P3 / P4 (track) | 276 / 940 | 130 / 508 |
| In CISA KEV | 4 | 0 |
| Fixable now | 443 | 28 |
| Baseline compliance | 57.1% | 71.4% |
| Closed since previous run | 0 | 798 |
| New since previous run | 1381 | 70 |

## Open by asset (latest run)

| Asset | Owner | Open | P1 | P2 | Fixable |
|---|---|---|---|---|---|
| web-api | App team | 397 | 0 | 9 | 17 |
| worker | Data team | 256 | 0 | 6 | 11 |

## P1 findings (latest run)

| Asset | Finding | Component | Fix | Why P1 |
|---|---|---|---|---|

## Configuration baseline (latest run)

| Asset | Rule | NIST 800-53 | Status | Evidence |
|---|---|---|---|---|
| web-api | BL-01 Password maximum age is 60 days or less | IA-5 | fail | PASS_MAX_DAYS=99999 (policy: 60 or less) |
| web-api | BL-02 Password minimum age is at least 1 day | IA-5 | fail | PASS_MIN_DAYS=0 (policy: 1 or more) |
| web-api | BL-03 Only root has UID 0 | AC-6 | pass | UID 0 accounts: root |
| web-api | BL-04 No account has an empty password | IA-5 | pass | empty password fields: none |
| web-api | BL-05 System accounts have no login shell | CM-7 | pass | system accounts with a login shell: none |
| web-api | BL-06 Only approved setuid/setgid programs | AC-6 | pass | 11 setuid/setgid files; unapproved: none |
| web-api | BL-07 No world-writable files outside temp directories | CM-6 | pass | world-writable paths: none |
| web-api | BL-08 SSH root login disabled | AC-17 | n/a | sshd not installed |
| worker | BL-01 Password maximum age is 60 days or less | IA-5 | fail | PASS_MAX_DAYS=99999 (policy: 60 or less) |
| worker | BL-02 Password minimum age is at least 1 day | IA-5 | fail | PASS_MIN_DAYS=0 (policy: 1 or more) |
| worker | BL-03 Only root has UID 0 | AC-6 | pass | UID 0 accounts: root |
| worker | BL-04 No account has an empty password | IA-5 | pass | empty password fields: none |
| worker | BL-05 System accounts have no login shell | CM-7 | pass | system accounts with a login shell: none |
| worker | BL-06 Only approved setuid/setgid programs | AC-6 | pass | 11 setuid/setgid files; unapproved: none |
| worker | BL-07 No world-writable files outside temp directories | CM-6 | pass | world-writable paths: none |
| worker | BL-08 SSH root login disabled | AC-17 | n/a | sshd not installed |

## Draft triage for findings with no fix (AI-assisted, analyst approval required)

None yet. Run `python -m vtl triage` with an Anthropic API key configured.

## Exceptions requiring approval

None recorded.
