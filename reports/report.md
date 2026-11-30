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

- **web-api CVE-2023-45853** (zlib1g): CVE-2023-45853 is an integer overflow in minizip's zipOpenNewFileInZip4_6, an add-on in zlib's contrib/ folder. Debian's zlib1g library most likely doesn't include it, so this is probably a scanner false positive on python:3.12-slim-bookworm, even though the asset is exposed. Precondition: The web-api would have to load a minizip library (libminizip1 or a copy bundled in a wheel) and write ZIP entries with filenames, comments or extra fields an attacker controls. Python's own zipfile module doesn't use minizip. Compensating control: Probably none needed. First check that the image has no libminizip package and no .so file containing zipOpenNewFileInZip; if one is found and the API builds ZIPs from user input, limit filename, comment and extra-field lengths before archiving. Recommended: accept-risk-with-expiry (confidence medium, claude-opus-5-5 (claude-cli)).
- **worker CVE-2023-45853** (zlib1g): CVE-2023-45853 is in zlib's optional minizip add-on (zipOpenNewFileInZip4_6), not the core library in zlib1g. On Debian 12, minizip is usually a separate package, so this finding on the worker is probably a false positive for zlib1g. Precondition: The worker would have to include and use minizip (for example the libminizip1 package or a bundled copy) to create zip files. An attacker would also have to control an oversized filename, comment or extra field in a zip entry the worker writes. Compensating control: Check that the worker image has no libminizip package and no bundled minizip, and that the worker doesn't create zip files from untrusted input. If it does, limit the length of filenames, comments and extra fields before they reach minizip. Recommended: accept-risk-with-expiry (confidence medium, claude-opus-5-5 (claude-cli)).
- **web-api CVE-2026-53615** (bsdutils): The flaw is in util-linux's DOS (MBR) partition-table parser, which comes from the same source package as bsdutils. It was found in the python:3.12-slim-bookworm base image of web-api. A web API container is unlikely to parse partition tables, but the finding data doesn't show whether web-api ever handles disk images or block devices. Precondition: An attacker needs a crafted disk image or block device to be parsed by util-linux code (libblkid/libfdisk, e.g. blkid, fdisk or mount) inside the container. In practice that requires the container to have device access or for the app to process untrusted disk images. Compensating control: Run the container unprivileged, with no host devices mounted, no CAP_SYS_ADMIN and a read-only root filesystem, and confirm that web-api never passes user-supplied files to blkid, fdisk or mount. bsdutils is an Essential package in Debian, so removing it isn't practical. Rebuild the image once Debian publishes a fixed util-linux. Recommended: apply-compensating-control (confidence medium, claude-opus-5-5 (claude-cli)).
- **web-api CVE-2026-78410** (bsdutils): The flaw is in util-linux mount's handling of restricted bind mounts with X-mount.owner/group/mode. The flagged binary package, bsdutils, comes from the same util-linux source but probably doesn't contain the vulnerable mount code. In a python:3.12-slim-bookworm API container the practical risk is likely low, but I'm inferring that from the title because the finding has no runtime details. Precondition: A local attacker would need to run mount inside the container, either through a setuid mount binary with user-mountable fstab entries that use X-mount.* options, or with CAP_SYS_ADMIN. The attacker would also need control over the bind-mount source path. Compensating control: Run web-api as a non-root user, without --privileged or CAP_SYS_ADMIN, and with no-new-privileges. Also consider stripping the setuid bit from mount/umount in the image, since the API doesn't need them. Recommended: apply-compensating-control (confidence medium, claude-opus-5-5 (claude-cli)).
- **web-api CVE-2026-41992** (gzip): CVE-2026-41992 is a global buffer overflow in the LZH decompression code of the gzip 1.12-1 binary in the Debian 12 base image used by web-api. It can disclose memory contents. Python's own gzip and zlib modules don't use this binary, so the risk only applies if the app or its tooling runs the gzip command-line tool. Precondition: An attacker must get crafted LZH-format input decompressed by the gzip, gunzip or zcat command inside the container, for example through a subprocess call on an uploaded file. The finding data doesn't show whether web-api ever does this. Compensating control: Confirm that web-api never runs gzip, gunzip or zcat on input from users or other external sources, and block it if it does. If it isn't needed at runtime, consider removing gzip in a multi-stage or distroless final image, keeping in mind that gzip is an Essential package in Debian. Recommended: needs-analyst (confidence medium, claude-opus-5-5 (claude-cli)).
- **web-api CVE-2026-53615** (libblkid1): libblkid1 comes with the Debian 12 base layer of python:3.12-slim-bookworm, and the overflow is in its DOS partition table parser. A Python web API would not normally probe partition tables, so the vulnerable code is likely never reached in this container. That is an inference, because the finding doesn't show how the app behaves. Precondition: An attacker must get a crafted disk image or block device probed by libblkid inside the container, for example through blkid, mount, or a loop-mounted upload. A request to the web API alone can't trigger it unless the app does that kind of processing. Compensating control: Confirm that web-api never handles user-supplied disk images or block devices. Run the container non-privileged, without CAP_SYS_ADMIN and without host /dev or loop devices mapped in. libblkid1 is an essential Debian package, so removing it isn't practical; rebuild when Debian ships a fixed version. Recommended: apply-compensating-control (confidence medium, claude-opus-5-5 (claude-cli)).
- **web-api CVE-2025-7458** (libsqlite3-0): The finding shows a critical SQLite integer overflow in libsqlite3-0 3.40.1 inside the python:3.12-slim-bookworm base image of the internet-facing web-api. The library is present, but the finding doesn't show whether web-api loads SQLite at runtime, through Python's sqlite3 module or anything else. Precondition: For this class of SQLite flaw, an attacker usually has to get crafted SQL run by the library, through injection or a feature that accepts user-supplied queries. This is inferred and not confirmed by the finding, which doesn't show whether web-api uses SQLite or lets request data reach SQL. Compensating control: Pending analysis: if web-api doesn't use SQLite, record it as not reachable. If it does, use only parameterized queries, block user-supplied SQL or ORDER BY/expression lists, and limit query complexity at the input layer. Recommended: needs-analyst (confidence medium, claude-opus-5-5 (claude-cli)).
- **web-api CVE-2026-53613** (bsdutils): This is a local race (TOCTOU) in util-linux `mount`. The scanner flagged `bsdutils`, which comes from the same util-linux source package but, as far as I know, doesn't ship `mount` (Debian puts it in the separate `mount` package). So the vulnerable code may not be present or reachable in this python:3.12-slim-bookworm image, and the real risk is probably lower than HIGH; this needs checking. Precondition: An attacker must already be able to run code inside the web-api container. They would also need a privileged `mount` they can call (setuid-root or the process running as root with CAP_SYS_ADMIN) on a target path whose parent directories they can swap during the race. Compensating control: Run the container as a non-root user with `no-new-privileges` and all capabilities dropped, especially CAP_SYS_ADMIN. Also confirm with `dpkg -S /bin/mount` whether `mount` is in the image, and remove it or its setuid bit if the app doesn't need it. Recommended: apply-compensating-control (confidence medium, claude-opus-5-5 (claude-cli)).

## Exceptions requiring approval

None recorded.
