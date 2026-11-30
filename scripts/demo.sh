#!/usr/bin/env bash
# Full cycle: scan the "before" state, remediate, rescan, and write the report.
# Requires trivy on PATH. AI triage runs only if Anthropic credentials are configured.
set -euo pipefail
cd "$(dirname "$0")/.."
# Use Nmap when available (NMAP=/path/to/nmap or on PATH); otherwise the built-in connect scan runs.
[ -z "${NMAP:-}" ] && [ -x "$HOME/.local/share/nmap/bin/nmap" ] && export NMAP="$HOME/.local/share/nmap/bin/nmap"
rm -f data/vtl.db data/owners.json
scripts/dev_up.sh
.venv/bin/python -m vtl scan --run before
if [ -n "${ANTHROPIC_API_KEY:-}" ]; then .venv/bin/python -m vtl triage --limit 10; fi
scripts/dev_down.sh                      # remediation: stop the unapproved service
.venv/bin/python -m vtl scan --run after # remediation: patched images and dependency pins
.venv/bin/python -m vtl report
