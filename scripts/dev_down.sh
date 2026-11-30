#!/usr/bin/env bash
# Stop the lab service (this is the "remediation" for the unapproved port).
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -f data/lab-http.pid ]; then
  kill "$(cat data/lab-http.pid)" 2>/dev/null || true
  rm -f data/lab-http.pid
  echo "lab HTTP service stopped"
fi
