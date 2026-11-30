#!/usr/bin/env bash
# Start the lab's deliberately unapproved service: cleartext HTTP on 127.0.0.1:8080.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p data
if [ -f data/lab-http.pid ] && kill -0 "$(cat data/lab-http.pid)" 2>/dev/null; then
  echo "lab HTTP service already running"; exit 0
fi
.venv/bin/python -m http.server 8080 --bind 127.0.0.1 --directory targets >data/lab-http.log 2>&1 &
echo $! > data/lab-http.pid
echo "lab HTTP service on 127.0.0.1:8080 (pid $!)"
