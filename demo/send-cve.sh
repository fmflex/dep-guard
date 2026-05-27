#!/usr/bin/env bash
# Demo: critical CVE (pyarrow) from NVD-style feed.
# Usage: ./demo/send-cve.sh [--base-url URL]

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "$SCRIPT_DIR/send-event.sh" --payload "$SCRIPT_DIR/payloads/cve-critical.json" "$@"
