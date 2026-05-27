#!/usr/bin/env bash
# Demo: SQLAlchemy 1.x out of support (endoflife.date-style feed).
# Usage: ./demo/send-eol.sh [--base-url URL]

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "$SCRIPT_DIR/send-event.sh" --payload "$SCRIPT_DIR/payloads/eol-sqlalchemy.json" "$@"
