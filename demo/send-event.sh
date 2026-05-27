#!/usr/bin/env bash
# Sends a security webhook event to dep-guard (simulates upstream scanner / NVD feed delivery).
#
# Low-level: POST a payload file to dep-guard. Prefer send-cve.sh / send-eol.sh for demos.
# Usage:
#   ./demo/send-event.sh --payload ./demo/payloads/cve-critical.json
#   ./demo/send-event.sh --payload ./demo/payloads/eol-sqlalchemy.json --base-url http://localhost:3000
#
# Environment overrides: PAYLOAD, BASE_URL (both required unless passed as flags)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PAYLOAD="${PAYLOAD:-}"
BASE_URL="${BASE_URL:-http://localhost:3000}"

usage() {
  echo "Usage: $0 [--payload PATH] [--base-url URL]" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --payload)
      [[ $# -ge 2 ]] || usage
      PAYLOAD="$2"
      shift 2
      ;;
    --base-url)
      [[ $# -ge 2 ]] || usage
      BASE_URL="$2"
      shift 2
      ;;
    -h|--help)
      usage
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage
      ;;
  esac
done

if [[ -z "$PAYLOAD" ]]; then
  echo "Usage: $0 --payload PATH [--base-url URL]" >&2
  echo "  Or use: ./demo/send-cve.sh | ./demo/send-eol.sh" >&2
  exit 1
fi

if [[ ! -f "$PAYLOAD" ]]; then
  echo "Payload file not found: $PAYLOAD" >&2
  exit 1
fi

if ! command -v curl >/dev/null 2>&1; then
  echo "curl is required but not installed." >&2
  exit 1
fi

META="$(python3 - "$PAYLOAD" <<'PY'
import json, sys
path = sys.argv[1]
with open(path, encoding="utf-8") as f:
    event = json.load(f)
label = event.get("cve_id") if event.get("type") == "CVE" else f"{event.get('package', '?')} EOL"
source = event.get("source") or "unknown"
print(f"{source}\t{event.get('type', '?')}\t{label}\t{event.get('package', '?')}")
PY
)"

IFS=$'\t' read -r SOURCE EVENT_TYPE LABEL PACKAGE <<<"$META"

echo ""
echo "dep-guard webhook delivery"
echo "  source   : $SOURCE"
echo "  event    : $EVENT_TYPE - $LABEL"
echo "  package  : $PACKAGE"
echo "  endpoint : $BASE_URL/webhook"
echo ""

RESPONSE_FILE="$(mktemp)"
HTTP_CODE="$(curl -sS -w "%{http_code}" -o "$RESPONSE_FILE" \
  -X POST "$BASE_URL/webhook" \
  -H "Content-Type: application/json" \
  --data-binary "@$PAYLOAD")"

cleanup() {
  rm -f "$RESPONSE_FILE"
}
trap cleanup EXIT

if [[ "$HTTP_CODE" == "202" ]]; then
  echo "Accepted (202)"
  if [[ -s "$RESPONSE_FILE" ]]; then
    cat "$RESPONSE_FILE"
    echo ""
  fi
  echo ""
  echo "Follow orchestration: docker compose logs -f"
  echo ""
  exit 0
fi

echo "Request failed (HTTP $HTTP_CODE)" >&2
if [[ -s "$RESPONSE_FILE" ]]; then
  cat "$RESPONSE_FILE" >&2
  echo "" >&2
fi

if [[ "$HTTP_CODE" == "000" ]]; then
  echo "Is dep-guard running? Try: docker compose up" >&2
fi

exit 1
