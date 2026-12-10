#!/usr/bin/env bash
# Stratum CI scan: upload the checkout, wait for the result, fail on findings at or above FAIL_ON.
# Needs bash, curl, jq, zip (all preinstalled on GitHub's ubuntu-latest runners).
set -euo pipefail

API_URL="${STRATUM_API_URL:-https://api.stratum-app.com}"
API_URL="${API_URL%/}"
FAIL_ON="$(echo "${FAIL_ON:-high}" | tr '[:lower:]' '[:upper:]')"
FAIL_ON_SECRETS="${FAIL_ON_SECRETS:-true}"
TIMEOUT="${TIMEOUT:-600}"
SCAN_PATH="${SCAN_PATH:-.}"

case "$FAIL_ON" in CRITICAL|HIGH|MEDIUM|LOW|NONE) ;; *) echo "::error::fail_on must be critical, high, medium, low or none (got '$FAIL_ON')"; exit 2 ;; esac

# gate: reads the scan result JSON on stdin, prints a summary, exits 1 unless it ends in GATE=PASS.
# Fails closed: bad JSON or an unexpected shape makes jq error, so no GATE=PASS line is printed.
gate() {
  local out
  out=$(jq -r --arg fail_on "$FAIL_ON" --arg secrets "$FAIL_ON_SECRETS" '
    # UNKNOWN ranks as LOW so fail_on: low still catches it
    def rank: {"CRITICAL":4,"HIGH":3,"MEDIUM":2,"LOW":1,"UNKNOWN":1,"NONE":0}[ascii_upcase] // error("unknown severity: \(.)");
    (if type == "object" then . else error("result is not an object") end)
    | ($fail_on | rank) as $min
    | (.vulnerabilities // []) as $v
    | (.secrets // []) as $s
    | [$v[] | select($min > 0 and (.severity | rank) >= $min)] as $blocking
    | ($secrets == "true" and ($s | length) > 0) as $secret_fail
    | "Findings: critical=\([$v[]|select(.severity|ascii_upcase=="CRITICAL")]|length) high=\([$v[]|select(.severity|ascii_upcase=="HIGH")]|length) medium=\([$v[]|select(.severity|ascii_upcase=="MEDIUM")]|length) low=\([$v[]|select(.severity|ascii_upcase=="LOW")]|length) secrets=\($s|length)",
      ($blocking[:20][] | "  [\(.severity)] \(.id) \(.pkg_name) \(.installed_version) -> \(.fixed_version // "no fix") \(.file_path // "")"),
      # never print raw_secret: detector and location only
      ($s[:20][] | "  [SECRET] \(.detector_name) \(.file_path // ""):\(.line_number // "")"),
      (if ($blocking | length) > 0 or $secret_fail
       then "GATE=FAIL (\($blocking|length) findings >= \($fail_on), \(if $secret_fail then $s|length else 0 end) secrets)"
       else "GATE=PASS" end)
  ') || out="GATE=ERROR (could not read the scan result)"
  printf '%s\n' "$out"
  grep -qx 'GATE=PASS' <<<"$out"
}

# Self-test of the gate logic, no network: `scan.sh --self-test`
if [ "${1:-}" = "--self-test" ]; then
  sample='{"vulnerabilities":[{"id":"CVE-1","pkg_name":"a","installed_version":"1","severity":"HIGH"},{"id":"CVE-2","pkg_name":"b","installed_version":"1","severity":"LOW"}],"secrets":[]}'
  secret='{"vulnerabilities":[],"secrets":[{"detector_name":"AWS","verified":true,"raw_secret":"AKIA_DO_NOT_PRINT","file_path":"x.env","line_number":3}]}'
  FAIL_ON=HIGH;     echo "$sample" | gate >/dev/null && { echo "FAIL: HIGH should block"; exit 1; }
  FAIL_ON=CRITICAL; echo "$sample" | gate >/dev/null || { echo "FAIL: CRITICAL should pass"; exit 1; }
  FAIL_ON=NONE;     echo "$sample" | gate >/dev/null || { echo "FAIL: NONE should pass"; exit 1; }
  FAIL_ON=CRITICAL; echo "$secret" | gate >/dev/null && { echo "FAIL: secret should block"; exit 1; }
  out=$(echo "$secret" | gate || true)
  grep -q AKIA_DO_NOT_PRINT <<<"$out" && { echo "FAIL: raw secret printed"; exit 1; }
  grep -q 'SECRET\] AWS x.env:3' <<<"$out" || { echo "FAIL: secret location not shown"; exit 1; }
  FAIL_ON_SECRETS=false; echo "$secret" | gate >/dev/null || { echo "FAIL: secrets off should pass"; exit 1; }
  FAIL_ON_SECRETS=true
  echo '{}' | gate >/dev/null || { echo "FAIL: empty result should pass"; exit 1; }
  FAIL_ON=LOW; echo '{"vulnerabilities":[{"id":"X","pkg_name":"p","installed_version":"1","severity":"UNKNOWN"}]}' | gate >/dev/null && { echo "FAIL: UNKNOWN should block at low"; exit 1; }
  FAIL_ON=HIGH
  echo '{"vulnerabilities":[{"severity":null}]}' | gate >/dev/null && { echo "FAIL: null severity must fail closed"; exit 1; }
  echo 'not json' | gate >/dev/null && { echo "FAIL: bad JSON must fail closed"; exit 1; }
  echo 'null' | gate >/dev/null && { echo "FAIL: null result must fail closed"; exit 1; }
  echo "self-test OK"; exit 0
fi

: "${STRATUM_API_KEY:?STRATUM_API_KEY is empty: add it as a repository secret}"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
archive="$work/source.zip"
(cd "$SCAN_PATH" && zip -qr "$archive" . -x '.git/*' '*/node_modules/*' 'node_modules/*')
echo "Uploading $(du -h "$archive" | cut -f1) to $API_URL"

# 1. Submit (wait=false: the API's blocking mode outlasts Cloudflare's 100 s proxy limit)
code=$(curl -sS -o "$work/submit.json" -w '%{http_code}' -X POST "$API_URL/api/scan/ci" \
  -H "X-API-Key: $STRATUM_API_KEY" \
  -F "file=@$archive;filename=${GITHUB_REPOSITORY//\//_}.zip" \
  -F scan_type=CODE -F wait=false) || { echo "::error::Stratum API unreachable at $API_URL"; exit 1; }
if [ "$code" != 200 ]; then echo "::error::Scan submit failed (HTTP $code): $(head -c 300 "$work/submit.json")"; exit 1; fi
scan_id=$(jq -er .scan_id "$work/submit.json") || { echo "::error::No scan_id in response"; exit 1; }
echo "Scan $scan_id queued"
echo "scan_id=$scan_id" >> "${GITHUB_OUTPUT:-/dev/null}"

# 2. Poll until COMPLETED / FAILED / timeout. Any failure fails the check (fail closed).
deadline=$(( $(date +%s) + TIMEOUT ))
while :; do
  if [ "$(date +%s)" -ge "$deadline" ]; then echo "::error::Scan $scan_id did not finish within ${TIMEOUT}s"; exit 1; fi
  sleep "${POLL_INTERVAL:-5}"
  code=$(curl -sS -o "$work/status.json" -w '%{http_code}' "$API_URL/api/status/$scan_id" \
    -H "Authorization: Bearer $STRATUM_API_KEY") || { echo "status request failed, retrying"; continue; }
  case "$code" in 200) ;; 5??|429) echo "HTTP $code, retrying"; continue ;; *) echo "::error::Status check failed (HTTP $code)"; exit 1 ;; esac
  status=$(jq -r '.status // "" | ascii_upcase' "$work/status.json")
  echo "status: $status"
  case "$status" in
    COMPLETED) break ;;
    FAILED) echo "::error::Stratum reported the scan as FAILED"; exit 1 ;;
  esac
done

# 3. Gate
jq -e '.result | type == "object"' "$work/status.json" >/dev/null || { echo "::error::Scan completed without a result"; exit 1; }
echo "Console: https://console.stratum-app.com"
if jq '.result' "$work/status.json" | gate; then
  echo "result=pass" >> "${GITHUB_OUTPUT:-/dev/null}"
else
  echo "result=fail" >> "${GITHUB_OUTPUT:-/dev/null}"
  echo "::error::Stratum gate failed: findings at or above $FAIL_ON"
  exit 1
fi
