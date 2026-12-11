#!/usr/bin/env bash
# Runs scan.sh against test/mock_api.py for each scenario and checks the exit code.
set -u
here="$(cd "$(dirname "$0")" && pwd)"; fails=0
run() { # scenario key expected_exit
  SCENARIO=$1 python3 "$here/mock_api.py" 8765 & pid=$!; sleep 1
  STRATUM_API_URL=http://127.0.0.1:8765 STRATUM_API_KEY=$2 SCAN_PATH="$here" TIMEOUT=30 POLL_INTERVAL=1 GITHUB_REPOSITORY=o/r \
    bash "$here/../scan.sh" >/tmp/out.txt 2>&1; got=$?
  kill $pid; wait $pid 2>/dev/null
  if [ $got -eq "$3" ]; then echo "ok   $1 (exit $got)"; else echo "FAIL $1: exit $got, want $3"; cat /tmp/out.txt; fails=1; fi
}
run clean  sk_stratum_test 0
run vuln   sk_stratum_test 1
run failed sk_stratum_test 1
run clean  sk_stratum_bad  1

# PR comment: the report is posted to the pull request named in the event file
event=$(mktemp); comment=$(mktemp); echo '{"pull_request":{"number":7}}' > "$event"
SCENARIO=vuln COMMENT_OUT="$comment" python3 "$here/mock_api.py" 8765 & pid=$!; sleep 1
STRATUM_API_URL=http://127.0.0.1:8765 GITHUB_API_URL=http://127.0.0.1:8765 STRATUM_GITHUB_TOKEN=t GITHUB_EVENT_PATH="$event" \
  STRATUM_API_KEY=sk_stratum_test SCAN_PATH="$here" TIMEOUT=30 POLL_INTERVAL=1 GITHUB_REPOSITORY=o/r bash "$here/../scan.sh" >/tmp/out.txt 2>&1
kill $pid; wait $pid 2>/dev/null
if grep -q 'Stratum: failed' "$comment" && grep -qF '`CVE-2021-23337`' "$comment"; then echo "ok   pr comment"; else echo "FAIL pr comment"; cat /tmp/out.txt "$comment"; fails=1; fi
exit $fails
