#!/usr/bin/env bash
# Runs scan.sh against test/mock_api.py for each scenario and checks the exit code.
set -u
here="$(cd "$(dirname "$0")" && pwd)"; fails=0
run() { # scenario key expected_exit
  SCENARIO=$1 python3 "$here/mock_api.py" 8765 & pid=$!; sleep 1
  STRATUM_API_URL=http://127.0.0.1:8765 STRATUM_API_KEY=$2 SCAN_PATH="$here" TIMEOUT=30 POLL_INTERVAL=1 \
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

# Fix PR: bumps requirements.txt on stratum-fix/<head branch> and opens a PR into the head branch
ws=$(mktemp -d); log=$(mktemp); printf 'PyYAML==5.3\nrequests==2.31.0\n' > "$ws/requirements.txt"
echo '{"pull_request":{"number":7,"head":{"ref":"feature","sha":"headsha","repo":{"full_name":"o/r"}}}}' > "$event"
fixrun() { # expected_exit [env...]: runs scan.sh on $ws with the pip scenario
  local want=$1; shift
  : > "$log"; env SCENARIO=pip GH_LOG="$log" "$@" python3 "$here/mock_api.py" 8765 & pid=$!; sleep 1
  (cd "$ws" && env "$@" STRATUM_API_URL=http://127.0.0.1:8765 GITHUB_API_URL=http://127.0.0.1:8765 STRATUM_GITHUB_TOKEN=t \
    GITHUB_EVENT_PATH="$event" GITHUB_REPOSITORY=o/r GITHUB_SHA=mergesha STRATUM_COMMENT=false \
    STRATUM_API_KEY=sk_stratum_test SCAN_PATH=. TIMEOUT=30 POLL_INTERVAL=1 bash "$here/../scan.sh") >/tmp/out.txt 2>&1; got=$?
  kill $pid; wait $pid 2>/dev/null
  [ $got -eq "$want" ] || { echo "FAIL fix run: exit $got, want $want"; cat /tmp/out.txt; return 1; }
}
check() { # name python_assertion_on_calls
  if python3 -c "import json,sys,base64; calls=[json.loads(l) for l in open(sys.argv[1])]; assert $2, calls" "$log"; then echo "ok   $1"
  else echo "FAIL $1"; cat /tmp/out.txt; fails=1; fi
}
fixrun 1 STRATUM_FIX_PR=true || fails=1
check "fix pr: requirements bumped on the fix branch" \
  'any(c["method"]=="PUT" and c["path"]=="/repos/o/r/contents/requirements.txt" and c["body"]["branch"]=="stratum-fix/feature" and base64.b64decode(c["body"]["content"]).decode()=="PyYAML==5.4\nrequests==2.31.0\n" and c["body"]["sha"]=="blob1" for c in calls)'
check "fix pr: branch created from the head commit" \
  'any(c["method"]=="POST" and c["path"]=="/repos/o/r/git/refs" and c["body"]=={"ref":"refs/heads/stratum-fix/feature","sha":"headsha"} for c in calls)'
check "fix pr: opened into the head branch" \
  'any(c["method"]=="POST" and c["path"]=="/repos/o/r/pulls" and c["body"]["base"]=="feature" and c["body"]["head"]=="stratum-fix/feature" and "CVE-2020-14343" in c["body"]["body"] for c in calls)'
check "fix pr: scanned branch never written" \
  'len(calls) > 3 and all(c["method"]=="GET" or "stratum-fix/feature" in json.dumps(c) for c in calls)'
grep -q 'Fix pull request: .*/o/r/pull/9' /tmp/out.txt && echo "ok   fix pr: link printed" || { echo "FAIL fix pr: link"; cat /tmp/out.txt; fails=1; }
fixrun 1 || fails=1
check "fix pr: off by default" 'calls == []'
fixrun 1 STRATUM_FIX_PR=true FIX_PR_403=1 || fails=1
grep -q '::warning::Could not open the fix pull request' /tmp/out.txt && echo "ok   fix pr: refused -> warning, same exit" \
  || { echo "FAIL fix pr: refused"; cat /tmp/out.txt; fails=1; }
exit $fails
