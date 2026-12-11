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

# UNKNOWN ranks as LOW so fail_on: low still catches it
JQ_RANK='def rank: {"CRITICAL":4,"HIGH":3,"MEDIUM":2,"LOW":1,"UNKNOWN":1,"NONE":0}[ascii_upcase] // error("unknown severity: \(.)");'

# apply_ignores: moves the vulnerabilities listed in IGNORE ("CVE-1, GHSA-x:2027-01-31", optional expiry date,
# inclusive) from .vulnerabilities to .ignored. An expired entry stops applying; a malformed one is an error.
apply_ignores() {
  jq --arg ignore "${IGNORE:-}" --arg today "$(date -u +%F)" '
    ($ignore | [splits("[\\s,]+")] | map(select(. != ""))
     | map(if test("^[A-Za-z0-9._-]+(:[0-9]{4}-[0-9]{2}-[0-9]{2})?$") then split(":") | {id: .[0], until: .[1]}
           else error("invalid ignore entry: \(.) (expected ID or ID:YYYY-MM-DD)") end)
     | map(select(.until == null or .until >= $today))) as $rules
    | (if type == "object" then . else error("result is not an object") end)
    | (.vulnerabilities // []) as $v
    | .ignored = [$v[] | . as $x | ($rules | map(select(.id == $x.id)) | first) as $r | select($r) | . + {ignored_until: $r.until}]
    | .vulnerabilities = [$v[] | . as $x | select(any($rules[]; .id == $x.id) | not)]'
}

# gate: reads the scan result JSON on stdin, prints a summary, exits 1 unless it ends in GATE=PASS.
# Fails closed: bad JSON or an unexpected shape makes jq error, so no GATE=PASS line is printed.
gate() {
  local out
  out=$(jq -r --arg fail_on "$FAIL_ON" --arg secrets "$FAIL_ON_SECRETS" "$JQ_RANK"'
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

# report: reads the scan result JSON on stdin, prints a Markdown report. $1 = pass|fail, $2 = scan URL.
# Values come from the scanned code, so they go in code spans with ` | and newlines removed: no HTML, links or @mentions.
report() {
  jq -r --arg fail_on "$FAIL_ON" --arg secrets "$FAIL_ON_SECRETS" --arg gate "$1" --arg url "$2" "$JQ_RANK"'
    def code: tostring | gsub("[`|\r\n]"; " ") | "`\(.)`";
    (.vulnerabilities // []) as $v
    | (.secrets // []) as $s
    | ($fail_on | rank) as $min
    | [$v[] | select($min > 0 and (.severity | rank) >= $min)] as $blocking
    | def n($sev): [$v[] | select(.severity | ascii_upcase == $sev)] | length;
    [ "<!-- stratum-scan -->",
      (if $gate == "pass" then "### ✅ Stratum: passed" else "### ❌ Stratum: failed" end),
      "",
      "| Critical | High | Medium | Low | Secrets |",
      "|---:|---:|---:|---:|---:|",
      "| \(n("CRITICAL")) | \(n("HIGH")) | \(n("MEDIUM")) | \(n("LOW")) | \($s | length) |",
      (if ($blocking | length) > 0 then
        "", "**Findings at or above \($fail_on)**", "",
        "| Severity | ID | Package | Installed | Fixed in |", "|---|---|---|---|---|",
        ($blocking[:20][] | "| \(.severity | ascii_upcase) | \(.id | code) | \(.pkg_name | code) | \(.installed_version | code) | \(.fixed_version // "no fix" | code) |"),
        (if ($blocking | length) > 20 then "", "…and \(($blocking | length) - 20) more in the full report." else empty end)
       else empty end),
      (if (.ignored // []) != [] then
        "", "**Ignored** (\(.ignored | length), \("`ignore`") input)", "",
        "| Severity | ID | Package | Until |", "|---|---|---|---|",
        (.ignored[:20][] | "| \(.severity | ascii_upcase) | \(.id | code) | \(.pkg_name | code) | \(.ignored_until // "no expiry") |")
       else empty end),
      (if ($s | length) > 0 then
        "", "**Secrets** (values are never shown)\(if $secrets == "true" then "" else ", not blocking" end)", "",
        "| Detector | Location |", "|---|---|",
        ($s[:20][] | "| \(.detector_name | code) | \("\(.file_path // ""):\(.line_number // "")" | code) |")
       else empty end),
      "",
      "Blocking: \([(if $min > 0 then "\($fail_on | ascii_downcase) and above" else empty end), (if $secrets == "true" then "secrets" else empty end)] | if length == 0 then "nothing" else join(", ") end). [Full report](\($url))"
    ] | join("\n")'
}

# comment_on_pr: posts the report file $1 on the pull request, or updates the previous Stratum comment.
# Never fails the check: forks and read-only tokens only get a warning.
comment_on_pr() {
  [ "${STRATUM_COMMENT:-true}" = true ] || return 0
  [ -n "${STRATUM_GITHUB_TOKEN:-}" ] && [ -f "${GITHUB_EVENT_PATH:-}" ] || return 0
  local pr api body id
  pr=$(jq -r '.pull_request.number // empty' "$GITHUB_EVENT_PATH" 2>/dev/null) || return 0
  [ -n "$pr" ] || return 0
  api="${GITHUB_API_URL:-https://api.github.com}/repos/$GITHUB_REPOSITORY/issues"
  local auth=(-H "Authorization: Bearer $STRATUM_GITHUB_TOKEN" -H "Accept: application/vnd.github+json")
  body=$(jq -Rs '{body: .}' "$1")
  # shortcut: only the first 100 comments are searched, a longer thread gets a new comment
  id=$(curl -fsS "${auth[@]}" "$api/$pr/comments?per_page=100" \
    | jq -r '[.[] | select(.body | startswith("<!-- stratum-scan -->"))][0].id // empty') || id=""
  if [ -n "$id" ]; then
    curl -fsS -o /dev/null -X PATCH "${auth[@]}" "$api/comments/$id" -d "$body"
  else
    curl -fsS -o /dev/null -X POST "${auth[@]}" "$api/$pr/comments" -d "$body"
  fi || echo "::warning::Could not comment on the pull request: give the job 'pull-requests: write' permission, or set comment: false."
}

# Version order and PEP 503 names, shared by fix_bumps and fix_text
JQ_PIP='def ver: [splits("[.+-]") | tonumber? // .];
  def norm: ascii_downcase | gsub("[-_.]+"; "-");'

# fix_bumps: reads the scan result JSON on stdin, prints [{name, from, to, ids}]: one bump per package and installed
# version. Per CVE the smallest listed fix above the installed version, per package the highest of those.
# Names and versions that are not plain package/version strings are dropped: they get written into files.
fix_bumps() {
  jq -c "$JQ_PIP"'
    [(.vulnerabilities // [])[]
     | select((.pkg_name | type) == "string" and (.pkg_name | test("^[A-Za-z0-9][A-Za-z0-9._-]*$"))
              and (.installed_version | type) == "string" and (.fixed_version | type) == "string")
     | .installed_version as $i
     | {name: .pkg_name, from: $i, id,
        to: ([.fixed_version | splits("\\s*,\\s*")] | map(select(test("^[0-9][A-Za-z0-9.+!-]*$") and ver > ($i | ver))) | sort_by(ver) | first)}
     | select(.to)]
    | group_by([(.name | norm), .from])
    | map({name: .[0].name, from: .[0].from, to: (map(.to) | max_by(ver)), ids: (map(.id | tostring) | unique)})'
}

# fix_text: reads a requirements file on stdin, prints {text, applied}. Only "name==installed" pins change; extras,
# markers, comments and line endings stay. A file with --hash is left alone: new hashes would be needed.
fix_text() {
  jq -Rsc --argjson bumps "$1" "$JQ_PIP"'
    if test("--hash") then {text: ., applied: []} else
    split("\n")
    | map(. as $l
      | ([capture("^(?<pre>\\s*(?<name>[A-Za-z0-9][A-Za-z0-9._-]*)\\s*(\\[[^\\]]*\\])?\\s*==\\s*)(?<v>[A-Za-z0-9.+!-]+)(?<rest>(\\s|;|#).*)?$")] | .[0]) as $m # null when no pin
      | (if $m then first($bumps[] | select((.name | norm) == ($m.name | norm) and .from == $m.v)) // null else null end) as $b
      | if $b then {l: ($m.pre + $b.to + ($m.rest // "")), b: $b} else {l: $l} end)
    | {text: (map(.l) | join("\n")), applied: [.[].b // empty]} end'
}

# gh_api: METHOD PATH [JSON] on this repository's GitHub API; fails on HTTP errors.
gh_api() {
  curl -fsS -X "$1" -H "Authorization: Bearer $STRATUM_GITHUB_TOKEN" -H "Accept: application/vnd.github+json" \
    "${GITHUB_API_URL:-https://api.github.com}/repos/$GITHUB_REPOSITORY/$2" ${3:+-d "$3"}
}

# fix_pr: opens, or updates, one pull request that bumps vulnerable pins in requirements*.txt to their fixed version.
# $1 = scan result file. The commits go to stratum-fix/<branch>, never to the scanned branch itself; the pull
# request targets the scanned branch (on a pull request, its head branch). Uses the GitHub API only, no git push.
# Every step returns 1 on error: the caller turns that into a warning, the check result stays as it is.
fix_pr() {
  [ "${STRATUM_FIX_PR:-false}" = true ] || return 0
  [ -n "${STRATUM_GITHUB_TOKEN:-}" ] && [ -n "${GITHUB_REPOSITORY:-}" ] && [ -f "${GITHUB_EVENT_PATH:-}" ] \
    || { echo "fix_pr: skipped, it needs GitHub Actions"; return 0; }
  local bumps base sha head_repo branch f got new path i n=0 applied='[]' files=() blobs=() pr body
  bumps=$(fix_bumps < "$1") || return 1
  [ "$(jq length <<<"$bumps")" -gt 0 ] || { echo "fix_pr: no finding has a fixed version"; return 0; }
  # on a pull request the checkout is a merge commit: build on the head commit instead
  base=$(jq -r '.pull_request.head.ref // empty' "$GITHUB_EVENT_PATH") || return 1
  sha=$(jq -r '.pull_request.head.sha // empty' "$GITHUB_EVENT_PATH") || return 1
  head_repo=$(jq -r '.pull_request.head.repo.full_name // empty' "$GITHUB_EVENT_PATH") || return 1
  if [ -z "$base" ]; then
    [ "${GITHUB_REF_TYPE:-}" = branch ] || { echo "fix_pr: skipped, not a branch"; return 0; }
    base=$GITHUB_REF_NAME sha=$GITHUB_SHA head_repo=$GITHUB_REPOSITORY
  fi
  [ "$head_repo" = "$GITHUB_REPOSITORY" ] || { echo "fix_pr: skipped, the pull request comes from a fork"; return 0; }
  case "$base" in stratum-fix/*) echo "fix_pr: skipped on a fix branch"; return 0 ;; esac
  branch="stratum-fix/$base"

  # 1. candidate files from the checkout, contents from the API at the base commit
  while IFS= read -r f; do
    path=${f#./}; path=${path#"${GITHUB_WORKSPACE:-.}/"}
    got=$(gh_api GET "contents/$path?ref=$sha") || continue # not in the base commit
    new=$(jq -r .content <<<"$got" | base64 -d | fix_text "$bumps") || return 1
    [ "$(jq '.applied | length' <<<"$new")" -gt 0 ] || continue
    jq -j .text <<<"$new" > "$work/fix$n"
    files+=("$path"); blobs+=("$(jq -r .sha <<<"$got")"); n=$((n + 1))
    applied=$(jq -c --argjson a "$(jq -c .applied <<<"$new")" '. + $a | unique' <<<"$applied")
  done < <(find "$SCAN_PATH" -name 'requirements*.txt' -not -path '*/node_modules/*' -not -path '*/.git/*' 2>/dev/null)
  [ "$n" -gt 0 ] || { echo "fix_pr: no pinned requirements*.txt dependency to bump"; return 0; }

  # 2. reset the fix branch to the base commit, then one commit per file
  gh_api POST git/refs "$(jq -nc --arg r "refs/heads/$branch" --arg s "$sha" '{ref: $r, sha: $s}')" >/dev/null \
    || gh_api PATCH "git/refs/heads/$branch" "$(jq -nc --arg s "$sha" '{sha: $s, force: true}')" >/dev/null || return 1
  for i in "${!files[@]}"; do
    gh_api PUT "contents/${files[$i]}" "$(jq -nc --arg m "fix(deps): bump vulnerable dependencies in ${files[$i]}" \
      --arg c "$(base64 < "$work/fix$i" | tr -d '\n')" --arg s "${blobs[$i]}" --arg b "$branch" \
      '{message: $m, content: $c, sha: $s, branch: $b}')" >/dev/null || return 1
  done

  # 3. one open pull request per fix branch: update its description, or open it
  body=$(jq -r --arg files "${files[*]}" '
    def code: tostring | gsub("[`|\r\n]"; " ") | "`\(.)`";
    ["<!-- stratum-fix -->", "Stratum found vulnerable dependencies with a fixed version and bumped them in \($files | code).", "",
     "| Package | From | To | Fixes |", "|---|---|---|---|",
     (.[] | "| \(.name | code) | \(.from | code) | \(.to | code) | \(.ids | map(code) | join(" ")) |"),
     "", "Check that your tests pass before merging: a new version can change behaviour."] | join("\n")' <<<"$applied") || return 1
  pr=$(gh_api GET "pulls?state=open&head=${GITHUB_REPOSITORY%%/*}:$branch" | jq -r '.[0].number // empty') || return 1
  if [ -n "$pr" ]; then
    gh_api PATCH "pulls/$pr" "$(jq -nc --arg b "$body" '{body: $b}')" >/dev/null || return 1
  else
    pr=$(gh_api POST pulls "$(jq -nc --arg h "$branch" --arg b "$base" --arg body "$body" \
      '{title: "Stratum: bump vulnerable dependencies", head: $h, base: $b, body: $body}')" | jq -r .number) || return 1
  fi
  echo "Fix pull request: ${GITHUB_SERVER_URL:-https://github.com}/$GITHUB_REPOSITORY/pull/$pr"
  echo "fix_pr=$pr" >> "${GITHUB_OUTPUT:-/dev/null}"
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
  FAIL_ON=HIGH
  md=$(echo '{"vulnerabilities":[{"id":"CVE-1","pkg_name":"a|b`<img>","installed_version":"1","severity":"HIGH"}],"secrets":[{"detector_name":"AWS","raw_secret":"AKIA_DO_NOT_PRINT","file_path":"x.env","line_number":3}]}' | report fail https://x/scans/1)
  grep -q '^<!-- stratum-scan -->$' <<<"$md" || { echo "FAIL: report marker missing"; exit 1; }
  grep -q 'Stratum: failed' <<<"$md" || { echo "FAIL: report verdict missing"; exit 1; }
  # shellcheck disable=SC2016 # literal backticks: Markdown code spans
  grep -qF '| HIGH | `CVE-1` | `a b <img>` |' <<<"$md" || { echo "FAIL: finding row not escaped"; exit 1; }
  # shellcheck disable=SC2016
  grep -qF '| `AWS` | `x.env:3` |' <<<"$md" || { echo "FAIL: secret row missing"; exit 1; }
  grep -q AKIA_DO_NOT_PRINT <<<"$md" && { echo "FAIL: raw secret in report"; exit 1; }
  out=$(echo '{}' | report pass u); grep -q 'Stratum: passed' <<<"$out" || { echo "FAIL: clean report"; exit 1; }
  grep -q 'Blocking: high and above, secrets\.' <<<"$md" || { echo "FAIL: footer"; exit 1; }
  FAIL_ON=NONE FAIL_ON_SECRETS=false; out=$(echo '{}' | report pass u); grep -q 'Blocking: nothing\.' <<<"$out" || { echo "FAIL: footer none"; exit 1; }
  FAIL_ON=HIGH FAIL_ON_SECRETS=true
  two='{"vulnerabilities":[{"id":"CVE-1","pkg_name":"a","installed_version":"1","severity":"HIGH"},{"id":"CVE-2","pkg_name":"b","installed_version":"1","severity":"HIGH"}]}'
  IGNORE="CVE-1, CVE-2:2999-01-01"; echo "$two" | apply_ignores | gate >/dev/null || { echo "FAIL: ignored findings must not block"; exit 1; }
  IGNORE="CVE-1 CVE-2:2000-01-01"; echo "$two" | apply_ignores | gate >/dev/null && { echo "FAIL: expired ignore must block"; exit 1; }
  IGNORE="CVE-1"
  out=$(echo "$two" | apply_ignores | report fail u)
  # shellcheck disable=SC2016
  grep -qF '| HIGH | `CVE-1` | `a` | no expiry |' <<<"$out" || { echo "FAIL: ignored row"; echo "$out"; exit 1; }
  IGNORE="CVE-1;rm"; echo "$two" | apply_ignores >/dev/null 2>&1 && { echo "FAIL: malformed ignore must error"; exit 1; }
  IGNORE=""; echo "$two" | apply_ignores | jq -e '.ignored == [] and (.vulnerabilities | length) == 2' >/dev/null || { echo "FAIL: empty ignore"; exit 1; }
  # fix_pr: bumps and the requirements rewrite
  vulns='{"vulnerabilities":[{"id":"CVE-A","pkg_name":"PyYAML","installed_version":"5.3","fixed_version":"5.4","severity":"HIGH"},
    {"id":"CVE-B","pkg_name":"pyyaml","installed_version":"5.3","fixed_version":"5.3.1","severity":"HIGH"},
    {"id":"CVE-C","pkg_name":"Django","installed_version":"3.2.1","fixed_version":"4.2.2, 3.2.20","severity":"HIGH"},
    {"id":"CVE-D","pkg_name":"lodash","installed_version":"1","severity":"HIGH"},
    {"id":"CVE-E","pkg_name":"evil","installed_version":"1","fixed_version":"2\\n--index-url x","severity":"HIGH"}]}'
  bumps=$(echo "$vulns" | fix_bumps)
  jq -e 'length == 2 and (.[] | select(.name == "Django") | .to == "3.2.20") and (.[] | select(.name == "PyYAML") | .to == "5.4" and .ids == ["CVE-A","CVE-B"])' <<<"$bumps" >/dev/null \
    || { echo "FAIL: fix_bumps $bumps"; exit 1; }
  req=$(printf 'pyYAML == 5.3 ; python_version>"3"\r\ndjango[argon2]==3.2.1 # web\nDjango>=3.2.1\nrequests==2.31.0\n')
  want=$(printf 'pyYAML == 5.4 ; python_version>"3"\r\ndjango[argon2]==3.2.20 # web\nDjango>=3.2.1\nrequests==2.31.0\n')
  out=$(printf '%s\n' "$req" | fix_text "$bumps")
  [ "$(jq -j .text <<<"$out")" = "$want" ] || { echo "FAIL: fix_text"; jq -j .text <<<"$out"; exit 1; }
  jq -e '.applied | length == 2' <<<"$out" >/dev/null || { echo "FAIL: fix_text applied"; exit 1; }
  printf 'PyYAML==5.3 --hash=sha256:abc\n' | fix_text "$bumps" | jq -e '.applied == [] and .text == "PyYAML==5.3 --hash=sha256:abc\n"' >/dev/null || { echo "FAIL: hashed file must stay"; exit 1; }
  echo "self-test OK"; exit 0
fi

: "${STRATUM_API_KEY:?STRATUM_API_KEY is empty: add it as a repository secret}"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
archive="$work/source.zip"
repo="${GITHUB_REPOSITORY:-source}" # unset outside GitHub (GitLab, Jenkins, Azure)
(cd "$SCAN_PATH" && zip -qr "$archive" . -x '.git/*' '*/node_modules/*' 'node_modules/*')
echo "Uploading $(du -h "$archive" | cut -f1) to $API_URL"

# 1. Submit (wait=false: the API's blocking mode outlasts Cloudflare's 100 s proxy limit)
code=$(curl -sS -o "$work/submit.json" -w '%{http_code}' -X POST "$API_URL/api/scan/ci" \
  -H "X-API-Key: $STRATUM_API_KEY" \
  -F "file=@$archive;filename=${repo//\//_}.zip" \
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
scan_url="${STRATUM_CONSOLE_URL:-https://console.stratum-app.com}/scans/$scan_id"
echo "Report: $scan_url"
jq '.result' "$work/status.json" | apply_ignores > "$work/result.json" || { echo "::error::Could not apply the ignore list"; exit 1; }
if gate < "$work/result.json"; then verdict=pass; else verdict=fail; fi
echo "result=$verdict" >> "${GITHUB_OUTPUT:-/dev/null}"
# the report is extra: if it cannot be built, the gate verdict above still stands
if report "$verdict" "$scan_url" < "$work/result.json" > "$work/report.md"; then
  [ -n "${GITHUB_STEP_SUMMARY:-}" ] && cat "$work/report.md" >> "$GITHUB_STEP_SUMMARY"
  comment_on_pr "$work/report.md"
fi
fix_pr "$work/result.json" || echo "::warning::Could not open the fix pull request: give the job 'contents: write' and 'pull-requests: write', and turn on Settings > Actions > General > 'Allow GitHub Actions to create and approve pull requests'."
if [ "$verdict" = fail ]; then
  echo "::error::Stratum gate failed: findings at or above $FAIL_ON"
  exit 1
fi
