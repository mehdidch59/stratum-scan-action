# Stratum Security Scan (GitHub Action)

Scans your repository with [Stratum](https://stratum-app.com) on every pull request (dependency CVEs with Trivy, SAST with Semgrep, secrets with TruffleHog) and fails the check when it finds anything at or above the severity you choose. Make the check required in branch protection to block the merge.

## Install

1. In the [Stratum console](https://console.stratum-app.com), copy your API key (`sk_stratum_...`).
2. Add it to the repository as a secret named `STRATUM_API_KEY`:
   ```sh
   gh secret set STRATUM_API_KEY
   ```
3. Add `.github/workflows/stratum.yml`:

```yaml
name: Stratum
on: pull_request
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write # results comment on the PR
    steps:
      - uses: actions/checkout@v5
      - uses: mehdidch59/stratum-scan-action@v1
        with:
          api_key: ${{ secrets.STRATUM_API_KEY }}
```

## Inputs

| Input | Default | |
| --- | --- | --- |
| `api_key` | required | Stratum API key. Always pass it from a secret. |
| `fail_on` | `high` | Lowest severity that fails the check: `critical`, `high`, `medium`, `low`, `none`. |
| `fail_on_secrets` | `true` | Fail when secrets are found. |
| `path` | `.` | Directory to scan. |
| `timeout` | `600` | Seconds to wait for the result. |
| `api_url` | `https://api.stratum-app.com` | API base URL. |
| `ignore` | | Vulnerabilities that don't fail the check: `CVE-2024-1234`, or `CVE-2024-1234:2027-01-31` until that date. Comma or newline separated. Ignored findings stay listed in the comment. |
| `comment` | `true` | Post the results as a pull request comment, updated on each push. Needs `pull-requests: write`. |
| `fix_pr` | `false` | Open a pull request that bumps vulnerable dependencies to their fixed version. See [Fix pull requests](#fix-pull-requests). |
| `github_token` | `github.token` | Token used for the comment and the fix pull request. |

Outputs: `scan_id`, `result` (`pass` / `fail`), `fix_pr` (number of the fix pull request, if any).

## How it works

The action zips the checkout (without `.git` and `node_modules`), uploads it to `POST /api/scan/ci` as a `CODE` scan, polls `GET /api/status/{scan_id}`, and applies the threshold to the returned findings. It fails closed: an unreachable API, a failed scan, a timeout or a missing result all fail the check. Secret values are never printed, only the detector and file.

The results also appear in the job summary and, on pull requests, in a single comment that each new push updates: counts by severity, the blocking findings and the secrets found (location only), with a link to the full report in the console. If the token cannot comment, the action prints a warning and the check result is unchanged.

Pull requests from forks don't receive repository secrets, so the scan fails on them with "STRATUM_API_KEY is empty".

No dependency is installed: it uses `bash`, `curl`, `jq` and `zip`, which GitHub's `ubuntu-latest` runners already have.

## Fix pull requests

With `fix_pr: true`, when a dependency finding has a fixed version, the action bumps the pinned version and opens one pull request with the bumps. Each run updates the same pull request.

```yaml
    permissions:
      contents: write       # push the fix branch
      pull-requests: write  # open the fix pull request and comment
    steps:
      - uses: actions/checkout@v5
      - uses: mehdidch59/stratum-scan-action@v1
        with:
          api_key: ${{ secrets.STRATUM_API_KEY }}
          fix_pr: true
```

Also turn on **Settings > Actions > General > Allow GitHub Actions to create and approve pull requests**: without it, GitHub refuses the pull request.

- **Where it goes.** The bumps are committed to `stratum-fix/<branch>` and the pull request targets the scanned branch: on a pull request, its head branch, so merging the fix updates that pull request. The scanned branch itself is never written to. Each run resets `stratum-fix/<branch>`, so don't push your own commits there.
- **What it changes.** Only `name==version` pins in `requirements*.txt` files (Python) under `path`, when the installed version is the vulnerable one. It takes the smallest fixed version that covers every CVE of the package. Ranges (`>=`), other ecosystems and files using `--hash` are left alone. Findings listed in `ignore` are not bumped.
- **What it skips.** Pull requests from forks (their token can't write) and runs outside GitHub Actions.
- **Fail-safe.** If the fix pull request can't be opened, the action prints a warning and the check result is unchanged.
- **No checks on the fix pull request.** GitHub doesn't start workflows for pushes and pull requests made with `github.token`. To get them, pass a personal access token (`contents` and `pull-requests` write) as `github_token`.
- **Review it.** A newer version can change behaviour: let your tests run before merging.

## Other CI systems

`scan.sh` runs anywhere with `bash`, `curl`, `jq` and `zip`. Set `STRATUM_API_KEY` from a secret variable and optionally `FAIL_ON`, `FAIL_ON_SECRETS`, `SCAN_PATH`, `TIMEOUT`:

```sh
curl -fsSL https://raw.githubusercontent.com/mehdidch59/stratum-scan-action/v1/scan.sh | bash
```

## Develop

```sh
bash scan.sh --self-test   # gate logic, no network
bash test/mock_e2e.sh      # full flow against a local mock API
```
