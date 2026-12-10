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
    steps:
      - uses: actions/checkout@v4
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

Outputs: `scan_id`, `result` (`pass` / `fail`).

## How it works

The action zips the checkout (without `.git` and `node_modules`), uploads it to `POST /api/scan/ci` as a `CODE` scan, polls `GET /api/status/{scan_id}`, and applies the threshold to the returned findings. It fails closed: an unreachable API, a failed scan, a timeout or a missing result all fail the check. Secret values are never printed, only the detector and file.

Pull requests from forks don't receive repository secrets, so the scan fails on them with "STRATUM_API_KEY is empty".

No dependency is installed: it uses `bash`, `curl`, `jq` and `zip`, which GitHub's `ubuntu-latest` runners already have.

## Develop

```sh
bash scan.sh --self-test   # gate logic, no network
bash test/mock_e2e.sh      # full flow against a local mock API
```
