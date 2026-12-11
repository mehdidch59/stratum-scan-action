"""Mock of the two Stratum routes the action uses, plus the GitHub PR comments API.
SCENARIO env: vuln | pip | clean | failed | badkey. COMMENT_OUT env: file that receives the posted comment body.
GH_LOG env: file that receives one JSON line per GitHub call. FIX_PR_403 env: refuse to open pull requests."""
import base64, json, os, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

SCENARIO = os.environ.get("SCENARIO", "clean")
KEY = "sk_stratum_test"
polls = {"n": 0}

class H(BaseHTTPRequestHandler):
    def send(self, code, body):
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def github(self, method):
        """Fix PR routes of repository o/r. Returns True when it answered."""
        if not self.path.startswith(("/repos/o/r/git/", "/repos/o/r/contents/", "/repos/o/r/pulls")): return False
        data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        with open(os.environ["GH_LOG"], "a") as f:
            f.write(json.dumps({"method": method, "path": self.path, "body": json.loads(data) if data else None}) + "\n")
        if method == "GET" and self.path.startswith("/repos/o/r/contents/requirements.txt?ref=headsha"):
            text = "PyYAML==5.3\nrequests==2.31.0\n"
            self.send(200, {"sha": "blob1", "content": base64.encodebytes(text.encode()).decode()})
        elif method == "GET" and self.path.startswith("/repos/o/r/pulls"): self.send(200, [])
        elif method == "POST" and self.path == "/repos/o/r/pulls":
            self.send(403, {}) if os.environ.get("FIX_PR_403") else self.send(201, {"number": 9})
        elif method in ("POST", "PATCH", "PUT"): self.send(201, {})
        else: self.send(404, {})
        return True

    def do_PUT(self): self.github("PUT")
    def do_PATCH(self): self.github("PATCH")

    def do_POST(self):
        if self.github("POST"): return
        data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path == "/repos/o/r/issues/7/comments":
            open(os.environ["COMMENT_OUT"], "w").write(json.loads(data)["body"])
            return self.send(201, {"id": 1})
        if self.path != "/api/scan/ci": return self.send(404, {})
        if self.headers.get("X-API-Key") != KEY: return self.send(401, {"detail": "Invalid API Key"})
        self.send(200, {"scan_id": "11111111-1111-1111-1111-111111111111", "status": "queued"})

    def do_GET(self):
        if self.github("GET"): return
        if self.path.startswith("/repos/o/r/issues/7/comments"): return self.send(200, [])
        if self.headers.get("Authorization") != f"Bearer {KEY}": return self.send(401, {})
        polls["n"] += 1
        if polls["n"] < 2: return self.send(200, {"status": "PROCESSING", "result": None})
        if SCENARIO == "failed": return self.send(200, {"status": "FAILED", "result": None})
        vulns = [{"id": "CVE-2021-23337", "pkg_name": "lodash", "installed_version": "4.17.20",
                  "fixed_version": "4.17.21", "severity": "HIGH"}] if SCENARIO == "vuln" else []
        if SCENARIO == "pip":
            vulns = [{"id": "CVE-2020-14343", "pkg_name": "PyYAML", "installed_version": "5.3", "fixed_version": "5.4", "severity": "CRITICAL"},
                     {"id": "CVE-2020-1747", "pkg_name": "PyYAML", "installed_version": "5.3", "fixed_version": "5.3.1", "severity": "CRITICAL"}]
        self.send(200, {"status": "COMPLETED", "result": {"vulnerabilities": vulns, "secrets": []}})

    def log_message(self, *a): pass

HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
