"""Mock of the two Stratum routes the action uses, plus the GitHub PR comments API.
SCENARIO env: vuln | clean | failed | badkey. COMMENT_OUT env: file that receives the posted comment body."""
import json, os, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

SCENARIO = os.environ.get("SCENARIO", "clean")
KEY = "sk_stratum_test"
polls = {"n": 0}

class H(BaseHTTPRequestHandler):
    def send(self, code, body):
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path == "/repos/o/r/issues/7/comments":
            open(os.environ["COMMENT_OUT"], "w").write(json.loads(data)["body"])
            return self.send(201, {"id": 1})
        if self.path != "/api/scan/ci": return self.send(404, {})
        if self.headers.get("X-API-Key") != KEY: return self.send(401, {"detail": "Invalid API Key"})
        self.send(200, {"scan_id": "11111111-1111-1111-1111-111111111111", "status": "queued"})

    def do_GET(self):
        if self.path.startswith("/repos/o/r/issues/7/comments"): return self.send(200, [])
        if self.headers.get("Authorization") != f"Bearer {KEY}": return self.send(401, {})
        polls["n"] += 1
        if polls["n"] < 2: return self.send(200, {"status": "PROCESSING", "result": None})
        if SCENARIO == "failed": return self.send(200, {"status": "FAILED", "result": None})
        vulns = [{"id": "CVE-2021-23337", "pkg_name": "lodash", "installed_version": "4.17.20",
                  "fixed_version": "4.17.21", "severity": "HIGH"}] if SCENARIO == "vuln" else []
        self.send(200, {"status": "COMPLETED", "result": {"vulnerabilities": vulns, "secrets": []}})

    def log_message(self, *a): pass

HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
