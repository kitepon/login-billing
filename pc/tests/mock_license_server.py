"""A mock License-DB for the CI: POST /v1/activate (contract 1.72 13.4). Stdlib only.
usage: python mock_license_server.py <port> <valid lbp5 token>   (prints "ready" when it listens)"""
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

TOKEN = sys.argv[2]
FORGED = TOKEN[:-1] + ("A" if TOKEN[-1] != "A" else "B")  # a signature that does not verify (still canonical)

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, status, obj):
        b = json.dumps(obj).encode()
        self.send_response(status); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        try:
            req = json.loads(body)
        except ValueError:
            return self._send(400, {"error": "bad_request"})
        # zero PII: exactly these three members, nothing about the device or the person
        if self.path != "/v1/activate" or set(req) != {"app_id", "channel", "code"} or req["channel"] != "direct" or req["app_id"] != "dev.kitepon.testapp" \
                or "json" not in self.headers.get("Content-Type", ""):
            return self._send(400, {"error": "bad_request"})
        code = req["code"]
        table = {"GOOD-CODE": (200, {"license": TOKEN}), "NOPE": (404, {"error": "code_invalid"}), "GONE": (409, {"error": "code_revoked"}),
                 "SLOW": (429, {"error": "rate_limited"}), "DOWN": (503, {"error": "server_unavailable"}), "FORGED": (200, {"license": FORGED}),
                 "NOLICENSE": (200, {"x": "y"})}
        self._send(*table.get(code, (400, {"error": "bad_request"})))

srv = HTTPServer(("127.0.0.1", int(sys.argv[1])), H)
print("ready", flush=True)
srv.serve_forever()
