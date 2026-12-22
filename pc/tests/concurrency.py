"""0.31.13 F8: an activation waiting on the server never holds check or clear_license, and it does not undo a clear made while it waited.
usage: python concurrency.py --dll X --pub HEX --token T   (LOCALAPPDATA: an empty folder)"""
import argparse, json, os, sys, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "python"))
from login_billing_pc import Channel, Entitlement, LoginBillingPc

ap = argparse.ArgumentParser()
for name in ("dll", "pub", "token"):
    ap.add_argument("--" + name, required=True)
a = ap.parse_args()
arrived, release = threading.Event(), threading.Event()

class H(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        arrived.set()
        release.wait(3)  # under the library's 10 s; a build that holds the lock shows as a 3 s check
        b = json.dumps({"license": a.token}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

srv = HTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
lb = LoginBillingPc(a.dll, app_id="dev.kitepon.concurrency", channel=Channel.DIRECT, public_keys={"k1": bytes.fromhex(a.pub)},
                    activate_url="http://127.0.0.1:%d/v1/activate" % srv.server_port)
lb.check()
got = []
t = threading.Thread(target=lambda: got.append(lb.activate("CODE").entitlement))
t.start()
assert arrived.wait(5), "the activation never reached the server"
start = time.monotonic()
assert lb.check().entitlement == Entitlement.TRIAL
lb.clear_license()
held = time.monotonic() - start
release.set()
t.join(10)
assert held < 1, "check and clear_license waited %.1f s for the activation" % held
assert got == [Entitlement.OWNED], got
assert lb.check().entitlement == Entitlement.TRIAL, "the activation undid the later clear_license"
lb.close()
srv.shutdown()
print("concurrency ok")
