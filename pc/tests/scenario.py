"""The scenario the CI runs through the Python wrapper; scenario.cpp runs the same through the C++ wrapper and both must print the golden text.
usage: python scenario.py --dll X --mock-steam Y --url U --pub HEX --token T"""
import argparse, ctypes, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "python"))
from login_billing_pc import Channel, LoginBillingPc, LoginBillingPcError

ap = argparse.ArgumentParser()
for a in ("dll", "mock_steam", "url", "pub", "token"):
    ap.add_argument("--" + a.replace("_", "-"), required=True)
a = ap.parse_args()
KEYS = {"k1": bytes.fromhex(a.pub)}
APP = "dev.kitepon.testapp"
ENT = {1: "owned", 2: "trial", 3: "expired"}

def show(name, fn):
    try:
        r = fn()
        print(name + ": ok" + (" ent=%s days=%d cached=%d" % (ENT[int(r.entitlement)], r.trial_days_left, int(r.is_offline_cached)) if r is not None else ""))
    except LoginBillingPcError as e:
        print(name + ": " + e.code)

def direct(url=a.url, keys=KEYS): return LoginBillingPc(a.dll, app_id=APP, channel=Channel.DIRECT, public_keys=keys, activate_url=url)

show("create bad app_id", lambda: LoginBillingPc(a.dll, app_id="../x", channel=Channel.DIRECT))
show("create bad channel", lambda: LoginBillingPc(a.dll, app_id=APP, channel=9))
show("create steam without app id", lambda: LoginBillingPc(a.dll, app_id=APP, channel=Channel.STEAM))
lb = direct()
show("direct check fresh", lb.check)
show("direct check again", lb.check)
show("direct purchase", lb.purchase)
show("activate junk lbp5", lambda: lb.activate("lbp5.bad.bad"))
show("activate valid lbp5", lambda: lb.activate(a.token))
show("check owned", lb.check)
show("clear license", lb.clear_license)
show("check back to trial", lb.check)
show("activate GOOD-CODE", lambda: lb.activate("GOOD-CODE"))
for code in ("NOPE", "GONE", "SLOW", "DOWN", "BAD", "FORGED", "NONE", "NOLICENSE"):
    show("activate " + code, lambda c=code: lb.activate(c))
show("check still owned", lb.check)
show("activate empty", lambda: lb.activate(""))
show("activate unreachable", lambda: direct(url="http://127.0.0.1:1/v1/activate").activate("GOOD-CODE"))
show("activate http to a remote host", lambda: direct(url="http://example.com/v1/activate").activate("GOOD-CODE"))
show("activate with no url", lambda: direct(url=None).activate("X"))
show("activate with no keys", lambda: direct(keys={}).activate(a.token))
lb.close()

os.environ["LB_MOCK_STEAM"] = "init_fail"
ctypes.CDLL(a.mock_steam)  # the host app's own steam_api64.dll, already loaded
st = LoginBillingPc(a.dll, app_id=APP, channel=Channel.STEAM, steam_app_id=480, steam_demo_app_id=481)
show("steam init fails", st.check)
del os.environ["LB_MOCK_STEAM"]
os.environ["LB_MOCK_STEAM_OWNED"] = "480"
show("steam owned", st.check)
os.environ["LB_MOCK_STEAM_OWNED"] = "481"
show("steam demo", st.check)
os.environ["LB_MOCK_STEAM_OWNED"] = ""
show("steam neither", st.check)
show("steam purchase", st.purchase)
show("steam activate", lambda: st.activate("GOOD-CODE"))

ms = LoginBillingPc(a.dll, app_id=APP, channel=Channel.MSSTORE)
show("msstore check (this host)", ms.check)
for s in (0, 1, 2, 3, 10, 11, 12, 13, 20, 21, 22, 23, 24, 25, 30, 999):
    print("error_code %d: %s" % (s, LoginBillingPc.error_code(s)))
