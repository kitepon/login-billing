"""Runs vectors/pc-standalone/*.json against the portable core (a shared library built from pc/src/lbpc_core.c).
usage: python core_vectors.py <path to the core library>; exit 0 when every case holds."""
import ctypes, json, pathlib, sys

lib = ctypes.CDLL(sys.argv[1])
root = pathlib.Path(__file__).resolve().parents[2] / "vectors" / "pc-standalone"

class Key(ctypes.Structure):
    _fields_ = [("kid", ctypes.c_char * 32), ("pub", ctypes.c_uint8 * 32)]

class State(ctypes.Structure):
    _fields_ = [("trial_started_at", ctypes.c_int64), ("last_seen_at", ctypes.c_int64), ("license", ctypes.c_char * 1024)]

class Eval(ctypes.Structure):
    _fields_ = [("entitlement", ctypes.c_int), ("trial_ends_at", ctypes.c_int64), ("trial_days_left", ctypes.c_int), ("last_seen_at", ctypes.c_int64)]

lib.lbpc_license_verify.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.POINTER(Key), ctypes.c_size_t]
lib.lbpc_trial_eval.argtypes = [ctypes.POINTER(State), ctypes.c_int64, ctypes.c_int, ctypes.c_int, ctypes.POINTER(Eval)]
lib.lbpc_state_encode.argtypes = [ctypes.POINTER(State), ctypes.c_char_p, ctypes.c_size_t]
lib.lbpc_state_decode.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(State)]
bad = 0

lic = json.loads((root / "license.json").read_text())
keys = (Key * len(lic["keys"]))()
for i, k in enumerate(lic["keys"]):
    keys[i].kid = k["kid"].encode(); keys[i].pub[:] = bytes.fromhex(k["pub_hex"])
for c in lic["cases"]:
    got = lib.lbpc_license_verify(c["token"].encode(), c["app_id"].encode(), keys, len(keys))
    if got != c["expect"]:
        bad += 1; print("FAIL license:", c["name"], "got", got, "want", c["expect"])
# a key with the right kid but another public key must not verify
other = (Key * 1)(); other[0].kid = b"k1"; other[0].pub[:] = bytes([1]) + bytes(31)
if lib.lbpc_license_verify(lic["cases"][0]["token"].encode(), lic["cases"][0]["app_id"].encode(), other, 1) != 22:
    bad += 1; print("FAIL license: a wrong public key verified")

for c in json.loads((root / "trial.json").read_text())["cases"]:
    st = State(c["state"]["trial_started_at"], c["state"]["last_seen_at"], b"")
    ev = Eval()
    lib.lbpc_trial_eval(ctypes.byref(st), c["now"], c["trial_days"], 1 if c["license_valid"] else 0, ctypes.byref(ev))
    got = {"entitlement": ev.entitlement, "trial_ends_at": ev.trial_ends_at, "trial_days_left": ev.trial_days_left, "last_seen_at": ev.last_seen_at}
    if got != c["expect"]:
        bad += 1; print("FAIL trial:", c["name"], got, "want", c["expect"])

# the state JSON round trip (13.3), with and without a license, and a refused text
for lic_text in (b"", b"lbp5.abc.def"):
    st = State(1790000000, 1790000100, lic_text)
    buf = ctypes.create_string_buffer(2048)
    n = lib.lbpc_state_encode(ctypes.byref(st), buf, 2048)
    back = State()
    if n < 0 or lib.lbpc_state_decode(buf.raw[:n], n, ctypes.byref(back)) != 0 or (back.trial_started_at, back.last_seen_at, back.license) != (1790000000, 1790000100, lic_text):
        bad += 1; print("FAIL state round trip", lic_text)
    if lic_text == b"" and b'"license":null' not in buf.raw:
        bad += 1; print("FAIL state: no license is null")
for junk in (b"", b"{}", b"[]", b'{"v":2,"trial_started_at":1,"last_seen_at":1,"license":null}', b'{"v":1,"trial_started_at":-1,"last_seen_at":1,"license":null}', b'{"v":1,"trial_started_at":1,"last_seen_at":1}'):
    if lib.lbpc_state_decode(junk, len(junk), ctypes.byref(State())) == 0:
        bad += 1; print("FAIL state: accepted", junk)
print("core vectors:", "FAILED" if bad else "ok", "(%d failures)" % bad)
sys.exit(1 if bad else 0)
