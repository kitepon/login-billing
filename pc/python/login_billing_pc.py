"""Thin Python 3.12+ ctypes wrapper over login_billing_pc.dll (contract 1.72 section 13). MIT. Standard library only.

    from login_billing_pc import LoginBillingPc, Channel
    lb = LoginBillingPc(dll_path, app_id="dev.example.app", channel=Channel.DIRECT, public_keys={"k1": bytes.fromhex("…")}, activate_url="https://…/v1/activate")
    state = lb.check()          # State(entitlement=…); a failure raises LoginBillingPcError with .code (a fixed ASCII name) and .status
"""
from __future__ import annotations

import ctypes
import enum
from dataclasses import dataclass
from typing import Mapping, Optional

ABI_VERSION = 1


class Channel(enum.IntEnum):
    DIRECT = 1
    STEAM = 2
    MSSTORE = 3


class Entitlement(enum.IntEnum):
    OWNED = 1
    TRIAL = 2
    EXPIRED = 3


_NAMES = {
    0: "ok", 1: "bad_config", 2: "invalid_arg", 3: "unsupported_channel", 10: "store_unavailable", 11: "purchase_cancelled",
    12: "purchase_failed", 13: "purchase_pending", 20: "code_invalid", 21: "code_revoked", 22: "license_invalid", 23: "rate_limited",
    24: "network_error", 25: "server_unavailable", 30: "storage_error",
}


class LoginBillingPcError(Exception):
    """Only the fixed code is carried: never an OS message, key, signature or code."""

    def __init__(self, status: int):
        self.status = status
        self.code = _NAMES.get(status, "unknown_error")
        super().__init__(self.code)


@dataclass(frozen=True)
class State:
    entitlement: Entitlement
    channel: Channel
    trial_ends_at: int
    trial_days_left: int
    is_offline_cached: bool


class _Key(ctypes.Structure):
    _fields_ = [("kid", ctypes.c_char_p), ("pub", ctypes.c_uint8 * 32)]


class _Config(ctypes.Structure):
    _fields_ = [
        ("abi_version", ctypes.c_uint32), ("app_id", ctypes.c_char_p), ("channel", ctypes.c_int32), ("trial_days", ctypes.c_int32),
        ("steam_app_id", ctypes.c_uint32), ("steam_demo_app_id", ctypes.c_uint32), ("msstore_product_id", ctypes.c_char_p),
        ("activate_url", ctypes.c_char_p), ("public_keys", ctypes.POINTER(_Key)), ("public_key_count", ctypes.c_uint32),
    ]


class _State(ctypes.Structure):
    _fields_ = [("entitlement", ctypes.c_int32), ("channel", ctypes.c_int32), ("trial_ends_at", ctypes.c_int64),
                ("trial_days_left", ctypes.c_int32), ("is_offline_cached", ctypes.c_int32)]


class LoginBillingPc:
    def __init__(self, dll_path: str, *, app_id: str, channel: Channel, trial_days: int = 0, steam_app_id: int = 0,
                 steam_demo_app_id: int = 0, msstore_product_id: Optional[str] = None, activate_url: Optional[str] = None,
                 public_keys: Optional[Mapping[str, bytes]] = None):
        self._lib = ctypes.CDLL(dll_path)
        v = ctypes.c_void_p
        self._lib.lb_pc_create.argtypes = [ctypes.POINTER(_Config), ctypes.POINTER(v)]
        self._lib.lb_pc_create.restype = ctypes.c_int32
        self._lib.lb_pc_destroy.argtypes = [v]
        self._lib.lb_pc_destroy.restype = None
        for n in ("lb_pc_check", "lb_pc_purchase"):
            f = getattr(self._lib, n); f.argtypes = [v, v, ctypes.POINTER(_State)]; f.restype = ctypes.c_int32
        self._lib.lb_pc_activate.argtypes = [v, ctypes.c_char_p, ctypes.POINTER(_State)]
        self._lib.lb_pc_activate.restype = ctypes.c_int32
        self._lib.lb_pc_clear_license.argtypes = [v]
        self._lib.lb_pc_clear_license.restype = ctypes.c_int32
        self._lib.lb_pc_error_code.argtypes = [ctypes.c_int32]
        self._lib.lb_pc_error_code.restype = ctypes.c_char_p

        keys = list((public_keys or {}).items())
        karr = (_Key * max(len(keys), 1))()
        for i, (kid, pub) in enumerate(keys):
            if len(pub) != 32:
                raise LoginBillingPcError(1)
            karr[i].kid = kid.encode("ascii"); karr[i].pub[:] = pub
        cfg = _Config(ABI_VERSION, app_id.encode("utf-8"), int(channel), trial_days, steam_app_id, steam_demo_app_id,
                      msstore_product_id.encode("utf-8") if msstore_product_id else None,
                      activate_url.encode("utf-8") if activate_url else None, karr, len(keys))
        self._h = v()
        st = self._lib.lb_pc_create(ctypes.byref(cfg), ctypes.byref(self._h))
        if st != 0:
            raise LoginBillingPcError(st)

    def close(self) -> None:
        if self._h:
            self._lib.lb_pc_destroy(self._h); self._h = ctypes.c_void_p()

    def __enter__(self): return self
    def __exit__(self, *a): self.close()
    def __del__(self):
        try: self.close()
        except Exception: pass

    def _state(self, st: int, raw: _State) -> State:
        if st != 0:
            raise LoginBillingPcError(st)
        return State(Entitlement(raw.entitlement), Channel(raw.channel), raw.trial_ends_at, raw.trial_days_left, bool(raw.is_offline_cached))

    def check(self, hwnd: Optional[int] = None) -> State:
        raw = _State(); return self._state(self._lib.lb_pc_check(self._h, hwnd, ctypes.byref(raw)), raw)

    def purchase(self, hwnd: Optional[int] = None) -> State:
        raw = _State(); return self._state(self._lib.lb_pc_purchase(self._h, hwnd, ctypes.byref(raw)), raw)

    def activate(self, code: str) -> State:
        raw = _State(); return self._state(self._lib.lb_pc_activate(self._h, code.encode("utf-8"), ctypes.byref(raw)), raw)

    def clear_license(self) -> None:
        st = self._lib.lb_pc_clear_license(self._h)
        if st != 0:
            raise LoginBillingPcError(st)

    @staticmethod
    def error_code(status: int) -> str:
        return _NAMES.get(status, "unknown_error")
