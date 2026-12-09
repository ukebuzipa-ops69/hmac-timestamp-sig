"""Constant-time HMAC-SHA256 timestamped payload signer and verifier."""
from __future__ import annotations

import hashlib
import hmac
import time


def sign_payload(secret: bytes, body: bytes, timestamp: int | None = None) -> tuple[int, str]:
    ts = int(time.time()) if timestamp is None else int(timestamp)
    msg = f"{ts}.".encode("ascii") + body
    sig = hmac.new(secret, msg, hashlib.sha256).hexdigest()
    return ts, sig


def verify_payload(
    secret: bytes,
    body: bytes,
    timestamp: int,
    signature_hex: str,
    max_skew_sec: int = 300,
    now: int | None = None,
) -> bool:
    cur = int(time.time()) if now is None else int(now)
    if abs(cur - int(timestamp)) > max_skew_sec:
        return False
    _, expected = sign_payload(secret, body, timestamp=timestamp)
    return hmac.compare_digest(expected, signature_hex.strip().lower())
