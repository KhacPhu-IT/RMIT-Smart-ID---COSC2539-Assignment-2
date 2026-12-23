"""Signed QR tokens for the student ID (builds on the Assignment 1 Ed25519 design).

static_token():   A1 design - Ed25519 signature over the student number only.
                  Unforgeable, but a screenshot works forever (replay).
dynamic_token():  student number + issue time + random nonce, signed. The gate
                  accepts it for TTL seconds and only once (nonce cache).
"""
import base64
import json
import secrets

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

TTL_SECONDS = 30


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class QRSigner:
    def __init__(self, key: Ed25519PrivateKey | None = None):
        self.key = key or Ed25519PrivateKey.generate()
        self.public = self.key.public_key()

    def _sign(self, claims: dict) -> str:
        body = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode()
        return _b64(body) + "." + _b64(self.key.sign(body))

    def static_token(self, student_no: str) -> str:
        return self._sign({"sid": student_no})

    def dynamic_token(self, student_no: str, now: float) -> str:
        return self._sign({"sid": student_no, "iat": int(now), "nonce": secrets.token_hex(8)})

    def verify(self, token: str):
        """Return the claims if the signature is valid, else None."""
        try:
            body_b64, sig_b64 = token.split(".")
            body = _unb64(body_b64)
            self.public.verify(_unb64(sig_b64), body)
            return json.loads(body)
        except (ValueError, InvalidSignature, json.JSONDecodeError):
            return None


class NonceCache:
    """Remembers nonces seen within the TTL window so each QR is single-use."""

    def __init__(self):
        self.seen = {}

    def use(self, nonce: str, now: float) -> bool:
        for n, t in list(self.seen.items()):
            if now - t > TTL_SECONDS:
                del self.seen[n]
        if nonce in self.seen:
            return False
        self.seen[nonce] = now
        return True
