"""Layer 1 (continued): TOTP second factor, RFC 6238 (Google/Microsoft Authenticator).

A stolen or reused password is no longer enough: the attacker also needs the
6-digit code that the student's phone shows, which changes every 30 seconds.
"""
import pyotp


def verify(secret: str, code: str) -> bool:
    """True if `code` is the current code (one 30 s step of clock drift allowed)."""
    if not secret or not (code.isdigit() and len(code) == 6):
        return False
    return pyotp.TOTP(secret).verify(code, valid_window=1)


def current_code(secret: str) -> str:
    return pyotp.TOTP(secret).now()


if __name__ == "__main__":
    from db import USERS
    for username, _, _, _, secret in USERS:
        print(f"{username:<10} {current_code(secret)}")
