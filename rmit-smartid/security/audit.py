"""Layer 6: tamper-evident audit log (HMAC hash chain).

Each entry stores the MAC of the previous entry, and its own MAC is
HMAC-SHA256(key, prev_mac + entry). Editing, deleting or reordering any
line breaks the chain from that point on, which verify() reports.
Idea based on Schneier & Kelsey (1999), simplified (no key evolution).
"""
import hashlib
import hmac
import json
import time
from pathlib import Path

GENESIS = "0" * 64


class AuditLog:
    def __init__(self, path: Path, key: bytes):
        self.path = Path(path)
        self.key = key
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)

    def _mac(self, prev: str, entry: dict) -> str:
        body = json.dumps(entry, sort_keys=True, separators=(",", ":"))
        return hmac.new(self.key, (prev + body).encode(), hashlib.sha256).hexdigest()

    def _last_mac(self) -> str:
        lines = self.path.read_text().splitlines()
        return json.loads(lines[-1])["mac"] if lines else GENESIS

    def write(self, event: str, user: str = "-", ip: str = "-", detail: str = "") -> None:
        prev = self._last_mac()
        entry = {"ts": round(time.time(), 3), "event": event, "user": user,
                 "ip": ip, "detail": detail[:200], "prev": prev}
        entry["mac"] = self._mac(prev, entry)
        with self.path.open("a") as f:
            f.write(json.dumps(entry) + "\n")

    def verify(self):
        """Return (True, None) if intact, else (False, first_bad_line_number)."""
        prev = GENESIS
        for n, line in enumerate(self.path.read_text().splitlines(), start=1):
            entry = json.loads(line)
            mac = entry.pop("mac")
            if entry.get("prev") != prev or not hmac.compare_digest(mac, self._mac(prev, entry)):
                return False, n
            prev = mac
        return True, None
