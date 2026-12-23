"""Layer 1: login throttling (per IP) and account lockout (per account)."""
import time
from collections import defaultdict, deque

IP_MAX_FAILS = 10
IP_WINDOW = 60
ACCOUNT_MAX_FAILS = 5
ACCOUNT_LOCK_SECONDS = 15 * 60


class LoginGuard:
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.ip_fails = defaultdict(deque)
        self.account_fails = defaultdict(int)
        self.locked_until = {}

    def is_blocked(self, ip: str, username: str) -> bool:
        now = self.clock()
        q = self.ip_fails[ip]
        while q and now - q[0] > IP_WINDOW:
            q.popleft()
        if len(q) >= IP_MAX_FAILS:
            return True
        return self.locked_until.get(username, 0) > now

    def record_failure(self, ip: str, username: str) -> None:
        now = self.clock()
        self.ip_fails[ip].append(now)
        self.account_fails[username] += 1
        if self.account_fails[username] >= ACCOUNT_MAX_FAILS:
            self.locked_until[username] = now + ACCOUNT_LOCK_SECONDS

    def record_success(self, username: str) -> None:
        self.account_fails[username] = 0
