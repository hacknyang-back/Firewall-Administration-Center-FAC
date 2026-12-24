"""Minimal local administrator authentication: scrypt hashes, session token in the ``X-FAC-Session`` header.

Not a cookie: browsers send cookies to every port of a host, so any other web server on this
machine would receive the administrator's session."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from pathlib import Path

SESSION_TTL = 8 * 3600    # without requests
SESSION_MAX = 24 * 3600   # in any case: an open page polls all the time and would never expire
LOGIN_MAX_FAILS = 10        # failed logins per client address ...
LOGIN_WINDOW_SEC = 300      # ... within this window, then 429 until the oldest failure ages out
INITIAL_PW_FILE = "initial-admin-password"
_DUMMY_SALT = secrets.token_bytes(16)


def _hash(password: str, salt: bytes) -> str:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1).hex()


class Auth:
    def __init__(self, data_dir: Path):
        self.path = Path(data_dir) / "users.json"
        self.sessions: dict[str, dict] = {}
        self.fails: dict[str, list[float]] = {}
        self.refused: dict[str, int] = {}  # client -> attempts refused since it was throttled
        self.lock = threading.Lock()
        if not self.path.exists():
            pw = os.environ.get("FAC_ADMIN_PASSWORD")
            if not pw:
                # no built-in default: a random first password, readable by root only
                pw = secrets.token_urlsafe(12)
                f = Path(data_dir) / INITIAL_PW_FILE
                fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w") as fh:
                    fh.write(pw + "\n")
            self.set_password("admin", pw)

    def _users(self) -> dict:
        return json.loads(self.path.read_text())

    def set_password(self, user: str, password: str) -> None:
        if len(password) < 8:
            raise ValueError("password must be at least 8 characters")
        users = json.loads(self.path.read_text()) if self.path.exists() else {}
        salt = secrets.token_bytes(16)
        users[user] = {"salt": salt.hex(), "hash": _hash(password, salt), "role": "admin"}
        tmp = self.path.with_suffix(".tmp")
        tmp.unlink(missing_ok=True)
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(json.dumps(users))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)

    def change_password(self, user: str, current: str, new: str, keep: str | None) -> bool:
        """The administrator proves who they are; every other session of the account ends."""
        with self.lock:  # a login with the old password finishes before this or fails after it
            if not self.verify(user, current):
                return False
            self.set_password(user, new)
            for tok in [t for t, s in list(self.sessions.items()) if s["user"] == user and t != keep]:
                self.sessions.pop(tok, None)
            return True

    def attempt(self, client: str) -> int:
        """Count one password attempt *before* it is checked, so that parallel guesses cannot slip through.
        Returns the seconds until ``client`` may try again (0 = go on; a correct password calls ``forgive``)."""
        now = time.time()
        with self.lock:
            if len(self.fails) > 10_000:  # forget addresses whose failures have aged out
                self.fails = {k: v for k, v in self.fails.items() if v and v[-1] > now - LOGIN_WINDOW_SEC}
                self.refused = {k: n for k, n in self.refused.items() if k in self.fails}
            f = [t for t in self.fails.get(client, []) if t > now - LOGIN_WINDOW_SEC]
            self.fails[client] = f
            if len(f) >= LOGIN_MAX_FAILS:
                self.refused[client] = self.refused.get(client, 0) + 1
                return int(f[0] + LOGIN_WINDOW_SEC - now) + 1
            f.append(now)
            return 0

    def forgive(self, client: str) -> None:
        self.fails.pop(client, None)

    def verify(self, user: str, password: str) -> bool:
        u = self._users().get(user)
        # unknown users cost one scrypt too, so timing does not reveal valid names
        h = _hash(password, bytes.fromhex(u["salt"]) if u else _DUMMY_SALT)
        return bool(u) and hmac.compare_digest(u["hash"], h)

    def login(self, user: str, password: str) -> str | None:
        with self.lock:  # checking the password and opening the session are one step, see change_password
            if not self.verify(user, password):
                return None
            now = time.time()
            for t in [t for t, s in list(self.sessions.items()) if min(s["exp"], s["end"]) < now]:
                self.sessions.pop(t, None)
            tok = secrets.token_urlsafe(32)
            self.sessions[tok] = {"user": user, "exp": now + SESSION_TTL, "end": now + SESSION_MAX}
            return tok

    def check(self, tok: str | None) -> str | None:
        now = time.time()
        s = self.sessions.get(tok or "")
        if not s or min(s["exp"], s["end"]) < now:
            return None
        s["exp"] = now + SESSION_TTL
        return s["user"]

    def known(self, tok: str | None) -> bool:
        """Is this a live session? Unlike ``check`` it does not count as activity."""
        s = self.sessions.get(tok or "")
        return bool(s) and min(s["exp"], s["end"]) >= time.time()

    def logout(self, tok: str | None) -> None:
        self.sessions.pop(tok or "", None)
