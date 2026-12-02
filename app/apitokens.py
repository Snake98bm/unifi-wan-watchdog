"""API tokens: let a script or another tool use the watchdog without the admin password.

A token is sent as `Authorization: Bearer <token>`. Only its SHA-256 hash is stored (in /data/api_tokens.json),
so the token itself is shown once, when it's made, and never again. Each token has a name (shown in the log) and
a scope:
  full     - everything the admin can do on the web pages (settings, bounce, power cycle, ...)
  limited  - read-only pages and JSON, plus starting a speed test or saving the modem pages (LIMITED_ENDPOINTS)

Tokens are made and revoked on the Settings page, or from the Docker host without the password:
  docker exec wan-watchdog python apitokens.py create --name claude --scope full
  docker exec wan-watchdog python apitokens.py list
  docker exec wan-watchdog python apitokens.py revoke <id>
The web app picks up changes made here straight away (it re-reads the file when it changes).
"""
import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import threading
import time

SCOPES = ("full", "limited")
PREFIX = "wwt_"
NAME_RE = re.compile(r"^[A-Za-z0-9 ._@-]{1,40}$")
# Flask endpoint names a "limited" token may call: GETs that only read, plus the two safe triggers.
LIMITED_ENDPOINTS = {
    "api_settings_get", "dashboard", "modem_page", "api_modem_signal", "api_modem_stamp", "api_modem_series", "api_status",
    "api_last_check", "log", "captures", "captures_combined", "capture_text", "internet", "speed_page",
    "api_speed", "api_captures", "api_capture", "api_events", "api_whoami",
    "speed_run", "capture_now",
}


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


class ApiTokens:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.tokens = []
        self._mtime = None
        self._load()

    # ----- storage -----
    def _load(self):
        try:
            mtime = os.path.getmtime(self.path)
        except OSError:
            self.tokens, self._mtime = [], None
            return
        if mtime == self._mtime:
            return
        try:
            with open(self.path) as f:
                data = json.load(f)
            self.tokens = [t for t in data.get("tokens", []) if isinstance(t, dict) and t.get("hash")]
        except (OSError, ValueError):
            self.tokens = []
        self._mtime = mtime

    def _save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"tokens": self.tokens}, f, indent=1)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)
        self._mtime = os.path.getmtime(self.path)

    # ----- managing -----
    def create(self, name, scope="full"):
        """-> (token, record). The token is returned only here; only its hash is kept."""
        name = (name or "").strip()
        if not NAME_RE.match(name):
            raise ValueError("name: 1-40 letters, digits, spaces or . _ @ -")
        if scope not in SCOPES:
            raise ValueError(f"scope must be one of {', '.join(SCOPES)}")
        with self.lock:
            self._load()
            if any(t["name"] == name and not t.get("revoked") for t in self.tokens):
                raise ValueError(f"a token named {name!r} already exists - revoke it first")
            token = PREFIX + secrets.token_urlsafe(32)
            rec = {"id": secrets.token_hex(4), "name": name, "scope": scope, "hash": token_hash(token),
                   "created": time.time(), "last_used": None, "revoked": None}
            self.tokens.append(rec)
            self._save()
        return token, self.public(rec)

    def revoke(self, token_id):
        with self.lock:
            self._load()
            for t in self.tokens:
                if t["id"] == token_id and not t.get("revoked"):
                    t["revoked"] = time.time()
                    self._save()
                    return self.public(t)
        return None

    def list(self):
        with self.lock:
            self._load()
            return [self.public(t) for t in self.tokens]

    @staticmethod
    def public(rec):
        return {k: v for k, v in rec.items() if k != "hash"}

    # ----- checking -----
    def verify(self, token):
        """The token's record (without the hash) if it's valid and not revoked, else None."""
        if not token or not token.startswith(PREFIX) or len(token) > 200:
            return None
        h = token_hash(token)
        with self.lock:
            self._load()
            found = None
            for t in self.tokens:                   # compare every one: no early exit on a match
                if hmac.compare_digest(t["hash"], h) and not t.get("revoked"):
                    found = t
            if not found:
                return None
            now = time.time()
            if not found.get("last_used") or now - found["last_used"] > 60:   # don't rewrite the file every call
                found["last_used"] = now
                try:
                    self._save()
                except OSError:
                    pass
            return self.public(found)


def allowed(scope, endpoint):
    return scope == "full" or (scope == "limited" and endpoint in LIMITED_ENDPOINTS)


class RateLimit:
    """At most one call per `seconds` for each key (e.g. a speed test per WAN)."""

    def __init__(self):
        self.last = {}
        self.lock = threading.Lock()

    def check(self, key, seconds, now=None):
        """-> seconds to wait (0 = go ahead, and the call is counted)."""
        now = time.time() if now is None else now
        with self.lock:
            wait = self.last.get(key, -1e18) + seconds - now
            if wait > 0:
                return int(wait) + 1
            self.last[key] = now
            return 0

    def release(self, key):
        """Give a slot back (the call it was counted for didn't happen)."""
        with self.lock:
            self.last.pop(key, None)


def cli(argv=None):
    p = argparse.ArgumentParser(prog="apitokens.py", description="Manage wan-watchdog API tokens.")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create", help="make a token and print it once")
    c.add_argument("--name", required=True)
    c.add_argument("--scope", choices=SCOPES, default="full")
    sub.add_parser("list", help="list tokens (never shows the token itself)")
    r = sub.add_parser("revoke", help="revoke a token by its id")
    r.add_argument("id")
    a = p.parse_args(argv)
    store = ApiTokens(os.path.join(os.environ.get("DATA_DIR", "/data"), "api_tokens.json"))
    if a.cmd == "create":
        try:
            token, rec = store.create(a.name, a.scope)
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        print(f"Created token {rec['id']} '{rec['name']}' (scope {rec['scope']}). It is shown only now:", file=sys.stderr)
        print(token)
        return 0
    if a.cmd == "list":
        for t in store.list():
            state = "revoked" if t.get("revoked") else "active"
            used = time.strftime("%Y-%m-%d %H:%M", time.localtime(t["last_used"])) if t.get("last_used") else "never"
            print(f"{t['id']}  {t['name']:<20} {t['scope']:<8} {state:<8} last used {used}")
        return 0
    rec = store.revoke(a.id)
    print(f"Revoked {rec['id']} '{rec['name']}'" if rec else "No active token with that id", file=sys.stderr)
    return 0 if rec else 1


if __name__ == "__main__":
    sys.exit(cli())
