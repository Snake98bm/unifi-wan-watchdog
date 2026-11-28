"""API tokens: the token store, the CLI and Bearer access to the web app. Run: python tests/test_api.py"""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

os.environ.update(UNIFI_API_KEY="test", ADMIN_PASSWORD="test-pw", DATA_DIR=tempfile.mkdtemp(),
                  UNIFI_URL="https://127.0.0.1:9")      # nothing listens: the app never reaches a real gateway
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
import apitokens  # noqa: E402
import main  # noqa: E402


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(tempfile.mkdtemp(), "api_tokens.json")
        self.store = apitokens.ApiTokens(self.path)

    def test_create_verify_revoke(self):
        token, rec = self.store.create("claude", "full")
        self.assertTrue(token.startswith("wwt_"))
        self.assertNotIn("hash", rec)
        with open(self.path) as f:
            raw = f.read()
        self.assertNotIn(token, raw)                     # only the hash is kept
        self.assertIn(apitokens.token_hash(token), raw)
        self.assertEqual(self.store.verify(token)["name"], "claude")
        self.assertIsNone(self.store.verify(token + "x"))
        self.assertIsNone(self.store.verify("nope"))
        self.assertIsNone(self.store.verify(None))
        self.assertEqual(self.store.revoke(rec["id"])["name"], "claude")
        self.assertIsNone(self.store.verify(token))
        self.assertIsNone(self.store.revoke(rec["id"]))  # already revoked

    def test_bad_names_and_scopes(self):
        for name in ("", " ", "x" * 41, "a/b", "<script>"):
            with self.assertRaises(ValueError):
                self.store.create(name)
        with self.assertRaises(ValueError):
            self.store.create("ok", "root")
        self.store.create("dup")
        with self.assertRaises(ValueError):
            self.store.create("dup")

    def test_other_process_changes_are_seen(self):
        token, _ = apitokens.ApiTokens(self.path).create("from-cli")
        os.utime(self.path, (1, 1))                      # make sure the mtime differs from the first load
        self.assertEqual(self.store.verify(token)["name"], "from-cli")

    def test_scopes(self):
        self.assertTrue(apitokens.allowed("full", "bounce"))
        self.assertTrue(apitokens.allowed("limited", "speed_run"))
        self.assertFalse(apitokens.allowed("limited", "bounce"))
        self.assertFalse(apitokens.allowed("limited", "all_settings"))
        self.assertFalse(apitokens.allowed("nonsense", "api_status"))

    def test_rate_limit(self):
        rl = apitokens.RateLimit()
        self.assertEqual(rl.check("a", 300, now=1000), 0)
        self.assertEqual(rl.check("a", 300, now=1100), 201)
        self.assertEqual(rl.check("b", 300, now=1100), 0)
        self.assertEqual(rl.check("a", 300, now=1300), 0)
        rl.release("a")
        self.assertEqual(rl.check("a", 300, now=1301), 0)

    def test_cli(self):
        os.environ["DATA_DIR"] = os.path.dirname(self.path)
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(apitokens.cli(["create", "--name", "claude", "--scope", "full"]), 0)
        token = out.getvalue().strip()
        self.assertTrue(token.startswith("wwt_"))
        self.assertIn("shown only now", err.getvalue())
        out = io.StringIO()
        with redirect_stdout(out):
            apitokens.cli(["list"])
        self.assertIn("claude", out.getvalue())
        self.assertNotIn(token, out.getvalue())
        tid = out.getvalue().split()[0]
        with redirect_stderr(io.StringIO()):
            self.assertEqual(apitokens.cli(["revoke", tid]), 0)
        self.assertIsNone(apitokens.ApiTokens(self.path).verify(token))


class WebApiTests(unittest.TestCase):
    def setUp(self):
        self.c = main.app.test_client()
        main.failed_tokens.clear()
        main.api_limits.last.clear()

    def hdr(self, token):
        return {"Authorization": f"Bearer {token}"}

    def test_no_token_still_redirects_to_login(self):
        r = main.app.test_client().get("/api/status")
        self.assertEqual(r.status_code, 302)

    def test_bad_token(self):
        for bad in ("wwt_nope", "", "garbage"):
            r = self.c.get("/api/status", headers={"Authorization": f"Bearer {bad}"})
            self.assertEqual(r.status_code, 401, bad)
        r = self.c.get("/api/status", headers={"Authorization": "Basic abc"})
        self.assertEqual(r.status_code, 401)
        logged = json.dumps(main.events.recent(20))
        self.assertIn("bad or revoked token", logged)
        self.assertNotIn("wwt_nope", logged)                 # the token is never logged

    def test_settings_api(self):
        token, _ = main.api_tokens.create("settings-test", "full")
        h = self.hdr(token)
        before = dict(main.settings.data)
        r = self.c.get("/api/settings", headers=h)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["settings"]["wan1_label"], before["wan1_label"])
        r = self.c.patch("/api/settings", headers=h, json={"wan1_label": "  Cell 5G  "})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(r.get_json()["changed"], {"wan1_label": {"old": before["wan1_label"], "new": "Cell 5G"}})
        after = dict(main.settings.data)
        self.assertEqual(after.pop("wan1_label"), "Cell 5G")
        before.pop("wan1_label")
        self.assertEqual(after, before)                            # nothing else changed (bools not reset)
        with open(main.settings.path) as f:
            self.assertEqual(json.load(f)["wan1_label"], "Cell 5G")
        self.assertTrue(any("Settings changed from API token 'settings-test'" in e["message"]
                            for e in main.events.recent(20)))
        self.assertEqual(self.c.patch("/api/settings", headers=h, json={"wan1_label": "Cell 5G"}).get_json()["changed"],
                         {})                                         # same value again: nothing to change

    def test_settings_api_rejects(self):
        token, _ = main.api_tokens.create("settings-reject", "full")
        h = self.hdr(token)
        before = dict(main.settings.data)
        for body, code in (({"no_such_key": 1}, 400), ({"wan1_label": "x", "bogus": 2}, 400),
                           ({"wan1_label": ""}, 400), ({"speedtest_seconds": "lots"}, 400), ({}, 400),
                           (["wan1_label"], 400)):
            r = self.c.patch("/api/settings", headers=h, json=body)
            self.assertEqual(r.status_code, code, body)
            self.assertFalse(r.get_json()["ok"])
        self.assertEqual(dict(main.settings.data), before)       # nothing saved
        limited, _ = main.api_tokens.create("settings-limited", "limited")
        self.assertEqual(self.c.get("/api/settings", headers=self.hdr(limited)).status_code, 200)
        self.assertEqual(self.c.patch("/api/settings", headers=self.hdr(limited),
                                      json={"wan1_label": "x"}).status_code, 403)
        anon = main.app.test_client()
        self.assertEqual(anon.patch("/api/settings", json={"wan1_label": "x"}).status_code, 302)   # to login
        with anon.session_transaction() as sess:                  # a logged-in browser session can't PATCH
            sess["auth"] = True
        self.assertEqual(anon.patch("/api/settings", json={"wan1_label": "x"}).status_code, 403)
        self.assertEqual(dict(main.settings.data), before)

    def test_bad_token_lockout(self):
        for _ in range(10):
            self.c.get("/api/status", headers=self.hdr("wwt_wrong"))
        token, _ = main.api_tokens.create("lockout-test", "full")
        self.assertEqual(self.c.get("/api/status", headers=self.hdr(token)).status_code, 429)

    def test_full_token(self):
        token, rec = main.api_tokens.create("full-test", "full")
        h = self.hdr(token)
        self.assertEqual(self.c.get("/api/whoami", headers=h).get_json()["token"]["name"], "full-test")
        for url in ("/api/status", "/api/speed", "/api/captures", "/api/events", "/settings/all", "/", "/log"):
            self.assertEqual(self.c.get(url, headers=h).status_code, 200, url)
        # POST without CSRF works with a token (the session cookie is ignored), and is logged with its name
        r = self.c.post("/settings", headers=h, data={"enabled": "on"})
        self.assertEqual(r.status_code, 302)
        self.assertTrue(any("API token 'full-test'" in e["message"] for e in main.events.recent(20)))
        self.assertNotIn(token, json.dumps(main.events.recent(50)))
        # a token can make (and revoke) another token
        r = self.c.post("/settings/api-tokens", headers=h, json={"name": "made-by-api", "scope": "limited"})
        self.assertEqual(r.status_code, 201)
        new = r.get_json()
        self.assertEqual(new["scope"], "limited")
        self.assertEqual(self.c.post(f"/settings/api-tokens/{new['id']}/revoke", headers=h).status_code, 200)
        self.assertEqual(self.c.get("/api/status", headers=self.hdr(new["token"])).status_code, 401)

    def test_limited_token(self):
        token, _ = main.api_tokens.create("limited-test", "limited")
        h = self.hdr(token)
        for url in ("/api/status", "/api/speed", "/api/captures", "/speed", "/"):
            self.assertEqual(self.c.get(url, headers=h).status_code, 200, url)
        for method, url in (("get", "/settings/all"), ("post", "/settings"), ("post", "/bounce/wan1"),
                            ("post", "/cycle/wan1"), ("post", "/settings/api-tokens")):
            self.assertEqual(getattr(self.c, method)(url, headers=h).status_code, 403, url)

    def test_bounce_with_a_token_answers_json(self):
        token, _ = main.api_tokens.create("bounce-test", "full")
        r = self.c.post("/bounce/wan1", headers=self.hdr(token))
        self.assertEqual(r.status_code, 409)                 # no bounce access in the tests: refused, as JSON
        self.assertFalse(r.get_json()["ok"])
        self.assertIn("message", r.get_json())

    def test_speed_rate_limit(self):
        token, _ = main.api_tokens.create("speed-test", "limited")
        h = self.hdr(token)
        started = []
        real_start, real_targets = main.speed.start, main.speed.targets
        main.speed.start = lambda trigger, only=None: (started.append((trigger, only)) or (True, "started"))
        main.speed.targets = lambda: [("wan1", "Verizon"), ("wan2", "AT&T")]
        try:
            r = self.c.post("/speed/run", headers=h, json={"wan": "wan1"})
            self.assertEqual(r.status_code, 202)
            self.assertEqual(started[-1], ("on request from API token 'speed-test'", "wan1"))
            r = self.c.post("/speed/run", headers=h, json={"wan": "wan1"})
            self.assertEqual(r.status_code, 429)
            self.assertGreater(r.get_json()["retry_after"], 0)
            self.assertEqual(self.c.post("/speed/run", headers=h, data={"wan": "wan2"}).status_code, 202)
            self.assertEqual(self.c.post("/speed/run", headers=h).status_code, 429)     # all = both, both busy
            self.assertEqual(self.c.post("/speed/run", headers=h, json={"wan": "wan9"}).status_code, 400)
            self.assertEqual(len(started), 2)
        finally:
            main.speed.start, main.speed.targets = real_start, real_targets

    def test_session_still_needs_csrf(self):
        self.c.post("/login", data={"password": "test-pw"})
        self.assertEqual(self.c.post("/settings", data={"enabled": "on"}).status_code, 400)

    def test_settings_page_makes_and_shows_token_once(self):
        self.c.post("/login", data={"password": "test-pw"})
        self.c.get("/settings/all")
        with self.c.session_transaction() as sess:
            csrf = sess["csrf"]
        r = self.c.post("/settings/api-tokens", data={"csrf": csrf, "name": "web-made", "scope": "full"})
        body = r.get_data(as_text=True)
        self.assertEqual(r.status_code, 200)
        self.assertIn("it isn't shown again", body)
        token = body.split("wwt_", 1)[1].split("<", 1)[0]
        self.assertEqual(main.api_tokens.verify("wwt_" + token)["name"], "web-made")
        again = self.c.get("/settings/all").get_data(as_text=True)
        self.assertIn("web-made", again)
        self.assertNotIn(token, again)


if __name__ == "__main__":
    unittest.main()
