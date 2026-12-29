"""Checks for 3.18 (speed-test schedule per WAN, changed on the Speed tests page). Run: python tests/test_v318.py"""
import os
import sys
import tempfile
import unittest
from datetime import datetime

os.environ.update(UNIFI_API_KEY="test", ADMIN_PASSWORD="test-pw", DATA_DIR=tempfile.mkdtemp(),
                  UNIFI_URL="https://127.0.0.1:9")      # nothing listens: the app never reaches a real gateway
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
import config  # noqa: E402
import main  # noqa: E402
import speedtest  # noqa: E402


class Parsing(unittest.TestCase):
    def test_per_wan_entries(self):
        self.assertEqual(speedtest.parse_schedule("19:00=wan1, 1:30"), [(1, 30, ""), (19, 0, "wan1")])
        self.assertEqual(speedtest.parse_times("19:00=wan1 19:00=wan2"), [(19, 0)])
        clean = lambda v: config.validate({"speedtest_times": v})[0].get("speedtest_times")   # noqa: E731
        self.assertEqual(clean("19:00=wan1, 1:30"), "01:30, 19:00=wan1")
        self.assertEqual(clean("19:00=wan1, 19:00, 19:00=vpn"), "19:00, 19:00=vpn")       # every WAN covers WAN 1
        self.assertEqual(clean(""), "")
        for bad in ("19:00=wan3", "19:00=", "25:00=wan1"):
            self.assertTrue(config.validate({"speedtest_times": bad})[1], bad)


class Page(unittest.TestCase):
    def setUp(self):
        self.c = main.app.test_client()
        self.c.post("/login", data={"password": "test-pw"})
        self.c.get("/speed")
        with self.c.session_transaction() as s:
            self.csrf = s["csrf"]
        main.settings.set(speedtest_times="01:30, 19:00", speedtest_enabled=True, speedtest_last=None)
        old = main.speed.start, main.speed.probe_dir
        self.addCleanup(lambda: (setattr(main.speed, "start", old[0]), setattr(main.speed, "probe_dir", old[1])))

    def change(self, **data):
        r = self.c.post("/speed/schedule", data=dict(data, csrf=self.csrf), follow_redirects=True)
        return r.get_data(as_text=True)

    def test_add_and_remove(self):
        label = main.monitor.wans[0].label
        html = self.change(action="add", time="20:15", wan="wan1")
        self.assertEqual(main.settings.get("speedtest_times"), "01:30, 19:00, 20:15=wan1")
        self.assertIn("8:15 PM", html)
        self.assertIn("already on the schedule", self.change(action="add", time="19:00", wan="wan1"))
        self.assertIn("already on the schedule", self.change(action="add", time="20:15", wan="wan1"))
        for bad in ({"time": "nope"}, {"time": ""}, {"time": "20:00", "wan": "x"}, {"time": "20:00, 21:00"}):
            self.assertIn("pick a time", self.change(action="add", **bad))
        self.assertNotIn("8:15 PM", self.change(action="remove", entry="20:15=wan1"))
        self.change(action="remove", entry="01:30")
        self.assertIn("Nothing scheduled yet", self.change(action="remove", entry="19:00"))
        self.assertIn("any more", self.change(action="remove", entry="19:00"))
        self.assertTrue(label)

    def test_switch(self):
        self.assertIn("Scheduled tests are off", self.change(action="switch"))
        self.assertFalse(main.settings.get("speedtest_enabled"))
        self.assertNotIn("Scheduled tests are off", self.change(action="switch", enabled="on"))
        self.assertTrue(main.settings.get("speedtest_enabled"))

    def test_needs_login_and_csrf(self):
        self.assertEqual(self.c.post("/speed/schedule", data={"action": "switch"}).status_code, 400)
        other = main.app.test_client()
        self.assertNotEqual(other.post("/speed/schedule", data={"action": "switch"}).status_code, 200)
        self.assertTrue(main.settings.get("speedtest_enabled"))

    def test_api_tokens(self):
        for scope, code in (("full", 200), ("limited", 403)):
            token, _ = main.api_tokens.create(f"t-{scope}", scope)
            r = self.c.post("/speed/schedule", json={"action": "add", "time": "21:00", "wan": "wan2"},
                            headers={"Authorization": f"Bearer {token}"})
            self.assertEqual(r.status_code, code)
        self.assertEqual(main.settings.get("speedtest_times"), "01:30, 19:00, 21:00=wan2")

    def test_tick_runs_only_what_is_due(self):
        got = []
        main.speed.probe_dir = main.speed.probe_dir or tempfile.mkdtemp()
        main.speed.start = lambda trigger, only=None: (got.append(only), (len(got) < 3, "busy"))[1]
        main.settings.set(speedtest_times="19:00=wan1, 20:00, 21:00=wan1, 21:00=wan2")
        for h, ok in ((19, True), (20, True), (21, False)):
            self.assertEqual(main.speed.tick(datetime(2026, 12, 29, h, 0)), ok)
        both = {"wan1", "wan2"}
        self.assertEqual(got[0], {"wan1"})
        self.assertTrue(both <= got[1])
        self.assertEqual(got[2], both)
        self.assertIn("21:00 speed test not run: busy", main.events.recent()[0]["message"])


if __name__ == "__main__":
    unittest.main()
