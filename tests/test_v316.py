"""Checks for 3.16 ("not managed" shown once, graphs on the Speed tests page). Run: python tests/test_v316.py"""
import os
import sys
import tempfile
import time
import unittest
from html import escape

os.environ.update(UNIFI_API_KEY="test", ADMIN_PASSWORD="test-pw", DATA_DIR=tempfile.mkdtemp(),
                  UNIFI_URL="https://127.0.0.1:9")      # nothing listens: the app never reaches a real gateway
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
import config  # noqa: E402
import main  # noqa: E402
from speedtest import chart_data  # noqa: E402


def test_row(ts, wan, state="done", **kw):
    return dict({"ts": ts, "wan": wan, "label": wan, "state": state, "down_mbps": None, "up_mbps": None,
                 "idle_ms": None, "down_ms": None, "up_ms": None}, **kw)


test_row.__test__ = False        # a helper, not a test


class NotManagedOnce(unittest.TestCase):
    def test_shown_once_at_the_top(self):
        c = main.app.test_client()
        c.post("/login", data={"password": "test-pw"})
        w = main.monitor.wans[0]
        old = main.monitor._enabled
        main.monitor._enabled = lambda key: key != w.key and old(key)
        self.addCleanup(setattr, main.monitor, "_enabled", old)
        w.note = "a note from before it was turned off"
        main.monitor._decide(time.time())
        self.assertEqual(w.note, "")
        html = c.get("/").get_data(as_text=True)
        self.assertEqual(html.lower().count("not managed"), 1)
        self.assertIn(">not managed</span>", html)


class OwnColours(unittest.TestCase):
    def test_event_log_and_modem_logs(self):
        c = main.app.test_client()
        c.post("/login", data={"password": "test-pw"})
        main.events.add("info", "wan1", "first line")
        main.events.add("info", "wan2", "second line")
        html = c.get("/log").get_data(as_text=True)
        for w in main.monitor.wans:
            self.assertIn(f'<span class="wan-tag {w.key}">{escape(w.label)}</span>', html)
        page = {"s": main.monitor.snapshot(), "view": "one", "wans": main.monitor.wans, "body": "<table></table>"}
        with main.app.test_request_context("/captures"):
            main.session["auth"] = True
            for wan, look in (("wan1", "cell"), ("wan2", "att")):       # only the AT&T box gets the AT&T look
                self.assertIn(f'<div class="{look}" ', main.render_template("captures.html", wan=wan, **page))


class Temperatures(unittest.TestCase):
    def setUp(self):
        self.c = main.app.test_client()
        self.c.post("/login", data={"password": "test-pw"})
        self.addCleanup(main.settings.set, temp_unit="F")
        main.modem_store.add_metrics("wan1", time.time() - 60, {"temp": 90, "case_temp": 35})

    def test_fahrenheit_by_default_celsius_on_request(self):
        self.assertEqual(config.FIELDS["temp_unit"][3], "F")
        pages = lambda: [self.c.get(u).get_data(as_text=True) for u in ("/modem?tab=health", "/modem")]   # noqa: E731
        for html in pages():
            self.assertIn("194 <small>°F</small>", html)
        self.assertIn("warn = 158, alert = 167", pages()[0])
        main.settings.set(temp_unit="C")
        for html in pages():
            self.assertIn("90 <small>°C</small>", html)
        self.assertIn("warn = 70, alert = 75", pages()[0])
        self.assertEqual(main.modem_store.latest("wan1", "case_temp")[1], 35)        # stored in °C either way

    def test_setting_is_checked(self):
        self.assertEqual(config.validate({"temp_unit": "C"}), ({"temp_unit": "C"}, []))
        self.assertTrue(config.validate({"temp_unit": "K"})[1])


class OtherModem(unittest.TestCase):
    """Another modem or firmware answering at the old address must not break the sampler or the pages."""

    def test_unexpected_status(self):
        c = main.app.test_client()
        c.post("/login", data={"password": "test-pw"})
        self.addCleanup(main.modem.status.pop, "wan1", None)
        for data in ({}, {"network": "x", "device": [], "signal_per_antenna": [1], "lte": None, "nr": 3},
                     {"network": {"bandwidth_details": 5, "type": 7}, "device": {"temperature": "hot"}}):
            main.modem.ingest_status("wan1", time.time(), data)
            for url in ("/", "/modem", "/modem?tab=health", "/speed"):
                self.assertEqual(c.get(url).status_code, 200, (data, url))


class SpeedCharts(unittest.TestCase):
    def test_chart_data(self):
        rows = [test_row(300, "wan2", down_mbps=50, up_mbps=12, idle_ms=33, down_ms=42, up_ms=139),   # newest first
                test_row(200, "wan1", "failed"),
                test_row(100, "wan1", down_mbps=100, up_mbps=18, down_ms=120)]
        down, up, idle, loaded = chart_data(rows, {"wan1": "Verizon"})
        self.assertEqual([(s["wan"], s["label"], s["points"]) for s in down["series"]],
                         [("wan1", "Verizon", [[100, 100]]), ("wan2", "wan2", [[300, 50]])])
        self.assertEqual([s["wan"] for s in idle["series"]], ["wan2"])          # no reading: no line
        self.assertEqual([s["points"] for s in loaded["series"]], [[[100, 120]], [[300, 139]]])
        self.assertEqual(chart_data([])[0]["series"], [])

    def test_page_has_the_graphs(self):
        c = main.app.test_client()
        c.post("/login", data={"password": "test-pw"})
        main.speed_store.add(test_row(time.time() - 60, "wan1", down_mbps=77.7, up_mbps=9.9))
        for days in (7, 365):
            html = c.get(f"/speed?days={days}").get_data(as_text=True)
            self.assertIn('id="sp-3"', html)
            self.assertIn("77.7]", html)


if __name__ == "__main__":
    unittest.main()
