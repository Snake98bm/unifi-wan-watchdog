"""Checks for 3.19 (link speed on the status page, the RM551's sensors). Run: python tests/test_v319.py"""
import os
import sys
import tempfile
import time
import unittest

os.environ.update(UNIFI_API_KEY="test", ADMIN_PASSWORD="test-pw", DATA_DIR=tempfile.mkdtemp(),
                  UNIFI_URL="https://127.0.0.1:9")      # nothing listens: the app never reaches a real gateway
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
import main  # noqa: E402
import modem  # noqa: E402
from atparse import at_html  # noqa: E402


class LinkSpeed(unittest.TestCase):
    def test_port_tile(self):
        c = main.app.test_client()
        c.post("/login", data={"password": "test-pw"})
        w = main.monitor.wans[0]
        for port, text in (({"up": True, "speed": 1000}, "1 Gbps"), ({"up": True, "speed": 2500}, "2.5 Gbps"),
                           ({"up": True, "speed": 100}, "100 Mbps"), ({"up": True}, "link up"),
                           ({"up": False, "speed": 1000}, "link down")):
            main.monitor._update(w, {"up": True, "ip": "203.0.113.10"}, port, time.time())
            self.assertIn(f">{text}</b>", c.get("/").get_data(as_text=True), port)


class Rm551Sensors(unittest.TestCase):
    def test_names_and_empty_sockets(self):
        vals = modem.parse_sensors("in_temp_pmx75_sdx_case_therm_input:13266\nin_temp_pmx75_pa_therm1_input:11108\n"
                                   "in_temp_pmx75_pa_therm2_input:-40960\nin_voltage_pmx75_vph_pwr_input:3983433\n")
        self.assertEqual({modem.SSH_SENSORS[k][0]: v for k, v in vals.items()},
                         {"case_temp": 13.3, "pa1_temp": 11.1, "vph_mv": 3983.4})


class TileCharts(unittest.TestCase):
    def test_poe_and_supply(self):
        now = time.time()
        old, main.modem.qm_wans = main.modem.qm_wans, lambda: ["wan2"]
        self.addCleanup(setattr, main.modem, "qm_wans", old)
        self.assertIsNone(main.modem_snaps()["wan2"]["poe_w_spark"])                 # nothing saved yet: no chart
        for i, (w, mv) in enumerate(((0.9, 3980), (4.2, 3950), (1.3, 3980))):
            main.modem_store.add_metrics("wan2", now - 7200 + i * 1800, {"poe_w": w, "supply_mv": mv})
        c = main.app.test_client()
        c.post("/login", data={"password": "test-pw"})
        html = c.get("/").get_data(as_text=True)
        self.assertIn("24 h: 0.9–4.2 W", html)
        self.assertIn("24 h: 3.95–3.98 V", html)
        self.assertEqual(html.count('class="spark"'), 2)                            # no temperature saved here


class NewModemSensors(unittest.TestCase):
    def test_cpu(self):
        for name, value, want in (("cpuss-0", "19", 19), ("cpuss-0-usr", "74", 74), ("cpuss-0", "-273", None)):
            page = at_html("AT+QTEMP", [f'+QTEMP:"{name}","{value}"'])
            self.assertEqual(modem.capture_metrics({"AT_QTEMP": page}).get("cpu_temp"), want)


if __name__ == "__main__":
    unittest.main()
