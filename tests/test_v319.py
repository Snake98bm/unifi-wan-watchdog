"""Checks for 3.19 (modem sign-in and sensors, probe rounds, speed tests, DSL baseline, installers).
Run: python tests/test_v319.py"""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

os.environ.setdefault("PROBE_WAN", "wan1")
os.environ.update(UNIFI_API_KEY="test", ADMIN_PASSWORD="test-pw", DATA_DIR=tempfile.mkdtemp(),
                  UNIFI_URL="https://127.0.0.1:9")      # nothing listens: the app never reaches a real gateway
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "app"))
import capture  # noqa: E402
import dsl  # noqa: E402
import main  # noqa: E402
import modem  # noqa: E402

QM = "https://192.0.2.1/cgi-bin/quecmanager/at_cmd/fetch_data.sh"


class ModemSignIn(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.sent, self.answer = [], capture.LoginRefused("login refused - check QUECTEL_PASSWORD")
        old = capture.qmanager_login
        self.addCleanup(lambda: setattr(capture, "qmanager_login", old))
        capture.qmanager_login = self.login

    def login(self, session, base, password, timeout=10):
        self.sent.append(password)
        if self.answer:
            raise self.answer

    def capturer(self, password="one", host="192.0.2.1"):
        return capture.Capturer(self.dir, {"wan1": [{"url": QM.replace("192.0.2.1", host)}]},
                                auth_by_wan={"wan1": ("", password)})

    def try_it(self, c):
        errors = []
        return c._qm_login(None, c.qm_base("wan1"), "wan1", c.auth_by_wan["wan1"][1], errors), errors

    def test_a_refused_password_is_not_sent_again_after_a_restart(self):
        self.try_it(self.capturer())
        for _ in range(3):
            ok, errors = self.try_it(self.capturer())
            self.assertFalse(ok)
            self.assertIn("not retried", errors[0])
        self.assertEqual(self.sent, ["one"])
        self.assertTrue(self.capturer().login_refused("wan1"))
        with open(os.path.join(self.dir, "qmanager-refused.json")) as f:
            self.assertNotIn("one", f.read())
        self.assertEqual(self.capturer().list(), [])               # the file isn't taken for a save

    def test_another_password_modem_or_a_click_sends_it(self):
        self.try_it(self.capturer())
        self.try_it(self.capturer(password="two"))
        self.try_it(self.capturer(password="two", host="192.0.2.9"))
        c = self.capturer(password="two", host="192.0.2.9")
        self.assertTrue(c.login_refused("wan1"))
        c.allow_login("wan1")
        self.answer = None
        self.assertTrue(self.try_it(c)[0])
        self.assertEqual(self.sent, ["one", "two", "two", "two"])
        self.assertFalse(self.capturer(password="two", host="192.0.2.9").login_refused("wan1"))

    def test_what_counts_as_refused(self):
        class R:
            def __init__(self, status, data):
                self.status_code, self.data = status, data

            def json(self):
                if self.data is None:
                    raise ValueError
                return self.data

        import importlib.util
        fresh = importlib.util.module_from_spec(capture.__spec__)
        capture.__spec__.loader.exec_module(fresh)
        for status, data, refused in ((200, {"error": "invalid_password"}, True), (403, None, True),
                                      (200, {"error": "denied"}, True), (429, None, False), (502, None, False),
                                      (200, {"error": "setup_required"}, False)):
            session = type("S", (), {"post": lambda self, *a, _r=R(status, data), **k: _r})()
            with self.assertRaises(PermissionError) as e:
                fresh.qmanager_login(session, "https://192.0.2.1", "x")
            self.assertEqual(getattr(e.exception, "refused", False), refused, (status, data))


class ModemNumbers(unittest.TestCase):
    def test_nan_and_infinity_are_no_reading(self):
        for v in ("nan", "inf", float("-inf")):
            self.assertIsNone(modem.norm(v, "sinr"))
            self.assertIsNone(modem._num(v))

    def test_one_bad_history_entry_does_not_cost_the_others(self):
        store = modem.ModemStore(os.path.join(tempfile.mkdtemp(), "modem.db"))
        now = int(time.time())
        n = store.add_signal("wan1", [{"ts": now, "lte_sinr": [10, "nan", 3, 4]}, {"ts": "soon"}, {"ts": "inf"},
                                      {"ts": now + 1, "lte_sinr": [11, 2, 3, 4]}])
        self.assertEqual(n, 2)

    def test_cpu_sensor_of_both_modems(self):
        old = modem.table_values
        self.addCleanup(lambda: setattr(modem, "table_values", old))
        modem.table_values = lambda body: body
        m = modem.capture_metrics({"01-QTEMP": {"cpuss-0": "19", "mmw0": "-273"}})
        self.assertEqual((m["cpu_temp"], m.get("ambient_temp"), m.get("pa_temp")), (19, None, None))
        self.assertEqual(modem.capture_metrics({"01-QTEMP": {"cpuss-0-usr": "44"}})["cpu_temp"], 44)
        self.assertIsNone(modem.capture_metrics({"01-QTEMP": {"cpuss-0": "-273"}}).get("cpu_temp"))


class Sensors(unittest.TestCase):
    def test_a_failing_read_is_logged_once_and_the_host_key_can_be_forgotten(self):
        log, answers = [], [({}, modem.HOST_KEY_TEXT), ({}, modem.HOST_KEY_TEXT), ({"x": 1}, None)]
        events = type("E", (), {"add": lambda self, *a: log.append(a)})()
        sensors = type("S", (), {"configured": lambda self: True, "read": lambda self: answers.pop(0)})()
        cap = main.capturer.__class__(tempfile.mkdtemp(), {"wan1": [{"url": QM}]})
        w = modem.ModemWatch(None, events, {"modem_ssh": True}, capture=cap, sensors=sensors)
        for _ in range(3):
            w.sensor_page("wan1")
        self.assertEqual([a[0] for a in log], ["warn", "info"])
        self.assertIn("host key changed", log[0][2])

        known = os.path.join(tempfile.mkdtemp(), "known_hosts_modem")
        open(known, "w").close()
        s = modem.ModemSensors("192.0.2.1", "key", known)
        s.forget_host_key()
        s.forget_host_key()
        self.assertFalse(os.path.exists(known))

    def test_the_page_offers_both_buttons(self):
        old = dict(main.capturer.urls_by_wan), dict(main.capturer.auth_by_wan)
        self.addCleanup(lambda: (main.capturer.urls_by_wan.clear(), main.capturer.urls_by_wan.update(old[0]),
                                 main.capturer.auth_by_wan.clear(), main.capturer.auth_by_wan.update(old[1]),
                                 main.modem.sensor_error.clear(), main.capturer.allow_login("wan1")))
        main.capturer.urls_by_wan["wan1"] = [{"url": QM}]
        main.capturer.auth_by_wan["wan1"] = ("", "pw")
        c = main.app.test_client()
        c.post("/login", data={"password": "test-pw"})
        html = c.get("/modem?wan=wan1").get_data(as_text=True)
        self.assertNotIn("Try the sign-in again", html)
        self.assertNotIn("Forget modem host key", html)
        base = main.capturer.qm_base("wan1")
        main.capturer.qm_refused["wan1"] = capture.Capturer._refused_hash("pw", base, "ab" * 16)
        main.modem.sensor_error["wan1"] = modem.HOST_KEY_TEXT
        html = c.get("/modem?wan=wan1").get_data(as_text=True)
        self.assertIn("Try the sign-in again", html)
        self.assertIn("Forget modem host key", html)


class ProbeRounds(unittest.TestCase):
    def test_a_round_that_fails_during_a_speed_test_says_nothing(self):
        m, w = main.monitor, main.monitor.wans[0]
        old = m.probe_dir, m.settings.get("probe_check"), w.probe_fails
        self.addCleanup(lambda: (setattr(m, "probe_dir", old[0]), m.settings.set(probe_check=old[1]),
                                 setattr(w, "probe_fails", old[2])))
        m.probe_dir = "/probes"
        m.settings.set(probe_check=True)
        now = time.time()
        fail = {"ts": now, "interval": 30, "state": "fail", "detail": "x"}
        self.assertEqual(m._probe_verdict(fail, None, set(), now)[0], "fail")
        during = dict(fail, speedtest=True)
        verdict = m._probe_verdict(during, None, set(), now)
        self.assertEqual(verdict[0], "unknown")
        w.probe_fails = 1
        m._track_probe(w, verdict + (during,))
        self.assertEqual(w.probe_fails, 1)

    def test_rounds_start_every_interval(self):
        with open(os.path.join(ROOT, "app", "probe.py")) as f:
            line = next(ln for ln in f if "time.monotonic() + 1.0" in ln)
        for took, wait in ((2, 28), (11, 19), (29.5, 1), (45, 1)):
            clock = type("T", (), {"monotonic": staticmethod(lambda _t=took: 100 + _t)})
            scope = {"start": 100, "INTERVAL": 30, "time": clock}
            exec(line.strip(), scope)
            self.assertAlmostEqual(scope["end"] - (100 + took), wait)

    def test_a_request_the_probe_never_picked_up_is_taken_back(self):
        d = tempfile.mkdtemp()
        old = main.speed.probe_dir
        self.addCleanup(lambda: setattr(main.speed, "probe_dir", old))
        main.speed.probe_dir = d
        main.speed._write_request("wan1", {"id": 1})
        main.speed._cancel_request("wan1")
        main.speed._cancel_request("wan1")
        self.assertEqual(os.listdir(d), [])


class DslBaseline(unittest.TestCase):
    def sample(self, ts, boot, down):
        ln = {"line": "Line 1", "state": "Up", "down": down, "up": 6000, "ds_max": 70000, "us_max": 12000}
        return {"ts": ts, "boot": boot, "lines": [ln]}

    def test_the_text_says_when_the_baseline_is_not_the_reboot(self):
        near = dsl.rate_checks([self.sample(3600, 0, 50000), self.sample(9e5, 0, 30000)], "AT&T")
        self.assertIn("after the reboot (", near["sync_down"])
        far = dsl.rate_checks([self.sample(5e5, 0, 50000), self.sample(9e5, 0, 30000)], "AT&T")
        self.assertIn("the oldest save since the reboot", far["sync_down"])

    def test_at_start_the_saves_are_read_back_to_the_boot(self):
        m, w = main.monitor, main.monitor.wans[0]
        now = time.time()
        # newest first: 500 hourly saves since the boot, then 500 from before it
        samples = {f"s{i}": self.sample(now - i * 3600, now - 500 * 3600 if i < 500 else now - 2000 * 3600,
                                        30000 if i < 450 else 50000) for i in range(1000)}
        read = []
        old = m.capture, m._dsl_sample, w.dsl, w.dsl_samples
        self.addCleanup(lambda: (setattr(m, "capture", old[0]), m.__dict__.pop("_dsl_sample", None),
                                 setattr(w, "dsl", old[2]), setattr(w, "dsl_samples", old[3])))
        m.capture = type("C", (), {"list": lambda self, k: list(samples) if k == w.key else []})()
        m._dsl_sample = lambda name: read.append(name) or samples[name]
        m.load_dsl()
        self.assertEqual(len(w.dsl_samples), 500)
        self.assertLess(len(read), 505)
        self.assertIn("sync_down", w.dsl["alerts"])


@unittest.skipUnless(shutil.which("sh") and shutil.which("awk"), "needs sh and awk")
class Installers(unittest.TestCase):
    def test_both_scripts_read_the_same_in_bash(self):
        if not shutil.which("bash"):
            self.skipTest("no bash")
        for path in ("gateway/install-bounce.sh", "modem/install-sensors-key.sh"):
            r = subprocess.run(["bash", "-n", os.path.join(ROOT, path)], capture_output=True, text=True)
            self.assertEqual((r.returncode, r.stderr), (0, ""), path)

    def test_only_the_watchdogs_own_lines_go(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with open(os.path.join(ROOT, "gateway", "install-bounce.sh")) as f:
            text = f.read()
        text = text.replace("D=/data/wan-watchdog", f"D={d}/wd").replace("/root/.ssh", f"{d}/ssh").replace(
            "chown root:root", "true")
        script, ak = os.path.join(d, "install.sh"), os.path.join(d, "ssh", "authorized_keys")
        with open(script, "w") as f:
            f.write(text)
        os.makedirs(os.path.dirname(ak))
        locked = f'command="{d}/wd/wan-bounce.sh",no-pty ssh-ed25519 AAAAold old-watchdog'
        with open(ak, "w") as f:
            f.write("ssh-ed25519 AAAAmine wan-watchdog\nssh-ed25519 AAAAother me@pc\n" + locked + "\n")

        def run(key, *args):
            return subprocess.run(["sh", script, *args], env=dict(os.environ, WATCHDOG_PUBKEY=key), capture_output=True, text=True)

        for key in ("ssh-ed25519 AAAAnew wan-watchdog", "ssh-ed25519 AAAAnew the wan watchdog", "ssh-ed25519 AAAAnew"):
            r = run(key)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(ak) as f:
                lines = f.read().splitlines()
            self.assertEqual(lines[:2], ["ssh-ed25519 AAAAmine wan-watchdog", "ssh-ed25519 AAAAother me@pc"])
            self.assertEqual(len(lines), 3)
            self.assertTrue(lines[2].endswith(key))
        self.assertEqual(run("ssh-ed25519 AAAAnew x", "remove").returncode, 0)
        with open(ak) as f:
            self.assertEqual(len(f.read().splitlines()), 2)


if __name__ == "__main__":
    unittest.main()
