"""Checks for the 3.13 code-review fixes: the event log can't stop the watchdog, lone probe failures are checked
against the gateway's own monitors, the gateway's certificate is pinned, carrier-grade NAT is not "private", the
scheduled modem reboot waits for a safe moment, counters survive a restart and /healthz means "the loop runs".
Run: python tests/test_review_313.py"""
import datetime
import http.server
import json
import os
import shutil
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
from test_monitor import CFG, Clock, FakeBouncer, FakeGateway, FakeProbes, FakeRebootCapture  # noqa: E402

import monitor as monitor_mod  # noqa: E402
import probe  # noqa: E402
import unifi  # noqa: E402
from monitor import Monitor  # noqa: E402
from store import Events, Probes, Settings  # noqa: E402

try:
    import requests
    REAL_REQUESTS = hasattr(requests, "adapters") and hasattr(requests, "get")
except ImportError:
    REAL_REQUESTS = False


class BrokenEvents(Events):
    """An event log whose database can't be written (disk full, file locked)."""
    def _db(self):
        raise sqlite3.OperationalError("database or disk is full")


class EventLogTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_a_failing_database_never_raises(self):
        ev = Events(os.path.join(self.tmp, "e.db"))
        self.assertIsNotNone(ev.add("info", None, "first"))
        real = ev._db
        ev._db = lambda: (_ for _ in ()).throw(sqlite3.OperationalError("database or disk is full"))
        self.assertIsNone(ev.add("warn", "wan1", "lost"))
        self.assertIsNone(ev.add("warn", "wan1", "lost too"))
        ev.set_level([1], "warn")                       # must not raise either
        self.assertEqual(ev.failed, 2)
        self.assertIn("full", ev.broken)
        ev._db = real
        self.assertIsNotNone(ev.add("info", None, "back"))
        self.assertIsNone(ev.broken)
        self.assertEqual([e["message"] for e in ev.recent()][0], "back")

    def test_old_lines_are_dropped_while_running(self):
        ev = Events(os.path.join(self.tmp, "e.db"), keep_days=1)
        ev.PRUNE_EVERY = 3
        with ev._db() as db:
            db.execute("INSERT INTO events VALUES (?, ?, ?, ?)", (1000.0, "info", None, "ancient"))
        ev.add("info", None, "a")
        ev.add("info", None, "b")
        self.assertIn("ancient", [e["message"] for e in ev.recent()])
        ev.add("info", None, "c")                       # the third line trims
        self.assertNotIn("ancient", [e["message"] for e in ev.recent()])

    def test_the_watch_loop_survives_a_dead_event_log(self):
        gw, clock = FakeGateway(), Clock()
        settings = Settings(os.path.join(self.tmp, "s.json"), {"enabled": True, "dry_run": False})
        mon = Monitor(dict(CFG, check_interval=0.01), gw, Events(os.path.join(self.tmp, "e.db")), settings,
                      clock=clock)
        mon.async_captures = False
        mon.events = BrokenEvents.__new__(BrokenEvents)
        mon.events.__dict__.update(Events(os.path.join(self.tmp, "e2.db")).__dict__)
        rounds = []
        mon.check = lambda: (rounds.append(1), (_ for _ in ()).throw(RuntimeError("boom")))
        mon.daemon = True
        mon.start()
        try:
            for _ in range(300):
                if len(rounds) >= 3:
                    break
                threading.Event().wait(0.01)
        finally:
            mon.stop()
            mon.join(2)
        self.assertGreaterEqual(len(rounds), 3)         # the loop kept going round
        self.assertEqual(mon.last_loop, clock.t)


class ErrorLogTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.gw, self.clock = FakeGateway(), Clock()
        self.events = Events(os.path.join(self.tmp, "e.db"))
        self.settings = Settings(os.path.join(self.tmp, "s.json"), {"enabled": True, "dry_run": False})
        self.mon = Monitor(CFG, self.gw, self.events, self.settings, clock=self.clock)
        self.mon.async_captures = False
        self.mon.check()

    def messages(self):
        return [e["message"] for e in self.events.recent(500)]

    def test_a_lasting_error_is_one_line_an_hour(self):
        for _ in range(100):                            # 50 minutes of checks
            self.clock.t += 30
            self.mon._error("check failed: something lasting")
            self.mon.check()                            # a good check in between used to reset the "seen" memory
        self.assertEqual(sum("something lasting" in m for m in self.messages()), 1)
        self.clock.t += monitor_mod.ERROR_REPEAT_SECONDS
        self.mon._error("check failed: something lasting")
        self.assertEqual(sum("something lasting" in m for m in self.messages()), 2)

    def test_reachable_again_only_after_the_gateway_was_unreachable(self):
        self.mon._error("check failed: not about the gateway")
        self.clock.run(self.mon, 2)
        self.assertFalse(any("reachable again" in m for m in self.messages()))
        good = self.gw.gateway
        self.gw.gateway = lambda: (_ for _ in ()).throw(unifi.UniFiError("GET stat/device: timeout"))
        self.clock.run(self.mon, 2)
        self.assertEqual(sum("Can't read the gateway" in m for m in self.messages()), 1)
        self.gw.gateway = good
        self.clock.run(self.mon, 2)
        self.assertEqual(sum("reachable again" in m for m in self.messages()), 1)


class VouchingGateway(FakeGateway):
    """A gateway that also reports its own internet monitors, like UniFi OS 5/6 does."""
    def __init__(self):
        super().__init__()
        self.alive = {"wan1": True, "wan2": True}
        self.availability = {"wan1": 100.0, "wan2": 100.0}

    def gateway(self):
        gw = super().gateway()
        for key, group in (("wan1", "WAN"), ("wan2", "WAN2")):
            gw[key]["availability"] = self.availability[key]
            gw.setdefault("last_wan_status", {})[group] = {"alive": self.alive[key], "ip": gw[key].get("ip")}
        return gw


class LoneProbeTests(unittest.TestCase):
    """Review finding: one probe container losing its own network made the watchdog reset a working line."""
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.dir = os.path.join(self.tmp, "probes")
        os.makedirs(self.dir)
        self.gw, self.clock = VouchingGateway(), Clock()
        self.events = Events(os.path.join(self.tmp, "e.db"))
        self.settings = Settings(os.path.join(self.tmp, "s.json"),
                                 {"enabled": True, "dry_run": False, "probe_check": True})
        self.bouncer = FakeBouncer()
        self.mon = Monitor(CFG, self.gw, self.events, self.settings, clock=self.clock, bouncer=self.bouncer,
                           probe_dir=self.dir, probe_history=Probes(os.path.join(self.tmp, "p.db")))
        self.mon.async_captures = False
        self.state = {"wan1": "ok", "wan2": "ok"}
        self.exit = {"wan1": "203.0.113.10", "wan2": "198.51.100.20"}
        self.run_for(0.5)

    def run_for(self, minutes):
        for _ in range(int(minutes * 2)):
            self.clock.t += 30
            for key, state in self.state.items():
                ok = state == "ok"
                with open(os.path.join(self.dir, f"{key}.json"), "w") as f:
                    json.dump({"wan": key, "ts": self.clock.t, "ip": "192.0.2.50", "interval": 30, "state": state,
                               "detail": "6/6 pings" if ok else "0/6 pings, Cloudflare unreachable",
                               "targets": [{"target": "1.1.1.1", "sent": 3, "recv": 3 if ok else 0,
                                            "avg_ms": 40.0 if ok else None}],
                               "trace": {"ok": ok, "exit_ip": self.exit[key] if ok else None}}, f)
            self.mon.check()

    def messages(self):
        return [e["message"] for e in self.events.recent(500)]

    def test_a_probe_failing_alone_is_not_believed_while_the_gateway_reaches_the_internet(self):
        self.state["wan2"] = "fail"
        self.run_for(30)
        self.assertEqual(self.bouncer.bounces, [])
        self.assertEqual(self.gw.cycles, [])
        self.assertEqual(self.mon._wan("wan2").state, "up")
        self.assertEqual(sum("points at the probe" in m for m in self.messages()), 1)     # said once
        self.state["wan2"] = "ok"
        self.run_for(1)
        self.assertEqual(sum("probe answers again" in m for m in self.messages()), 1)

    def test_the_probe_counts_once_the_gateway_stops_vouching(self):
        self.state["wan2"] = "fail"
        self.run_for(2)
        self.assertEqual(self.mon._wan("wan2").state, "up")
        self.gw.alive["wan2"] = False                   # the gateway's own monitors lose the line too
        self.run_for(1)
        self.assertEqual(self.mon._wan("wan2").state, "offline")
        self.run_for(5)
        self.assertEqual(self.bouncer.bounces, ["eth0"])
        self.assertTrue(any("no longer vouch" in m for m in self.messages()))

    def test_less_than_full_availability_vouches_for_nothing(self):
        self.gw.availability["wan2"] = 97.5
        self.state["wan2"] = "fail"
        self.run_for(6)
        self.assertEqual(self.bouncer.bounces, ["eth0"])

    def test_gateway_alive_needs_every_sign(self):
        alive = Monitor._gateway_alive
        info = {"up": True, "availability": 100.0}
        status = {"last_wan_status": {"WAN": {"alive": True}, "WAN2": {"alive": True}}}
        self.assertEqual(alive(status, {"wan1": info, "wan2": info}), {"wan1": True, "wan2": True})
        self.assertFalse(alive({}, {"wan1": info})["wan1"])                         # old firmware: no report
        self.assertFalse(alive(status, {"wan1": {"up": True}})["wan1"])             # no availability
        self.assertFalse(alive(status, {"wan1": dict(info, availability="x")})["wan1"])
        self.assertFalse(alive(status, {"wan1": dict(info, up=False)})["wan1"])
        self.assertFalse(alive({"last_wan_status": {"WAN": {"alive": "true"}}}, {"wan1": info})["wan1"])

    def test_gateway_alive_takes_whatever_the_firmware_sends(self):
        """3.13 stopped watching on a gateway whose last_wan_status holds plain text, not a dict per WAN."""
        alive = Monitor._gateway_alive
        info = {"up": True, "availability": 100.0}
        infos = {"wan1": info, "wan2": info}
        self.assertEqual(alive({"last_wan_status": {"WAN": "online", "WAN2": "offline"}}, infos),
                         {"wan1": True, "wan2": False})
        self.assertEqual(alive({"last_wan_status": {"WAN": "online"},
                                "last_wan_interfaces": {"WAN2": {"alive": True}}}, infos),
                         {"wan1": True, "wan2": True})
        for odd in ("online", ["WAN"], 5, None, {"WAN": 1, "WAN2": ["x"]}):
            self.assertEqual(alive({"last_wan_status": odd, "last_wan_interfaces": odd}, infos),
                             {"wan1": False, "wan2": False})
        self.assertEqual(alive({}, {"wan1": "text", "wan2": None}), {"wan1": False, "wan2": False})

    def test_text_status_from_the_gateway_does_not_stop_the_check(self):
        real = self.gw.gateway

        def text_status():
            gw = real()
            gw["last_wan_status"] = {"WAN": "online", "WAN2": "online"}
            return gw
        self.gw.gateway = text_status
        self.state["wan2"] = "fail"
        self.run_for(10)                                # check() must not raise, and the text vouches
        self.assertEqual(self.bouncer.bounces, [])
        self.assertEqual(self.mon.last_check, self.clock.t)

    def test_a_probe_cut_off_from_its_own_gateway_is_never_proof(self):
        self.gw.alive["wan2"] = False                   # nothing vouches for the line
        self.state["wan2"] = "no-gateway"
        self.run_for(30)
        self.assertEqual(self.bouncer.bounces, [])
        self.assertEqual(self.gw.cycles, [])
        self.assertEqual(self.mon._wan("wan2").probe_verdict, "unknown")


class FirstHopTests(unittest.TestCase):
    def check(self, state, gw, answers, seen):
        memory = {"seen": seen}
        asked = []

        def reach(ip):
            asked.append(ip)
            return answers
        out = probe.first_hop_check(state, "0/6 pings", gateway=lambda: gw, reach=reach, memory=memory)
        return out, memory, asked

    def test_internet_ok_learns_that_the_gateway_answers(self):
        (state, _detail, info), memory, asked = self.check("ok", "192.0.2.1", True, False)
        self.assertEqual((state, memory["seen"], asked), ("ok", True, ["192.0.2.1"]))
        self.assertTrue(info["seen"])
        _, _, asked = self.check("ok", "192.0.2.1", True, True)
        self.assertEqual(asked, [])                     # already known: no extra ping every round

    def test_line_dead_but_gateway_answers_stays_fail(self):
        (state, detail, info), _, _ = self.check("fail", "192.0.2.1", True, True)
        self.assertEqual(state, "fail")
        self.assertIn("own gateway 192.0.2.1 answers", detail)
        self.assertTrue(info["ok"])

    def test_gateway_gone_after_it_answered_is_the_probes_problem(self):
        (state, detail, info), _, _ = self.check("fail", "192.0.2.1", False, True)
        self.assertEqual(state, "no-gateway")
        self.assertIn("not proof against the line", detail)
        self.assertFalse(info["ok"])

    def test_lost_route_after_the_gateway_answered(self):
        (state, detail, _), _, asked = self.check("fail", None, False, True)
        self.assertEqual((state, asked), ("no-gateway", []))
        self.assertIn("lost its default route", detail)

    def test_a_gateway_that_never_answered_proves_nothing(self):
        (state, detail, _), memory, _ = self.check("fail", "192.0.2.1", False, False)
        self.assertEqual((state, detail, memory["seen"]), ("fail", "0/6 pings", False))


class AddressTests(unittest.TestCase):
    def test_carrier_grade_nat_is_not_a_modem_fault(self):
        self.assertFalse(unifi.is_private("100.64.0.1"))
        self.assertFalse(unifi.is_private("100.127.255.254"))
        self.assertTrue(unifi.is_cgnat("100.100.1.2"))
        self.assertFalse(unifi.is_cgnat("100.128.0.1"))
        self.assertFalse(unifi.is_cgnat("nonsense"))
        self.assertTrue(unifi.is_private("192.168.225.44"))
        self.assertTrue(unifi.is_private("10.0.0.5"))

    def test_a_cgnat_address_never_power_cycles(self):
        tmp = tempfile.mkdtemp()
        gw, clock = FakeGateway(), Clock()
        mon = Monitor(CFG, gw, Events(os.path.join(tmp, "e.db")),
                      Settings(os.path.join(tmp, "s.json"), {"enabled": True, "dry_run": False}), clock=clock)
        mon.async_captures = False
        gw.wan["wan1"] = {"up": True, "ip": "100.72.14.9"}
        clock.run(mon, 30)
        self.assertEqual(gw.cycles, [])


class CounterTests(unittest.TestCase):
    def test_power_cycle_counters_survive_a_restart(self):
        tmp = tempfile.mkdtemp()
        gw, clock = FakeGateway(), Clock()
        events = Events(os.path.join(tmp, "e.db"))
        path = os.path.join(tmp, "s.json")
        settings = Settings(path, {"enabled": True, "dry_run": False})
        mon = Monitor(CFG, gw, events, settings, clock=clock)
        mon.async_captures = False
        mon.check()
        gw.wan["wan1"] = {"up": False, "ip": None}
        clock.run(mon, 6)
        self.assertEqual(gw.cycles, [8])
        before = mon._wan("wan1")
        self.assertEqual(before.cycles_today, 1)

        again = Monitor(CFG, gw, events, Settings(path, {"enabled": True, "dry_run": False}), clock=clock)
        again.async_captures = False                    # "the container restarted"
        after = again._wan("wan1")
        self.assertEqual((after.cycles_today, after.cycle_day, after.last_cycle),
                         (before.cycles_today, before.cycle_day, before.last_cycle))
        clock.run(again, 20)                            # still down, but the 30 min cooldown still holds
        self.assertEqual(gw.cycles, [8])

    def test_damaged_saved_counters_are_ignored(self):
        tmp = tempfile.mkdtemp()
        settings = Settings(os.path.join(tmp, "s.json"), {"enabled": True, "dry_run": False})
        for bad in ("text", {"wan1": "x"}, {"wan1": {"last": "abc", "day": "20261201", "count": "many"}}):
            settings.set(cycle_state=bad)
            mon = Monitor(CFG, FakeGateway(), Events(os.path.join(tmp, "e.db")), settings, clock=Clock())
            self.assertEqual((mon._wan("wan1").cycles_today, mon._wan("wan1").last_cycle), (0, None))


class BoxRebootTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.gw, self.clock = FakeGateway(), Clock()
        self.events = Events(os.path.join(self.tmp, "e.db"))
        self.settings = Settings(os.path.join(self.tmp, "s.json"), {"enabled": True, "dry_run": False})
        self.cap = FakeRebootCapture()
        self.mon = Monitor(CFG, self.gw, self.events, self.settings, clock=self.clock, capture=self.cap,
                           probe_history=FakeProbes(None))
        self.mon.async_captures = False
        self.mon.check()

    def messages(self):
        return [e["message"] for e in self.events.recent(500)]

    def test_hour_zero_means_midnight(self):
        self.settings.set(box_reboot=True, box_reboot_wan="wan2", box_reboot_hour=0, box_reboot_latency_ms=0)
        self.assertEqual(self.mon._box_hour(), 0)
        self.assertFalse(self.mon.box_reboot_tick(datetime.datetime(2026, 11, 5, 4, 0)))    # it used to run at 4
        self.assertTrue(self.mon.box_reboot_tick(datetime.datetime(2026, 11, 6, 0, 0)))
        self.assertEqual(self.cap.reboots, ["wan2"])
        self.assertEqual(self.mon.snapshot()["box_reboot"]["hour"], 0)

    def test_unset_or_nonsense_hour_is_four(self):
        for value in (None, "", "x"):
            self.settings.data["box_reboot_hour"] = value
            self.assertEqual(self.mon._box_hour(), 4)

    def test_waits_while_the_other_line_is_down_then_runs(self):
        self.settings.set(box_reboot=True, box_reboot_wan="wan2", box_reboot_hour=4, box_reboot_latency_ms=0)
        self.gw.wan["wan1"] = {"up": False, "ip": None}                 # Verizon down: AT&T is the only line
        self.clock.run(self.mon, 1)
        at = datetime.datetime(2026, 11, 5, 4, 0)
        self.assertFalse(self.mon.box_reboot_tick(at))
        self.assertFalse(self.mon.box_reboot_tick(at + datetime.timedelta(minutes=1)))
        self.assertEqual(self.cap.reboots, [])
        self.assertEqual(sum("is waiting: no other line is up" in m for m in self.messages()), 1)
        self.gw.wan["wan1"] = {"up": True, "ip": "203.0.113.10"}
        self.mon.busy = None
        self.clock.run(self.mon, 1)
        self.assertTrue(self.mon.box_reboot_tick(at + datetime.timedelta(minutes=20)))
        self.assertEqual(self.cap.reboots, ["wan2"])

    def test_waits_while_a_reset_is_going_on(self):
        self.settings.set(box_reboot=True, box_reboot_wan="wan2", box_reboot_hour=4, box_reboot_latency_ms=0)
        self.mon.busy = {"wan": "wan1", "since": self.clock.t, "what": "power cycle", "until": self.clock.t + 600}
        self.assertFalse(self.mon.box_reboot_tick(datetime.datetime(2026, 11, 5, 4, 0)))
        self.assertEqual(self.cap.reboots, [])
        self.assertTrue(any("is waiting: Verizon is being reset" in m for m in self.messages()))

    def test_a_whole_hour_of_waiting_is_logged_as_skipped(self):
        self.settings.set(box_reboot=True, box_reboot_wan="wan2", box_reboot_hour=4, box_reboot_latency_ms=0)
        self.gw.wan["wan1"] = {"up": False, "ip": None}
        self.clock.run(self.mon, 1)
        self.assertFalse(self.mon.box_reboot_tick(datetime.datetime(2026, 11, 5, 4, 59)))
        self.assertFalse(self.mon.box_reboot_tick(datetime.datetime(2026, 11, 5, 5, 0)))
        self.assertFalse(self.mon.box_reboot_tick(datetime.datetime(2026, 11, 5, 5, 1)))
        self.assertEqual(sum("skipped today" in m for m in self.messages()), 1)
        self.assertEqual(self.cap.reboots, [])
        self.assertEqual(self.settings.get("box_reboot_last"), "20261105")


class HealthTests(unittest.TestCase):
    """main.health without importing main (which needs flask)."""
    @classmethod
    def setUpClass(cls):
        src = open(os.path.join(os.path.dirname(__file__), "..", "app", "main.py")).read()
        start = src.index("def health(")
        cls.ns = {}
        exec(src[start:src.index("\n\n\n", start)], cls.ns)

    def test_health(self):
        health = self.ns["health"]
        self.assertEqual(health(None, False, 1060, 1000, 30), ("ok", 200))              # still starting
        self.assertEqual(health(None, False, 2000, 1000, 30)[1], 503)                   # loop never started
        self.assertEqual(health(1990, False, 2000, 1000, 30)[1], 503)                   # loop died
        self.assertEqual(health(1990, True, 2000, 1000, 30), ("ok", 200))               # going round
        self.assertEqual(health(1870, True, 2000, 1000, 30)[1], 503)                    # stuck > 4 rounds
        self.assertEqual(health(1500, True, 2000, 1000, 300), ("ok", 200))              # a long interval is fine


class PinLogicTests(unittest.TestCase):
    A, B = "ab" * 32, "cd" * 32

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.pin_file = os.path.join(self.tmp, "unifi-cert.sha256")

    def test_normalize(self):
        self.assertEqual(unifi.normalize_fingerprint("AB:" * 31 + "AB"), self.A)
        self.assertEqual(unifi.normalize_fingerprint(" " + self.A.upper() + "\n"), self.A)
        self.assertIsNone(unifi.normalize_fingerprint("abcd"))
        self.assertIsNone(unifi.normalize_fingerprint(None))

    def test_bad_settings_are_refused_at_start(self):
        with self.assertRaises(ValueError):
            unifi.UniFi("https://gw.example", "key", pin="not-a-fingerprint")
        with open(self.pin_file, "w") as f:
            f.write("garbage\n")
        with self.assertRaises(ValueError):
            unifi.UniFi("https://gw.example", "key", pin_file=self.pin_file)

    @unittest.skipUnless(REAL_REQUESTS, "needs requests")
    def test_first_contact_remembers_and_later_starts_reuse(self):
        asked = []
        c = unifi.UniFi("https://gw.example", "key", pin_file=self.pin_file,
                        fetch=lambda url, timeout: asked.append(url) or self.A.upper())
        self.assertIsNone(c.pin)
        c._ensure_pin()
        c._ensure_pin()
        self.assertEqual((c.pin, asked), (self.A, ["https://gw.example"]))
        self.assertEqual(open(self.pin_file).read().strip(), self.A)
        self.assertIn("Remembered the gateway's certificate", c.pin_note)
        self.assertIsInstance(c.session.get_adapter("https://gw.example/x"), unifi._PinnedAdapter)

        again = unifi.UniFi("https://gw.example", "key", pin_file=self.pin_file,
                            fetch=lambda url, timeout: self.fail("must not look again"))
        again._ensure_pin()
        self.assertEqual((again.pin, again.pin_note), (self.A, None))

    @unittest.skipUnless(REAL_REQUESTS, "needs requests")
    def test_a_pin_set_by_hand_wins_and_writes_nothing(self):
        c = unifi.UniFi("https://gw.example", "key", pin=self.B, pin_file=self.pin_file,
                        fetch=lambda url, timeout: self.fail("must not look"))
        c._ensure_pin()
        self.assertEqual(c.pin, self.B)
        self.assertFalse(os.path.exists(self.pin_file))

    @unittest.skipUnless(REAL_REQUESTS, "needs requests")
    def test_unreadable_certificate_is_a_gateway_error_and_nothing_is_pinned(self):
        def fetch(url, timeout):
            raise ConnectionRefusedError("refused")
        c = unifi.UniFi("https://gw.example", "key", pin_file=self.pin_file, fetch=fetch)
        with self.assertRaises(unifi.UniFiError):
            c._request("GET", "/x")
        self.assertIsNone(c.pin)
        self.assertFalse(os.path.exists(self.pin_file))

    @unittest.skipUnless(REAL_REQUESTS, "needs requests")
    def test_a_pin_that_cannot_be_saved_still_holds(self):
        c = unifi.UniFi("https://gw.example", "key", pin_file=os.path.join(self.tmp, "missing", "dir", "pin"),
                        fetch=lambda url, timeout: self.A)
        c._ensure_pin()
        self.assertEqual(c.pin, self.A)
        self.assertIn("could not be saved", c.pin_note)

    @unittest.skipUnless(REAL_REQUESTS, "needs requests")
    def test_verify_true_or_no_pin_settings_means_no_pinning(self):
        for kwargs in ({}, {"verify": True, "pin_file": self.pin_file}):
            c = unifi.UniFi("https://gw.example", "key", fetch=lambda url, timeout: self.fail("no"), **kwargs)
            c._ensure_pin()
            self.assertIsNone(c.pin)


class _Handler(http.server.BaseHTTPRequestHandler):
    seen = []

    def do_GET(self):
        type(self).seen.append(self.headers.get("X-API-KEY"))
        body = b'{"data": [{"type": "udm", "mac": "aa"}]}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@unittest.skipUnless(REAL_REQUESTS and shutil.which("openssl"), "needs requests and openssl")
class PinOverRealTlsTests(unittest.TestCase):
    """A real TLS server on 127.0.0.1 with a self-signed certificate, like the gateway's."""
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.servers = []

    @classmethod
    def tearDownClass(cls):
        for s in cls.servers:
            s.shutdown()
            s.server_close()

    def serve(self, name):
        key, crt = os.path.join(self.tmp, name + ".key"), os.path.join(self.tmp, name + ".crt")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj",
                        "/CN=unifi.local", "-keyout", key, "-out", crt], check=True, capture_output=True)
        handler = type("H", (_Handler,), {"seen": []})
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        srv.handle_error = lambda *a: None      # a refused handshake is the point of the test, not news
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.servers.append(srv)
        return f"https://127.0.0.1:{srv.server_address[1]}", handler

    def client(self, url, **kwargs):
        c = unifi.UniFi(url, "the-key", timeout=5, **kwargs)
        c.session.trust_env = False             # never through a proxy: the server is on this machine
        return c

    def test_remembered_certificate_is_accepted_and_another_one_gets_nothing(self):
        pin_file = os.path.join(self.tmp, "pin-a")
        url, handler = self.serve("a")
        c = self.client(url, pin_file=pin_file)
        self.assertEqual(c._request("GET", "/x")["data"][0]["mac"], "aa")
        self.assertEqual(handler.seen, ["the-key"])
        self.assertEqual(open(pin_file).read().strip(), unifi.fetch_fingerprint(url))

        other_url, other = self.serve("b")      # "something else answers at the gateway's address"
        imposter = self.client(other_url, pin_file=pin_file)
        with self.assertRaises(unifi.CertChanged) as caught:
            imposter._request("GET", "/x")
        self.assertIn("DIFFERENT certificate", str(caught.exception))
        self.assertIn("Nothing was sent", str(caught.exception))
        self.assertEqual(other.seen, [])        # the API key never left
        self.assertIsInstance(caught.exception, unifi.UniFiError)   # the monitor treats it as "can't read"

    def test_a_pin_set_by_hand(self):
        url, handler = self.serve("c")
        good = unifi.fetch_fingerprint(url)
        self.assertEqual(self.client(url, pin=good)._request("GET", "/x")["data"][0]["type"], "udm")
        with self.assertRaises(unifi.CertChanged):
            self.client(url, pin="00" * 32)._request("GET", "/x")
        self.assertEqual(handler.seen, ["the-key"])


class ReleaseTests(unittest.TestCase):
    """The version is written in three places; a release where they differ deploys the wrong image."""
    ROOT = os.path.join(os.path.dirname(__file__), "..")

    def read(self, name):
        with open(os.path.join(self.ROOT, name)) as f:
            return f.read()

    def test_one_version_everywhere(self):
        import re
        from version import VERSION
        docker = self.read("Dockerfile")
        self.assertIn(f'version="{VERSION}"', docker.replace("org.opencontainers.image.", ""))
        tags = re.findall(r"image:\s*local/wan-watchdog:(\S+)", self.read("compose.yaml"))
        self.assertTrue(tags)
        self.assertEqual(set(tags), {VERSION})
        self.assertEqual(set(re.findall(r"local/wan-watchdog:([\w.]+\d)", self.read("README.md"))), {VERSION})

    def test_base_image_is_pinned(self):
        froms = [ln for ln in self.read("Dockerfile").splitlines() if ln.startswith("FROM ")]
        self.assertTrue(froms)
        for line in froms:
            self.assertRegex(line, r"@sha256:[0-9a-f]{64}")


if __name__ == "__main__":
    unittest.main()
