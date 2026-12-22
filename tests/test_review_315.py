"""Checks for the 3.15 fixes (deep review of Dec 21 2026). Run: python tests/test_review_315.py"""
import json
import os
import sqlite3
import stat
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import test_monitor as tm  # noqa: E402  (fakes, and the requests stubs)
from test_bounce_gate import SlowBouncer, cfg  # noqa: E402
import datetime  # noqa: E402

import bounce  # noqa: E402
import unifi  # noqa: E402
from modem import ModemStore  # noqa: E402
from monitor import Monitor  # noqa: E402
from speedtest import SpeedStore  # noqa: E402
from store import Events, Probes, Settings  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.gw, self.clock = tm.FakeGateway(), tm.Clock()
        self.events = Events(self.path("e.db"))
        self.settings = Settings(self.path("s.json"), {"enabled": True, "dry_run": False})
        self.bouncer = tm.FakeBouncer()
        self.mon = Monitor(cfg(), self.gw, self.events, self.settings, clock=self.clock, bouncer=self.bouncer)
        self.mon.async_captures = False
        self.mon.check()

    def path(self, name):
        return os.path.join(self.tmp, name)

    def messages(self):
        return [e["message"] for e in self.events.recent(500)]


class StoreTests(Base):
    def test_a_probe_history_that_cant_be_written_never_raises(self):
        p = Probes(self.path("p.db"))
        real = p._db
        p._db = lambda: (_ for _ in ()).throw(sqlite3.OperationalError("database or disk is full"))
        p.add(1, "wan1", "ok", 1, 1, 5.0, None)
        p.prune()
        self.assertIn("full", p.broken)
        p._db = real
        p.add(1, "wan1", "ok", 1, 1, 5.0, None)
        self.assertIsNone(p.broken)

    def test_damaged_files_are_set_aside_and_the_stores_start(self):
        for name, make in (("e2.db", Events), ("p.db", Probes), ("m.db", ModemStore), ("speed.db", SpeedStore)):
            with open(self.path(name), "wb") as f:
                f.write(b"this is no database at all" * 100)
            store = make(self.path(name))
            self.assertIn("damaged", store.problem, name)
            self.assertTrue([n for n in os.listdir(self.tmp) if n.startswith(name + ".bad-")], name)
            self.assertIsNone(make(self.path(name)).problem, name)            # the new file is fine

    def test_a_locked_or_full_database_is_not_thrown_away(self):
        class Full(Probes):
            def _db(self):
                raise sqlite3.OperationalError("database or disk is full")
        with open(self.path("p.db"), "wb") as f:
            f.write(b"keep me")
        self.assertIn("can't be used", Full(self.path("p.db")).problem)
        with open(self.path("p.db"), "rb") as f:
            self.assertEqual(f.read(), b"keep me")

    def test_damaged_settings_start_on_defaults_in_dry_run(self):
        for text in ("", "{\"enabled\": tr", "[1, 2]"):
            with open(self.path("set.json"), "w") as f:
                f.write(text)
            s = Settings(self.path("set.json"), {"enabled": True, "dry_run": False, "x": 1})
            self.assertTrue(s.get("dry_run"))
            self.assertEqual(s.get("x"), 1)
            self.assertIn("dry run ON", s.problem)
            self.assertFalse(os.path.exists(self.path("set.json")))
        s.set(x=2)
        with open(self.path("set.json")) as f:
            self.assertEqual(json.load(f)["x"], 2)
        self.assertIsNone(Settings(self.path("set.json"), {}).problem)


class LoopTests(Base):
    def test_checks_that_all_fail_are_noticed(self):
        with open(os.path.join(os.path.dirname(__file__), "..", "app", "main.py")) as f:
            src = f.read()
        start = src.index("def health(")
        ns = {}
        exec(src[start:src.index("\nSTART = ", start)], ns)
        health = ns["health"]
        self.assertEqual(health(1990, True, 2000, 1000, 30, 1990), ("ok", 200))
        self.assertEqual(health(4990, True, 5000, 1000, 30, 4000)[1], 503)
        self.assertEqual(health(4990, True, 5000, 1000, 300, 4000), ("ok", 200))

    def test_two_lasting_errors_that_take_turns_are_logged_once_each(self):
        for _ in range(50):
            self.clock.t += 30
            self.mon._error("fault one")
            self.mon._error("fault two")
        self.assertEqual((self.messages().count("fault one"), self.messages().count("fault two")), (1, 1))
        for i in range(500):
            self.mon._error(f"number {i}")
        self.assertLessEqual(len(self.mon._error_times), 50)

    def test_timers_follow_a_corrected_clock(self):
        mono = tm.Clock()
        self.mon.mono = mono
        self.mon._clock_offset = None

        def run(minutes):
            for _ in range(int(minutes * 2)):
                self.clock.t += 30
                mono.t += 30
                self.mon.check()
        self.gw.wan["wan2"] = {"up": False, "ip": None}
        run(2)
        self.clock.t += 5 * 3600                              # set forward: not five hours of outage
        run(1)
        self.assertEqual(self.bouncer.bounces, [])
        self.clock.t -= 9 * 3600                              # set back: the wait doesn't start over
        run(3)
        self.assertEqual(self.bouncer.bounces, ["eth0"])
        self.assertEqual(sum("clock was moved" in m for m in self.messages()), 2)


class ActionTests(Base):
    def test_a_changed_port_is_not_acted_on_before_it_was_read(self):
        self.mon.apply_config(cfg([("wan2", "AT&T", 5), ("wan1", "T-Mobile", 8)]))
        ok, why = self.mon.manual_cycle("wan2")
        self.assertFalse(ok)
        self.assertIn("hasn't been read", why)
        self.assertEqual(self.gw.cycles, [])
        self.assertTrue(self.mon.manual_cycle("wan1")[0])     # the other line's port didn't change

    def test_the_port_is_checked_again_right_before_the_power_cycle(self):
        real = self.mon.save_pages

        def cables_move(*a, **k):
            self.gw.swap_cables()
            return real(*a, **k)
        self.mon.save_pages = cables_move
        ok, why = self.mon.manual_cycle("wan2")
        self.assertFalse(ok)
        self.assertIn("safety check", why)
        self.assertEqual(self.gw.cycles, [])
        self.assertIsNone(self.mon.busy)

    def test_a_manual_bounce_keeps_the_lines_own_longer_window(self):
        self.assertTrue(self.mon.manual_cycle("wan2")[0])
        until = self.mon.busy["until"]
        self.clock.t += 60
        self.bouncer.result = 3                               # the bounce fails: the window is given back
        self.assertFalse(self.mon.manual_bounce("wan2")[0])
        self.assertEqual((self.mon.busy["what"], self.mon.busy["until"]), ("power cycle", until))
        self.bouncer.result = None                            # it works: the window isn't cut short
        self.assertTrue(self.mon.manual_bounce("wan2")[0])
        self.assertEqual((self.mon.busy["wan"], self.mon.busy["until"]), ("wan2", until))

    def test_no_power_cycle_of_a_port_that_is_being_bounced(self):
        slow = SlowBouncer()
        self.mon.bouncer = slow
        self.mon._reserve(self.mon._wan("wan1"), "power cycle", self.clock.t)      # another line's reset is running
        t = threading.Thread(target=self.mon.manual_bounce, args=("wan2",))
        t.start()
        self.assertTrue(slow.started.wait(5))
        try:
            self.mon.busy = None                              # ... and failed: no window left
            ok, why = self.mon.manual_cycle("wan2")
            self.assertFalse(ok)
            self.assertIn("being bounced", why)
            self.assertFalse(self.mon.reboot_box("wan2", "test")[0])
            self.mon._reserve(self.mon._wan("wan1"), "power cycle", self.clock.t)
            slot = self.mon.busy
        finally:
            slow.go.set()
            t.join(5)
        self.assertIs(self.mon.busy, slot)                    # not the bounce's slot: left alone

    def test_a_lost_answer_counts_as_a_power_cycle(self):
        def lost(mac, port):
            raise unifi.MaybeDone("HTTP 502 - the power cycle may have happened")
        self.gw.power_cycle = lost
        self.assertTrue(self.mon.manual_cycle("wan2")[0])
        self.assertEqual(self.mon._wan("wan2").cycles_today, 1)
        self.assertEqual(self.mon.busy["what"], "power cycle")
        self.assertTrue(any("answer lost" in m for m in self.messages()))

    def test_automation_off_also_pauses_the_scheduled_reboot(self):
        cap = tm.FakeRebootCapture()
        self.mon.capture = cap
        self.settings.set(box_reboot=True, box_reboot_hour=4, box_reboot_wan="wan2", enabled=False)
        at = datetime.datetime(2026, 12, 22, 4, 1)
        self.assertFalse(self.mon.box_reboot_tick(at))
        self.assertFalse(self.mon.snapshot()["box_reboot"]["automation"])
        self.settings.set(enabled=True)
        self.assertTrue(self.mon.box_reboot_tick(at))
        self.assertEqual(cap.reboots, ["wan2"])


class BouncerTests(Base):
    def test_an_odd_byte_in_the_gateway_log_is_replaced(self):
        ssh = self.path("ssh")
        with open(ssh, "w") as f:
            f.write("#!/bin/sh\nprintf 'line \\377 one\\n'\n")
        os.chmod(ssh, os.stat(ssh).st_mode | stat.S_IEXEC)
        old = os.environ["PATH"]
        os.environ["PATH"] = self.tmp + os.pathsep + old
        try:
            code, out = bounce.Bouncer("h", "k", "kh").wanlog("eth0")
        finally:
            os.environ["PATH"] = old
        self.assertEqual((code, out), (0, "line \ufffd one\n"))

    def test_a_failing_gateway_log_doesnt_stop_the_save(self):
        self.bouncer.wanlog = lambda i: (_ for _ in ()).throw(UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad"))
        pages = self.mon._gateway_log(self.mon._wan("wan2"))
        self.assertIn("not available", pages[0][1])


if __name__ == "__main__":
    unittest.main()
