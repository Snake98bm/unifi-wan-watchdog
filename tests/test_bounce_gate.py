"""v3.12: manual bounces skip the one-at-a-time gate; the gate, counters and history are keyed by the WAN id, not its
name (WAN 1 is renamed Verizon <-> T-Mobile when its SIM switches). Run: python tests/test_bounce_gate.py"""
import os
import sqlite3
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import test_monitor as tm  # noqa: E402  (fake gateway / bouncer / clock, and the requests stubs)
from monitor import Monitor  # noqa: E402
from store import Events, Settings, migrate_wan_keys, wan_label_map  # noqa: E402
import speedtest  # noqa: E402

WANS = [("wan2", "AT&T", 1), ("wan1", "T-Mobile", 8)]


def cfg(wans=WANS):
    return dict(tm.CFG, wans=list(wans))


class SlowBouncer(tm.FakeBouncer):
    """Holds each bounce until release() so two can overlap."""

    def __init__(self):
        super().__init__(True)
        self.go, self.started = threading.Event(), threading.Event()

    def bounce(self, ifname):
        self.started.set()
        self.go.wait(5)
        return super().bounce(ifname)


class GateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.gw, self.clock = tm.FakeGateway(), tm.Clock()
        self.events = Events(os.path.join(self.tmp, "e.db"))
        self.settings = Settings(os.path.join(self.tmp, "s.json"), {"enabled": True, "dry_run": False})
        self.bouncer = tm.FakeBouncer()
        self.mon = Monitor(cfg(), self.gw, self.events, self.settings, clock=self.clock, bouncer=self.bouncer)
        self.mon.async_captures = False
        self.mon.check()

    def messages(self):
        return [e["message"] for e in self.events.recent()]

    # ---------- change A: manual bounce ----------
    def test_manual_bounce_bypasses_the_gate(self):
        self.gw.wan["wan2"] = {"up": False, "ip": None}
        self.clock.run(self.mon, 5.5)                         # automatic bounce of AT&T holds the slot
        self.assertEqual(self.bouncer.bounces, ["eth0"])
        self.assertEqual(self.mon.busy["wan"], "wan2")
        ok, msg = self.mon.manual_bounce("wan1")
        self.assertTrue(ok, msg)
        self.assertEqual(self.bouncer.bounces, ["eth0", "eth7"])
        # logged, and recorded as the latest bounce: the slot is now WAN 1's bounce window
        self.assertTrue(any(m.startswith("Manual port bounce of T-Mobile") for m in self.messages()))
        self.assertEqual(self.mon.busy["wan"], "wan1")
        self.assertEqual(self.mon._wan("wan1").last_bounce, self.clock.t)

    def test_automatic_waits_after_a_manual_bounce(self):
        self.gw.wan["wan2"] = {"up": False, "ip": None}
        self.clock.run(self.mon, 4.5)
        ok, _ = self.mon.manual_bounce("wan1")                # WAN 1 bounced by hand just before AT&T is due
        self.assertTrue(ok)
        self.clock.run(self.mon, 1)                           # AT&T due now, but WAN 1's bounce is the latest reset
        self.assertEqual(self.bouncer.bounces, ["eth7"])
        self.assertTrue(any("AT&T waiting: only one WAN at a time and T-Mobile" in m for m in self.messages()))
        self.clock.run(self.mon, 2)                           # WAN 1 healthy 2 min: slot freed, AT&T goes
        self.assertEqual(self.bouncer.bounces, ["eth7", "eth0"])
        self.assertEqual(self.gw.cycles, [])

    def test_automatic_bounces_still_one_at_a_time(self):
        self.gw.wan["wan1"] = {"up": False, "ip": None}
        self.gw.wan["wan2"] = {"up": False, "ip": None}
        self.clock.run(self.mon, 5.5)
        self.assertEqual(self.bouncer.bounces, ["eth0"])
        self.clock.run(self.mon, 2.5)
        self.assertEqual(self.bouncer.bounces, ["eth0"])
        self.assertTrue(any("T-Mobile waiting: only one WAN at a time" in m for m in self.messages()))

    def test_manual_bounce_of_the_same_wan_while_it_recovers(self):
        self.gw.wan["wan1"] = {"up": False, "ip": None}
        self.clock.run(self.mon, 5.5)
        self.assertEqual(self.mon.busy["wan"], "wan1")        # inside its own bounce window
        ok, msg = self.mon.manual_bounce("wan1")
        self.assertTrue(ok, msg)
        self.assertEqual(self.bouncer.bounces, ["eth7", "eth7"])

    def test_manual_cycle_still_gated(self):
        self.mon.manual_bounce("wan2")
        ok, msg = self.mon.manual_cycle("wan1")
        self.assertFalse(ok)
        self.assertIn("one WAN at a time", msg)

    def test_concurrent_duplicate_on_the_same_port_is_refused(self):
        self.bouncer = SlowBouncer()
        self.mon.bouncer = self.bouncer
        result = {}
        t = threading.Thread(target=lambda: result.update(first=self.mon.manual_bounce("wan1")))
        t.start()
        self.assertTrue(self.bouncer.started.wait(5))
        ok, msg = self.mon.manual_bounce("wan1")              # same port, same instant
        self.assertFalse(ok)
        self.assertIn("already being bounced", msg)
        self.mon.check()                                      # the automation leaves it alone meanwhile
        self.bouncer.go.set()
        t.join(5)
        self.assertTrue(result["first"][0])
        self.assertEqual(self.bouncer.bounces, ["eth7"])
        self.assertFalse(self.mon._wan("wan1").bouncing)
        ok, _ = self.mon.manual_bounce("wan1")                # once it finished: allowed again
        self.assertTrue(ok)

    def test_other_port_may_bounce_while_one_runs(self):
        self.bouncer = SlowBouncer()
        self.mon.bouncer = self.bouncer
        t = threading.Thread(target=self.mon.manual_bounce, args=("wan2",))
        t.start()
        self.assertTrue(self.bouncer.started.wait(5))
        self.bouncer.go.set()                                 # let the second one through straight away
        ok, msg = self.mon.manual_bounce("wan1")
        t.join(5)
        self.assertTrue(ok, msg)
        self.assertEqual(sorted(self.bouncer.bounces), ["eth0", "eth7"])
        self.assertIsNotNone(self.mon.busy)                   # a window is held: automation waits after both

    def test_pending_power_cycle_of_the_same_port_refuses_a_bounce(self):
        w = self.mon._wan("wan1")
        self.mon._reserve(w, "power cycle", self.clock.t)     # a cycle of port 8 is being sent right now
        ok, msg = self.mon.manual_bounce("wan1")
        self.assertFalse(ok)
        self.assertIn("power cycle of port 8", msg)
        ok, msg = self.mon.manual_bounce("wan2")              # another port: goes ahead
        self.assertTrue(ok, msg)
        self.assertEqual(self.mon.busy["wan"], "wan1")        # the running cycle keeps its slot

    def test_failed_manual_bounce_gives_back_the_other_wans_window(self):
        self.gw.wan["wan2"] = {"up": False, "ip": None}
        self.clock.run(self.mon, 5.5)
        before = dict(self.mon.busy)
        self.bouncer.result = 3
        ok, _ = self.mon.manual_bounce("wan1")
        self.assertFalse(ok)
        self.assertEqual((self.mon.busy["wan"], self.mon.busy["until"]), (before["wan"], before["until"]))

    def test_safety_checks_still_refuse_a_manual_bounce(self):
        self.gw.swap_cables()
        self.mon.check()
        ok, msg = self.mon.manual_bounce("wan1")
        self.assertFalse(ok)
        self.assertIn("safety check", msg)
        self.assertEqual(self.bouncer.bounces, [])

    # ---------- change B: keyed by WAN id, not name ----------
    def relabel(self, name):
        self.mon.apply_config(cfg([("wan2", "AT&T", 1), ("wan1", name, 8)]))

    def test_relabel_is_not_another_wan(self):
        self.gw.wan["wan1"] = {"up": False, "ip": None}
        self.clock.run(self.mon, 5.5)                         # T-Mobile bounced automatically
        self.relabel("Verizon")                               # SIM switched back
        snap = self.mon.snapshot()["busy"]
        self.assertEqual((snap["wan"], snap["label"]), ("wan1", "Verizon"))
        self.assertEqual(snap["others"], ["AT&T"])            # only the other port waits
        self.clock.run(self.mon, 2)
        waiting = [m for m in self.messages() if "waiting: only one WAN" in m]
        self.assertEqual(waiting, [])                         # WAN 1 never waits on itself
        ok, msg = self.mon.manual_bounce("wan1")
        self.assertTrue(ok, msg)

    def test_banner_lists_nobody_when_only_one_wan_is_managed(self):
        self.settings.set(wan2_enabled=False)
        self.mon.manual_bounce("wan1")
        self.assertEqual(self.mon.snapshot()["busy"]["others"], [])

    def test_history_and_counters_carry_over_a_relabel(self):
        self.gw.wan["wan1"] = {"up": False, "ip": None}
        self.clock.run(self.mon, 9)                           # bounce, then the PoE cycle
        w = self.mon._wan("wan1")
        self.assertEqual(self.gw.cycles, [8])
        before = (w.last_bounce, w.last_cycle, w.cycles_today)
        self.relabel("Verizon")
        w2 = self.mon._wan("wan1")
        self.assertIs(w2, w)
        self.assertEqual((w2.last_bounce, w2.last_cycle, w2.cycles_today), before)
        self.assertIsNotNone(self.mon._blocked(w2, self.clock.t))     # the cooldown still applies
        self.clock.run(self.mon, 15)
        self.assertEqual(self.gw.cycles, [8])                 # no second cycle under the new name
        self.assertTrue(any("T-Mobile" in e["message"] for e in self.events.recent(wan="wan1")))

    def test_speed_groups_use_the_current_name(self):
        rows = [{"wan": "wan1", "label": "Verizon", "state": "done", "carrier": "T-Mobile", "down_mbps": 100,
                 "up_mbps": 10, "link": {"kind": "cell", "carriers": "N41: 100 MHz", "total_mhz": 100}}]
        self.assertEqual(speedtest.by_setup(rows)[0]["label"], "Verizon")
        self.assertEqual(speedtest.by_setup(rows, {"wan1": "T-Mobile"})[0]["label"], "T-Mobile")


class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.speed = os.path.join(self.tmp, "speed.db")
        self.events = os.path.join(self.tmp, "events.db")
        with sqlite3.connect(self.speed) as db:
            db.execute("CREATE TABLE speedtests (ts REAL, wan TEXT, label TEXT, carrier TEXT)")
            db.executemany("INSERT INTO speedtests VALUES (?, ?, ?, ?)",
                           [(1, "wan1", "Verizon", None), (2, "wan1", "T-Mobile", "T-Mobile"),
                            (3, "Verizon", "Verizon", None), (4, "wan2", "AT&T Internet", None),
                            (5, "wan2", "Shared", None), (6, "wan1", "Shared", None)])
        with sqlite3.connect(self.events) as db:
            db.execute("CREATE TABLE events (ts REAL, level TEXT, wan TEXT, message TEXT)")
            db.execute("CREATE TABLE other (ts REAL)")               # no wan column: skipped
            db.executemany("INSERT INTO events VALUES (?, ?, ?, ?)",
                           [(1, "info", "T-Mobile", "a"), (2, "info", "wan1", "b"), (3, "info", None, "c"),
                            (4, "info", "vpn", "d"), (5, "info", "Shared", "e"), (6, "info", "PIA", "f")])

    def wans(self, path, table):
        with sqlite3.connect(path) as db:
            return [r[0] for r in db.execute(f"SELECT wan FROM {table} ORDER BY ts")]

    def test_label_keyed_rows_move_to_the_wan_id(self):
        labels = wan_label_map(self.speed, {"wan1": "T-Mobile", "wan2": "AT&T Internet"})
        self.assertEqual(labels.get("Verizon"), "wan1")       # an old name, learned from past speed tests
        self.assertNotIn("Shared", labels)                    # used by both WANs: left alone
        moved = migrate_wan_keys([self.speed, self.events, os.path.join(self.tmp, "missing.db")],
                                 ("wan1", "wan2"), labels)
        self.assertEqual(moved, {"speed.db/speedtests": 1, "events.db/events": 1})
        self.assertEqual(self.wans(self.speed, "speedtests"), ["wan1", "wan1", "wan1", "wan2", "wan2", "wan1"])
        self.assertEqual(self.wans(self.events, "events"), ["wan1", "wan1", None, "vpn", "Shared", "PIA"])
        # running it again (every startup) changes nothing
        self.assertEqual(migrate_wan_keys([self.speed, self.events], ("wan1", "wan2"), labels), {})

    def test_ids_are_never_remapped(self):
        moved = migrate_wan_keys([self.events], ("wan1", "wan2"), {"wan1": "wan2", "vpn": "wan1"})
        self.assertEqual(moved, {})


if __name__ == "__main__":
    unittest.main(verbosity=2)
