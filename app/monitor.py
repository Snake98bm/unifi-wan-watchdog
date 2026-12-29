"""WAN watchdog logic: watch both WANs and reset a WAN that is stuck.

Rules
- A WAN is "down" when UniFi says it isn't up or it has no IP. Down for DOWN_MINUTES -> reset.
- A WAN is "offline" when its link and IP look fine but its internet probe (a small container on a VLAN that
  the gateway routes out of that WAN only, see probe.py) got no reply at all PROBE_FAILS_OFFLINE results in a
  row. Offline counts like down (same DOWN_MINUTES timer). A probe result is ignored when it is stale, when its
  traffic left through another WAN (policy route broken), or when every probe fails at once (more likely a
  local problem than every ISP).
- The probe also works the other way: when UniFi reports a WAN down (no link / no IP) but its probe just got
  out through that WAN's own public IP, UniFi's data is treated as stale (e.g. the Network app restarting) and
  the down timer doesn't start.
- A WAN with a private IP (modem lost passthrough) is re-checked; still private after
  PRIVATE_MINUTES -> reset.
- An automatic reset first BOUNCES the gateway port (link renegotiation over the restricted SSH key, modem stays
  powered) when bounce access works. If the WAN is still bad BOUNCE_WAIT_MINUTES later, the port's PoE
  is power-cycled. Without working bounce access it goes straight to the PoE power cycle. A port that isn't
  supplying PoE (modem unplugged, on its own 12 V supply, or PoE dropped) is never power-cycled: that's logged
  once as a warning instead (the gateway would refuse it anyway).
- Only ONE WAN is ever being reset: after a bounce or cycle, nothing else is touched until that WAN
  is healthy again (at least 2 minutes later) or its wait window has passed.
- If both need a reset, the WAN listed first in WANS (AT&T) goes first.
- Per WAN: COOLDOWN_MINUTES between PoE cycles and at most MAX_CYCLES_PER_DAY (dry-run cycles are counted
  separately, so they never use up the real limit).
- Bounce access is checked at startup and whenever the gateway firmware changes, so a firmware update
  that drops the key is noticed and logged. If it stops working while running, it is re-checked every
  BOUNCE_RETRY_SECONDS until it works again.
- Dry run logs what it WOULD do on its own without touching the port. The Bounce / Power-cycle
  buttons on the web page always really act (they still follow the one-WAN-at-a-time rule).
- The Bounce button only bounces: the PoE power cycle is the automation's backup step, never a
  follow-up to a manual bounce.
- A manual bounce (button or API) is always allowed: it skips the one-WAN-at-a-time slot. It is only refused
  while the very same port is being bounced or power-cycled at that moment. It still counts as the latest
  reset, so the automation waits after it as usual. The slot, cooldowns, daily counters and history are keyed
  by the WAN id (wan1 / wan2), never its name: renaming WAN 1 when its SIM switches provider changes nothing.

VPN (optional, see Vpn below): a probe on a VLAN that the gateway routes through a UniFi OpenVPN client only.
- No reply VPN_DOWN_MINUTES long, or a ban-check site showing Cloudflare's "banned your IP address" page ->
  reconnect the OpenVPN client over the restricted SSH key (vpnrestart). The reconnect looks the server name up
  again, which usually gives a new exit IP.
- Not while a WAN is being reset, not while the primary WAN is unhealthy, not while every probe fails at once
  (the VPN rides on the WANs, so those are fixed first).
- VPN_COOLDOWN_MINUTES between reconnects, at most VPN_MAX_RESTARTS_PER_DAY; dry run applies as for the WANs.
- Probe traffic leaving through a WAN's own IP means the VPN's kill switch / policy route is broken: logged as an
  error, no reconnect (a reconnect wouldn't fix that).

Locking: decisions and state changes happen under self.lock; slow I/O (SSH, modem pages, the UniFi power-cycle
call) runs without it, so the web pages stay responsive. The one-WAN-at-a-time slot (self.busy) is reserved
under the lock before the I/O starts.
"""
import json
import os
import threading
import time
from datetime import date
from urllib.parse import urlparse

from atparse import gateway_log_html, text_html
from dsl import WEEK as DSL_WEEK, checks as dsl_checks, _same_boot as dsl_same_boot, _up as _dsl_up
from modem import poe_numbers
from pages import box_uptime, dsl_degraded, dsl_lines
from unifi import MaybeDone, UniFiError, is_private
from version import VERSION

MIN_RECOVERY_SECONDS = 120
EVENT_CAPTURE_CHECKS = 2          # bad for this many checks in a row (~30 s) -> save the modem's state now
ERROR_REPEAT_SECONDS = 3600       # the same error message is logged again at most this often
EVENT_CAPTURE_EVERY = 3600        # ... but at most once an hour per WAN (AT&T's latency flapping)
BOUNCE_RETRY_SECONDS = 1800       # bounce access lost while running -> re-check this often until it works
GATEWAY_UNREADABLE = "Can't read the gateway:"
CLOCK_JUMP_SECONDS = 60           # the computer's clock moved by more than this between two checks: it was corrected
PENDING_MAX_SECONDS = 900         # a reserved slot whose action never finished is freed after this
EXPECTED_NETWORK = {"wan1": "wan", "wan2": "wan2"}   # UniFi's port_table network_name for each WAN
PROBE_FAILS_OFFLINE = 2           # probe results in a row with no reply at all -> "offline"
PROBE_STALE_SECONDS = 90          # an older probe result (or 3 probe intervals) is ignored
VPN_KEY = "vpn"                   # the VPN probe writes probes/vpn.json; events and history use this key
VPN_SETTLE_SECONDS = 15           # probe results from the first seconds after a reconnect are ignored
DSL_CONFIRM_SECONDS = 300         # a bonded pair down in saves this far apart is logged (not a retrain blip)
DSL_HISTORY_CAPTURES = 400        # at start, look back this many saves for when a pair went down (more while the box is up)


def _name_time(name):
    """A save's time from its folder name (YYYYMMDD-HHMMSS-wan, local time), for saves whose meta.json has none."""
    try:
        return time.mktime(time.strptime(str(name)[:15], "%Y%m%d-%H%M%S"))
    except (ValueError, OverflowError):
        return None


def mac_vendor(mac):
    """Manufacturer part of a MAC (aa:bb:cc), or None for a locally administered MAC, which can change."""
    try:
        return None if int(mac.split(":")[0], 16) & 0x02 else mac.lower()[:8]
    except (AttributeError, ValueError):
        return None


class Wan:
    def __init__(self, key, label, port, priority):
        self.key, self.label, self.port, self.priority = key, label, int(port), priority
        self.seen = False
        self.up = None
        self.ip = None
        self.ifname = None
        self.link = None
        self.speed = None          # the port's link speed in Mbps
        self.poe = None
        self.down_since = None
        self.private_since = None
        self.bounced_at = None     # bounce already tried for the current problem
        self.last_cycle = None
        self.last_bounce = None
        self.bouncing = False      # a bounce of this port is running right now (refuses a second one at once)
        self.cycle_day = None
        self.cycles_today = 0
        self.dry = {"last_cycle": None, "day": None, "cycles": 0}   # dry-run cycles, kept apart from real ones
        self.note = ""
        # what UniFi says about the WAN and its port, for the safety checks
        self.is_uplink = False
        self.wan_port_idx = None
        self.port_network = None
        self.port_ifname = None
        self.poe_class = None
        self.modem_vendor = None
        self.problems = []
        self.problems_logged = None
        self.bad_checks = 0               # checks in a row that were down / private
        self.last_event_capture = None
        self.capturing = None             # background capture thread
        # internet probe (probe.py): latest result, what the watchdog made of it, and no-reply results in a row
        self.probe = None
        self.probe_verdict = "off"        # off / none / unknown / ok / fail / wrong-path
        self.probe_note = ""
        self.probe_ts = None
        self.probe_fails = 0
        self.wrong_path_logged = False
        self.probe_doubt_logged = False   # "probe fails but the gateway's monitors say the line works" logged
        self.stale_unifi = False          # UniFi says down but the probe proves the WAN works
        self.unifi_bad_since = None       # when UniFi started reporting no link / no IP
        # bonded DSL (AT&T): {"lines", "ts", "down": [line names down while another is up], "since", "confirmed",
        # "alerts": {key: message}} for the dashboard, and the saves' samples for the checks (dsl.py)
        self.dsl = None
        self.dsl_samples = []
        self.no_poe_logged = False        # "needs a cycle but the port gives no PoE" logged for this problem

    @property
    def fingerprint(self):
        return {k: v for k, v in (("poe_class", self.poe_class), ("vendor", self.modem_vendor)) if v}

    @property
    def private(self):
        return bool(self.ip) and is_private(self.ip)

    @property
    def offline(self):
        return self.probe_fails >= PROBE_FAILS_OFFLINE

    @property
    def healthy(self):
        return self.state == "up"

    @property
    def state(self):
        if not self.seen:
            return "unknown"
        if not self.up or not self.ip:
            return "down"
        if self.offline:
            return "offline"
        return "private" if self.private else "up"

    def as_dict(self, now):
        return {
            "key": self.key, "label": self.label, "port": self.port, "state": self.state,
            "name": "WAN " + self.key[3:] if self.key.startswith("wan") else self.key,
            "ip": self.ip, "ifname": self.ifname, "link": self.link, "speed": self.speed, "poe": self.poe,
            "down_for": int(now - self.down_since) if self.down_since else None,
            "private_for": int(now - self.private_since) if self.private_since else None,
            "last_cycle": self.last_cycle, "last_bounce": self.last_bounce,
            "cycles_today": self.cycles_today, "note": self.note,
            "problems": list(self.problems), "fingerprint": self.fingerprint,
            "port_network": self.port_network, "port_ifname": self.port_ifname, "is_uplink": self.is_uplink,
            "probe": self.probe, "probe_verdict": self.probe_verdict, "probe_note": self.probe_note,
            "probe_age": int(now - self.probe["ts"]) if self.probe and self.probe.get("ts") else None,
            "dsl": dict(self.dsl, age=int(now - self.dsl["ts"]) if self.dsl.get("ts") else None) if self.dsl else None,
        }


class Vpn:
    """The VPN as its probe sees it, plus the reconnect counters."""

    def __init__(self):
        self.verdict = "off"              # off / none / unknown / ok / fail / banned / leak
        self.note = ""
        self.probe = None
        self.probe_ts = None
        self.fails = 0                    # no-reply results in a row
        self.offline_since = None
        self.last_restart = None          # last real reconnect (also failed ones: the cooldown applies)
        self.restart_day = None
        self.restarts_today = 0
        self.dry = {"last": None, "day": None, "count": 0}
        self.restarting = False
        self.recheck = 0.0                # asks the probe to check the ban sites again (after a reconnect)
        self.action_note = ""
        self.hold_logged = None
        self.logged_state = None

    @property
    def state(self):
        if self.verdict == "off":
            return "off"
        if self.verdict in ("none", "unknown"):
            return "unknown"
        if self.verdict in ("banned", "leak"):
            return self.verdict
        return "offline" if self.fails >= PROBE_FAILS_OFFLINE else "up"

    def as_dict(self, now):
        trace = (self.probe or {}).get("trace") or {}
        return {"state": self.state, "verdict": self.verdict, "note": self.note, "exit_ip": trace.get("exit_ip"),
                "probe": self.probe, "probe_age": int(now - self.probe["ts"]) if self.probe and self.probe.get("ts")
                else None, "ban": (self.probe or {}).get("ban"), "offline_for": int(now - self.offline_since)
                if self.offline_since else None, "last_restart": self.last_restart,
                "restarts_today": self.restarts_today, "restarting": self.restarting, "action_note": self.action_note}


class Monitor(threading.Thread):
    def __init__(self, cfg, client, events, settings, clock=time.time, capture=None, bouncer=None,
                 probe_dir=None, probe_history=None, modem=None, mono=None):
        super().__init__(daemon=True, name="wan-monitor")
        self.modem = modem        # optional: modem.ModemWatch (PoE log, temperatures, signal)
        self.cfg, self.client, self.events, self.settings, self.clock = cfg, client, events, settings, clock
        # Runs on evenly when the computer's clock is corrected (see _follow_clock). A test's own clock has no such jumps.
        self.mono = mono or (time.monotonic if clock is time.time else clock)
        self._clock_offset = None
        self.capture = capture    # optional: saves a modem's pages before its port is cycled
        self.bouncer = bouncer    # optional: link bounce over the restricted SSH key
        self.probe_dir = probe_dir            # optional: where the probe containers write <wan>.json
        self.probe_history = probe_history    # optional: store.Probes
        self._all_probes_failing = False
        self.wans = [Wan(k, label, port, i) for i, (k, label, port) in enumerate(cfg["wans"])]
        self.lock = threading.RLock()
        self.busy = None          # {"wan", "since", "until", "what", "pending"} while a reset runs / recovers
        self.gw_mac = None
        self.gw_version = None
        self.last_check = None
        self.last_loop = None     # when the watch loop last started a round (alive even if the gateway can't be read)
        self.last_done = None     # when a check last ran to its end (also one that found the gateway unreachable)
        self.last_error = None
        self._error_times = {}    # {error text: when it was last logged}
        self._gateway_down = False
        self._box_waiting = None  # (day key, why) while today's scheduled modem reboot waits for a free moment
        self._load_cycle_state()
        self._outage = None       # {"since", "version", "ids"} while the gateway API can't be read
        self.bounce_access = {"ok": None, "checked": None, "detail": "not checked yet", "lost": False}
        self.async_captures = True
        self._waiting_logged = None
        self.vpn = Vpn()
        self._vpn_conf = None                 # what was last written to probes/vpn.conf.json
        self._vpn_conf_error = None
        self._stop = threading.Event()

    # ---------- loop ----------
    def run(self):
        try:
            self.events.add("info", None, "Watchdog v%s started (dry run: %s, automation: %s)" % (
                VERSION, self.settings.get("dry_run"), self.settings.get("enabled")))
            self.load_dsl()
        except Exception as e:
            self._safe_error(f"reading the saved DSL line states failed: {e}")
        while not self._stop.is_set():
            self.last_loop = self.clock()     # the loop is alive, whatever the check below finds (see /healthz)
            try:
                self.check()
                self.last_done = self.clock()
            except Exception as e:  # keep the loop alive no matter what
                self._safe_error(f"check failed: {e}")
            self._stop.wait(self.cfg["check_interval"])

    def _safe_error(self, msg):
        """_error that can't raise: nothing in the loop's own error handling may end the loop."""
        try:
            self._error(msg)
        except Exception as e:
            try:
                print(f"[error] {msg} (and logging it failed: {e.__class__.__name__}: {e})", flush=True)
            except Exception:
                pass

    def stop(self):
        self._stop.set()

    def _error(self, msg):
        """Log an error once; the same message again is dropped for ERROR_REPEAT_SECONDS, so a lasting fault is
        one line an hour and not one per check. Returns the event's row id, or None if not logged."""
        with self.lock:
            now = self.clock()
            # Every text has its own hour: two lasting faults that take turns are two lines an hour.
            repeat = abs(now - self._error_times.get(msg, float("-inf"))) < ERROR_REPEAT_SECONDS
            rowid = None if repeat else self.events.add("error", None, msg)
            if not repeat:
                self._error_times.pop(msg, None)
                self._error_times[msg] = now
                while len(self._error_times) > 50:        # texts with changing numbers: only the newest are kept
                    self._error_times.pop(next(iter(self._error_times)))
            self.last_error = msg
            return rowid

    def _follow_clock(self):
        """When the computer's clock was corrected since the last check, move every running timer along with it: a
        line that was down for one minute is still down for one minute, not for the hours the clock jumped."""
        offset = self.clock() - self.mono()
        with self.lock:
            before, self._clock_offset = self._clock_offset, offset
            jump = 0 if before is None else offset - before
            if abs(jump) <= CLOCK_JUMP_SECONDS:
                return
            for w in self.wans:
                for name in ("down_since", "private_since", "bounced_at", "last_cycle", "last_bounce",
                             "last_event_capture"):
                    if getattr(w, name):
                        setattr(w, name, getattr(w, name) + jump)
                if w.dry["last_cycle"]:
                    w.dry["last_cycle"] += jump
            v = self.vpn
            v.offline_since = v.offline_since and v.offline_since + jump
            v.last_restart = v.last_restart and v.last_restart + jump
            v.dry["last"] = v.dry["last"] and v.dry["last"] + jump
            slot = self.busy
            while slot:                               # with the window a manual bounce reserved over
                slot["since"], slot["until"] = slot["since"] + jump, slot["until"] + jump
                slot = slot.get("prev")
            if self._outage:
                self._outage["since"] += jump
            self._error_times.clear()
            self._save_cycle_state()
        how = f"{abs(jump) / 60:.0f} min {'forward' if jump > 0 else 'back'}"
        self.events.add("warn", None, f"The computer's clock was moved {how}; the waiting times were moved with it")

    # ---------- one check ----------
    def check(self):
        self._follow_clock()
        try:
            gw = self.client.gateway()
        except UniFiError as e:
            rowid = self._error(f"{GATEWAY_UNREADABLE} {e} (no action taken)")
            with self.lock:
                self._gateway_down = True
                if self._outage is None:
                    self._outage = {"since": self.clock(), "ids": [],
                                    "version": self.gw_version or self.settings.get("gw_firmware")}
                self._outage["ids"].append(rowid)
            return
        note = getattr(self.client, "pin_note", None)
        if note:                                              # the gateway's certificate was just remembered
            self.client.pin_note = None
            self.events.add("info", None, note)
        now = self.clock()
        self._watch_firmware(gw.get("version"), now)          # may SSH: done before taking the lock
        probes = {w.key: self._read_probe(w.key) for w in self.wans}
        vpn_probe = self._read_probe(VPN_KEY)
        with self.lock:
            # Only after the gateway really could not be read: any other logged error used to trigger this line,
            # and clearing last_error here made a lasting error log again on every check.
            if self._gateway_down:
                self._gateway_down = False
                self.last_error = None
                for text in [t for t in self._error_times if t.startswith(GATEWAY_UNREADABLE)]:
                    del self._error_times[text]           # the next outage is a new one: logged at once
                self.events.add("info", None, "Gateway API reachable again")
            self._explain_outage(gw.get("version"), now)
            self.last_check = now
            self.gw_mac = gw.get("mac")
            ports = {p.get("port_idx"): p for p in gw.get("port_table", [])}
            infos = {w.key: gw.get(w.key) or {} for w in self.wans}
            verdicts = self._probe_verdicts(infos, probes, now, self._gateway_alive(gw, infos))
            for w in self.wans:
                self._update(w, infos[w.key], ports.get(w.port) or {}, now, verdicts.get(w.key))
            self._release_busy(now)
            self._update_vpn(vpn_probe, infos, now)
            plan = self._decide(now) if self.settings.get("enabled") else None
            slot = self.busy if plan else None
            vpn_plan = self._decide_vpn(now)                  # after _decide: a WAN reset holds the VPN back
        if plan:                                              # slow I/O runs without the lock
            w, step, why = plan
            if step == "bounce":
                self._bounce(w, why, now, slot=slot)
            else:
                self._cycle(w, why, now, manual=False)
        if vpn_plan:
            self._vpn_restart(vpn_plan, now, manual=False)
        self._sync_vpn_conf()

    def _explain_outage(self, version, now):
        """The API just came back. If the firmware changed meanwhile, the outage was the gateway installing
        it: say so, and turn the errors logged during it into warnings so the night doesn't read as a fault."""
        outage, self._outage = self._outage, None
        if not outage or not outage["version"] or not version or version == outage["version"]:
            return
        ids = [r for r in outage["ids"] if r]
        self.events.set_level(ids, "warn")
        hm = lambda t: time.strftime("%H:%M:%S", time.localtime(t))  # noqa: E731
        mins = max(1, round((now - outage["since"]) / 60))
        self.events.add("info", None, f"The gateway was rebooting for a firmware upgrade {outage['version']} -> "
                                      f"{version}: API unreachable for about {mins} min ({hm(outage['since'])} "
                                      f"to {hm(now)}). The {len(ids)} error(s) logged meanwhile were the upgrade, "
                                      f"not a fault, and are now marked warn")

    # ---------- bounce access / firmware survival ----------
    def _watch_firmware(self, version, now):
        known = self.settings.get("gw_firmware")
        changed = bool(version and known and version != known)
        if version and version != known:
            self.settings.set(gw_firmware=version)
        self.gw_version = version
        access = self.bounce_access
        startup = access["checked"] is None
        retry = access["lost"] and now - (access["checked"] or 0) >= BOUNCE_RETRY_SECONDS
        if self.bouncer and self.bouncer.configured() and (startup or changed or retry):
            self.check_bounce_access(now, firmware_change=(known, version) if changed else None)
        elif changed:
            self.events.add("info", None, f"Gateway firmware changed {known} -> {version}")

    def check_bounce_access(self, now=None, firmware_change=None):
        """SSH check of the restricted key (no lock held during the SSH call)."""
        now = now or self.clock()
        was_ok = self.bounce_access["ok"]
        ok, detail = self.bouncer.check()
        with self.lock:
            # "lost" = it worked earlier in this run, so keep retrying; never-installed isn't retried
            lost = not ok and (was_ok is True or self.bounce_access["lost"])
            self.bounce_access = {"ok": ok, "checked": now, "detail": detail, "lost": lost}
        if firmware_change:
            old, new = firmware_change
            if ok:
                self.events.add("info", None, f"Gateway firmware changed {old} -> {new} and the port-bounce "
                                              f"access SURVIVED the upgrade")
            else:
                self.events.add("error", None, f"Gateway firmware changed {old} -> {new} and the port-bounce "
                                               f"access was LOST ({detail}). Run gateway/install-bounce.sh again; "
                                               f"until then problems go straight to the PoE power cycle")
        elif ok and was_ok is not True:
            self.events.add("info", None, f"Port-bounce access works (gateway {detail})")
        elif not ok and was_ok is not False:
            self.events.add("error", None, f"Port-bounce access NOT working: {detail}. "
                                           f"Problems go straight to the PoE power cycle")
        return ok

    # ---------- internet probes ----------
    def _read_probe(self, key):
        if not self.probe_dir:
            return None
        try:
            with open(os.path.join(self.probe_dir, f"{key}.json")) as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    @staticmethod
    def _wan_ip(info):
        ip = info.get("ip") or None
        return None if ip in ("0.0.0.0", "") else ip

    def _probe_verdict(self, probe, ip, other_ips, now):
        """(verdict, note) for one WAN's latest probe result."""
        if not self.probe_dir or not self.settings.get("probe_check"):
            return "off", ""
        if not probe:
            return "none", "no probe result (probe container not running?)"
        age = now - float(probe.get("ts") or 0)
        if age > max(PROBE_STALE_SECONDS, 3 * int(probe.get("interval") or 30)):
            return "unknown", f"probe result is {int(age // 60)} min old - probe container stopped?"
        state, detail = probe.get("state"), probe.get("detail") or ""
        if state == "ok":
            exit_ip = (probe.get("trace") or {}).get("exit_ip")
            if exit_ip and exit_ip != ip and exit_ip in other_ips:
                return "wrong-path", (f"probe traffic left through another WAN ({exit_ip}): check the policy "
                                      f"route and kill switch for the probe's VLAN")
            return "ok", detail
        if state == "fail":
            if probe.get("speedtest"):               # the line was full on purpose: says nothing about it
                return "unknown", "a speed test was running"
            return "fail", detail
        return "unknown", detail or "probe has no result yet"

    @staticmethod
    def _gateway_alive(gw, infos):
        """{wan: True} where the gateway's OWN internet monitors (its pings to 1.1.1.1 / 8.8.8.8 out of that WAN)
        say the line works without a single miss: last_wan_status / last_wan_interfaces says alive and
        availability is a full 100. Anything less, or a firmware that doesn't report it, vouches for nothing.
        The fields differ between firmwares (a dict with "alive", or just the text "online"), and this is only
        extra evidence: whatever the gateway sends, this never raises."""
        out = {}
        for key, group in (("wan1", "WAN"), ("wan2", "WAN2")):
            try:
                info = infos.get(key) or {}
                alive = False
                for field in ("last_wan_status", "last_wan_interfaces"):
                    block = gw.get(field)
                    entry = block.get(group) if isinstance(block, dict) else None
                    if isinstance(entry, dict):
                        alive = alive or entry.get("alive") is True
                    elif isinstance(entry, str):
                        alive = alive or entry.strip().lower() == "online"
                out[key] = bool(alive and float(info.get("availability")) >= 100.0 and info.get("up"))
            except (TypeError, ValueError, AttributeError):
                out[key] = False
        return out

    def _probe_verdicts(self, infos, probes, now, gateway_alive=None):
        """{wan: (verdict, note, probe)}. If every WAN that UniFi shows up fails its probe at the same time,
        none of them is trusted: that points at the probes / Docker host / gateway rather than every ISP.
        A probe that fails ALONE is not trusted either while the gateway's own monitors reach the internet through
        that WAN: then the probe's VLAN, lease or route is the likelier fault, and a working line isn't reset."""
        ips = {k: self._wan_ip(i) for k, i in infos.items()}
        out = {}
        for w in self.wans:
            others = {ip for k, ip in ips.items() if k != w.key and ip}
            out[w.key] = self._probe_verdict(probes.get(w.key), ips.get(w.key), others, now) + (probes.get(w.key),)
        linked = [k for k, i in infos.items() if i.get("up") and ips.get(k) and out[k][0] in ("ok", "fail")]
        failing = [k for k in linked if out[k][0] == "fail"]
        if len(linked) > 1 and len(failing) == len(linked):
            if not self._all_probes_failing:
                self._all_probes_failing = True
                self.events.add("warn", None, "Every internet probe is failing at once - more likely a local problem "
                                              "(probe VLANs, Docker host, gateway) than every ISP; not acting on "
                                              "probe results until one answers again")
            out = {k: ("unknown", "all probes failing at once: " + v[1], v[2]) if k in failing else v
                   for k, v in out.items()}
        elif self._all_probes_failing and len(failing) < len(linked):
            self._all_probes_failing = False
            self.events.add("info", None, "Internet probes are answering again")
        for w in self.wans:
            v = out.get(w.key)
            vouched = bool(v and v[0] == "fail" and (gateway_alive or {}).get(w.key))
            if vouched:
                out[w.key] = ("unknown", "the probe gets no reply, but the gateway's own monitors reach the internet "
                                         "through this WAN: " + v[1], v[2])
                if not w.probe_doubt_logged:
                    w.probe_doubt_logged = True
                    self.events.add("warn", w.key, f"{w.label}'s internet probe gets no reply, but the gateway's own "
                                                   f"monitors reach the internet through {w.label} (availability "
                                                   f"100%). That points at the probe (its VLAN, lease or route), "
                                                   f"not the line: not acting on the probe until the two agree")
            elif w.probe_doubt_logged and v and v[0] in ("ok", "fail"):
                w.probe_doubt_logged = False
                self.events.add("info", w.key, f"{w.label}'s internet probe answers again" if v[0] == "ok" else
                                f"The gateway's monitors no longer vouch for {w.label}: the probe's failure counts again")
        return out

    @staticmethod
    def _probe_vouches(w):
        """The probe's latest (fresh, trusted) result reached the internet through this WAN's last known IP."""
        if not (w.seen and w.ip and w.probe_verdict == "ok" and w.probe):
            return False
        return (w.probe.get("trace") or {}).get("exit_ip") == w.ip

    def _track_probe(self, w, verdict):
        verdict, note, probe = verdict or ("off", "", None)
        w.probe_verdict, w.probe_note = verdict, note
        w.probe = probe if verdict != "off" else None
        new = bool(probe) and verdict != "off" and probe.get("ts") != w.probe_ts
        if verdict == "unknown" and (probe or {}).get("speedtest"):
            pass                                     # neither proves nor disproves the line: the count stays
        elif verdict != "fail":
            w.probe_fails = 0
        elif new:
            w.probe_fails += 1
        if not new:
            return
        w.probe_ts = probe.get("ts")
        if verdict == "wrong-path":
            if not w.wrong_path_logged:
                self.events.add("error", w.key, f"{w.label}'s internet probe is not testing {w.label}: {note}. "
                                                f"Ignoring it until that's fixed")
                w.wrong_path_logged = True
        elif w.wrong_path_logged:
            w.wrong_path_logged = False
            self.events.add("info", w.key, f"{w.label}'s internet probe goes out through {w.label} again")
        if self.probe_history and verdict in ("ok", "fail") and not probe.get("speedtest"):   # not while saturated
            pings = probe.get("targets") or []
            rtts = [p["avg_ms"] for p in pings if p.get("avg_ms") is not None]
            self.probe_history.add(probe["ts"], w.key, verdict, sum(p.get("sent", 0) for p in pings),
                                   sum(p.get("recv", 0) for p in pings), (sum(rtts) / len(rtts)) if rtts else None,
                                   (probe.get("trace") or {}).get("exit_ip"))

    # ---------- VPN ----------
    @property
    def vpn_label(self):
        return self.settings.get("vpn_label") or "VPN"

    def _vpn_verdict(self, probe, wan_ips, now):
        """(verdict, note) for the VPN probe's latest result."""
        v = self.vpn
        if not self.probe_dir or not self.settings.get("vpn_check"):
            return "off", ""
        if not probe:
            return "none", "no VPN probe result (vpn-probe container not running?)"
        ts = float(probe.get("ts") or 0)
        age = now - ts
        if age > max(PROBE_STALE_SECONDS, 3 * int(probe.get("interval") or 30)):
            return "unknown", f"VPN probe result is {int(age // 60)} min old - probe container stopped?"
        if v.last_restart and ts < v.last_restart + VPN_SETTLE_SECONDS:
            return "unknown", "waiting for a probe result from after the reconnect"
        state, detail = probe.get("state"), probe.get("detail") or ""
        if state == "fail":
            if probe.get("speedtest"):
                return "unknown", "a speed test was running"
            return "fail", detail
        if state != "ok":
            return "unknown", detail or "probe has no result yet"
        exit_ip = (probe.get("trace") or {}).get("exit_ip")
        if exit_ip and exit_ip in wan_ips:
            return "leak", (f"probe traffic left through a WAN ({exit_ip}), not the VPN: check the VPN's policy "
                            f"route and its kill switch")
        ban = probe.get("ban") or {}
        fresh = bool(ban) and float(ban.get("ts") or 0) >= (v.last_restart or 0)
        if fresh and ban.get("banned"):
            sites = ", ".join(urlparse(s.get("url", "")).hostname or "?" for s in ban.get("sites") or []
                              if s.get("banned"))
            return "banned", f"{sites} banned the exit IP {exit_ip} (Cloudflare)"
        if ban:
            detail += "; ban check OK" if fresh else "; ban check pending"
        return "ok", detail

    def _update_vpn(self, probe, infos, now):
        """Track the VPN probe (call with the lock held)."""
        v = self.vpn
        wan_ips = {ip for ip in (self._wan_ip(i) for i in infos.values()) if ip}
        verdict, note = self._vpn_verdict(probe, wan_ips, now)
        v.verdict, v.note = verdict, note
        v.probe = probe if verdict != "off" else None
        new = bool(probe) and verdict != "off" and probe.get("ts") != v.probe_ts
        if verdict == "unknown" and (probe or {}).get("speedtest"):
            pass
        elif verdict != "fail":
            v.fails = 0
        elif new:
            v.fails += 1
        if new:
            v.probe_ts = probe.get("ts")
            if self.probe_history and verdict in ("ok", "fail", "banned") and not probe.get("speedtest"):
                pings = probe.get("targets") or []
                rtts = [p["avg_ms"] for p in pings if p.get("avg_ms") is not None]
                self.probe_history.add(probe["ts"], VPN_KEY, verdict, sum(p.get("sent", 0) for p in pings),
                                       sum(p.get("recv", 0) for p in pings),
                                       (sum(rtts) / len(rtts)) if rtts else None,
                                       (probe.get("trace") or {}).get("exit_ip"))
        v.offline_since = (v.offline_since or now) if v.state == "offline" else None
        state = v.state
        if state == v.logged_state or state == "off" or (state == "unknown" and "after the reconnect" in note):
            return
        exit_ip = ((probe or {}).get("trace") or {}).get("exit_ip")
        label = self.vpn_label
        level, text = {"up": ("info", f"{label} is up (exit IP {exit_ip})"),
                       "offline": ("warn", f"{label} has NO INTERNET (VPN probe: {note})"),
                       "banned": ("warn", f"{label}'s exit IP is BANNED: {note}"),
                       "leak": ("error", f"{label}'s probe is NOT going through the VPN: {note}"),
                       "unknown": ("warn", f"{label}: {note}")}[state]
        self.events.add(level, VPN_KEY, text + (f" (was {v.logged_state})" if v.logged_state else ""))
        v.logged_state = state

    def _roll_vpn_day(self):
        v, today = self.vpn, date.today().isoformat()
        if v.restart_day != today:
            v.restart_day, v.restarts_today = today, 0
        if v.dry["day"] != today:
            v.dry["day"], v.dry["count"] = today, 0

    def _vpn_hold(self, now):
        """(key, why) when the VPN may not be reconnected automatically right now, else None."""
        v = self.vpn
        if not self.settings.get("vpn_iface"):
            return "iface", "no VPN tunnel interface is set on the Settings page"
        if not (self.bouncer and self.bounce_access["ok"]):
            return "access", "gateway access (install-bounce.sh) isn't working"
        if self.busy:
            return "busy", f"{self._wan(self.busy['wan']).label} is being reset first"
        for w in self.wans:
            if w.is_uplink and not w.healthy:
                return "wan", f"the primary WAN {w.label} is {w.state} (fixed first)"
        if v.state == "offline" and self._all_probes_failing:
            return "probes", "every internet probe is failing at once"
        self._roll_vpn_day()
        dry = self.settings.get("dry_run")
        last, count = (v.dry["last"], v.dry["count"]) if dry else (v.last_restart, v.restarts_today)
        cooldown = int(self.settings.get("vpn_cooldown_minutes") or 5) * 60
        if last and now - last < cooldown:
            return "cooldown", f"waiting {int((cooldown - (now - last)) // 60) + 1} min (cooldown)"
        cap = int(self.settings.get("vpn_max_restarts_per_day") or 0)
        if count >= cap:
            return "limit", f"daily limit reached ({count} of {cap})"
        return None

    def _decide_vpn(self, now):
        """The reason to reconnect the VPN now (and marks it as running), else None. Call with the lock held."""
        v = self.vpn
        reason = None
        if v.state == "banned":
            reason = v.note
        elif v.state == "offline" and v.offline_since and \
                now - v.offline_since >= int(self.settings.get("vpn_down_minutes") or 2) * 60:
            reason = f"no internet through it for {int((now - v.offline_since) // 60)} min"
        if not reason or v.restarting or not self.settings.get("enabled"):
            v.action_note = "" if not v.restarting else v.action_note
            v.hold_logged = None
            return None
        hold = self._vpn_hold(now)
        if hold:
            key, why = hold
            v.action_note = f"needs a reconnect ({reason}) but {why}"
            if v.hold_logged != key:
                self.events.add("info", VPN_KEY, f"{self.vpn_label} needs a reconnect ({reason}) but {why}")
                v.hold_logged = key
            return None
        v.restarting, v.hold_logged = True, None
        v.action_note = "reconnecting"
        return reason

    def _vpn_restart(self, reason, now, manual):
        """Reconnect the VPN (already marked as running). Called WITHOUT the lock: it takes up to ~60 s."""
        v, label, tun = self.vpn, self.vpn_label, self.settings.get("vpn_iface")
        who = "Manual" if manual else "Automatic"
        dry = self.settings.get("dry_run") and not manual    # dry run only covers automatic actions
        if dry:
            self.events.add("action", VPN_KEY, f"DRY RUN: would reconnect {label} ({tun}) - {reason}")
            code, out = 0, None
        else:
            code, out = self.bouncer.vpn_restart(tun)
            if code == 255:              # ssh itself failed: re-check once to tell a blip from lost access
                still_ok, detail = self.bouncer.check()
                if not still_ok:
                    with self.lock:
                        self.bounce_access = {"ok": False, "checked": self.clock(), "detail": detail, "lost": True}
        done = self.clock()
        with self.lock:
            v.restarting, v.action_note = False, ""
            self._roll_vpn_day()
            if dry:
                v.dry["last"], v.dry["count"] = now, v.dry["count"] + 1
                return True, "dry run logged"
            v.last_restart = done        # also after a failure: the cooldown applies
            if code != 0:
                what = {2: "was refused by the gateway (is it in VPN_IFACES of install-bounce.sh?)",
                        3: "ran but the tunnel did NOT come back within 60 s",
                        5: "found no running OpenVPN client for it", 255: "couldn't run"}.get(code, f"failed (exit {code})")
                self.events.add("error", VPN_KEY, f"{who} reconnect of {label} ({tun}) {what}: {out}")
                return False, f"Reconnect {what}: {out}"
            v.restarts_today += 1
            v.fails, v.offline_since = 0, None
            v.recheck = done             # the probe checks the ban sites again with the new exit IP
            self.events.add("action", VPN_KEY, f"{who} reconnect of {label}: {out} - {reason}")
            return True, f"Reconnected: {out}"

    def manual_vpn_restart(self):
        with self.lock:
            v = self.vpn
            if v.restarting:
                return False, "a reconnect is already running"
            if not self.settings.get("vpn_iface"):
                return False, "set the VPN tunnel interface on the Settings page first"
            if not (self.bouncer and self.bounce_access["ok"]):
                return False, "gateway access isn't working - see the Port bounce card"
            v.restarting = True
            now = self.clock()
        return self._vpn_restart("requested from the web page", now, manual=True)

    def _sync_vpn_conf(self):
        """Tell the VPN probe which sites to ban-check (probes/vpn.conf.json); written only when it changes."""
        if not self.probe_dir or not os.path.isdir(self.probe_dir):
            return
        urls = [u.strip() for u in str(self.settings.get("vpn_ban_urls") or "").split("\n") if u.strip()][:4]
        want = {"ban_urls": urls if self.settings.get("vpn_check") else [],
                "ban_every": int(self.settings.get("vpn_ban_minutes") or 60) * 60, "recheck": self.vpn.recheck}
        if want == self._vpn_conf:
            return
        path = os.path.join(self.probe_dir, f"{VPN_KEY}.conf.json")
        try:
            with open(path + ".tmp", "w") as f:
                json.dump(want, f)
            os.replace(path + ".tmp", path)
        except OSError as e:
            if str(e) != self._vpn_conf_error:
                self.events.add("error", VPN_KEY, f"Can't write {path} for the VPN probe: {e}")
                self._vpn_conf_error = str(e)
            return
        self._vpn_conf, self._vpn_conf_error = want, None

    # ---------- WAN state ----------
    @staticmethod
    def _read_port(w, info, port):
        """What the safety checks (verify) look at."""
        w.wan_port_idx = info.get("port_idx")
        w.port_network = port.get("network_name")
        w.port_ifname = port.get("ifname")
        w.poe_class = info.get("poe_class") or port.get("poe_class")
        macs = info.get("mac_table") or []
        w.modem_vendor = mac_vendor(macs[0].get("mac")) if macs else None

    def _update(self, w, info, port, now, probe=None):
        up = bool(info.get("up")) if "up" in info else bool(port.get("up"))
        ip = self._wan_ip(info)
        old_state, old_ip = (w.state if w.seen else None), w.ip
        self._track_probe(w, probe)
        bad = not up or not ip
        w.unifi_bad_since = (w.unifi_bad_since or now) if bad else None
        if bad and self._probe_vouches(w):
            # e.g. the UniFi Network app restarting: its first report has no WAN data. The probe just got out
            # through this WAN's own public IP, so the WAN works and UniFi's data is what's wrong. Only a probe
            # round started after UniFi's report proves that; until one is in (or the last one gets too old) the
            # WAN keeps its state and nothing is logged, because the link may just have dropped.
            if not w.stale_unifi and float(w.probe.get("ts") or 0) > w.unifi_bad_since:
                w.stale_unifi = True
                self.events.add("warn", w.key, f"UniFi reports {w.label} down ({'no link' if not up else 'no IP'}) "
                                               f"but its probe is getting out through {w.ip}: treating UniFi's "
                                               f"data as stale, not starting the down timer")
            up, ip = True, w.ip
        elif w.stale_unifi:
            w.stale_unifi = False
            self.events.add("info", w.key, f"UniFi's data for {w.label} looks normal again")
        w.up, w.ip = up, ip
        w.ifname = info.get("ifname") or w.ifname
        w.link = port.get("up")
        w.speed = port.get("speed") if w.link and isinstance(port.get("speed"), int) else None
        w.poe = poe_numbers(port)
        if self.modem and w.poe:
            try:
                self.modem.poe_sample(w.key, w.label, w.port, now, w.poe)
            except Exception as e:
                self._error(f"saving {w.label}'s PoE reading failed: {e}")
        w.seen = True
        w.is_uplink = bool(info.get("is_uplink"))       # True = UniFi's primary (active) WAN
        self._read_port(w, info, port)
        self._learn_fingerprint(w)
        w.problems = self.verify(w)
        if not w.problems and w.problems_logged:
            self.events.add("info", w.key, f"{w.label}'s port safety checks pass again")
            w.problems_logged = None

        if not self._enabled(w.key):
            w.down_since = w.private_since = None
            w.bad_checks = 0
            return                                      # disabled: shown, but not watched for action or alerts
        if w.state in ("down", "offline"):
            w.down_since = w.down_since or now
        else:
            w.down_since = None
        if w.state == "private":
            w.private_since = w.private_since or now
        else:
            w.private_since = None
        if w.healthy:
            w.bounced_at = None
            w.no_poe_logged = False
        w.bad_checks = w.bad_checks + 1 if w.state in ("down", "offline", "private") else 0
        if w.bad_checks == EVENT_CAPTURE_CHECKS and (
                w.last_event_capture is None or now - w.last_event_capture >= EVENT_CAPTURE_EVERY):
            w.last_event_capture = now
            self.capture_async(w, f"(went {w.state})")

        if old_state != w.state:
            level = "info" if w.state == "up" else "warn"
            text = {"up": f"is up ({ip})", "down": "is DOWN",
                    "offline": f"has NO INTERNET though its link and IP look fine (probe: {w.probe_note})",
                    "private": f"has a PRIVATE IP {ip} - re-checking in {self.cfg['private_minutes']} min"}
            self.events.add(level, w.key, f"{w.label} {text[w.state]}" + (
                f" (was {old_state})" if old_state else ""))
        elif w.state == "up" and old_ip and ip != old_ip:
            self.events.add("info", w.key, f"{w.label} public IP changed {old_ip} -> {ip}")

    # ---------- safety checks: right port, still a WAN port, same modem ----------
    def _learn_fingerprint(self, w):
        """Remember the modem on this WAN (PoE class, MAC vendor) the first time it's seen healthy."""
        key = f"{w.key}_fingerprint"
        if w.healthy and not self.settings.get(key) and w.fingerprint:
            self.settings.set(**{key: w.fingerprint})
            fp = ", ".join(f"{k} {v}" for k, v in w.fingerprint.items())
            self.events.add("info", w.key, f"Learned {w.label}'s modem on port {w.port}: {fp}")

    def verify(self, w):
        """Problems that make it unsafe to bounce/power-cycle this WAN's port (empty list = OK)."""
        problems = []
        expected = EXPECTED_NETWORK.get(w.key)
        if not w.port_ifname:
            problems.append(f"gateway port {w.port} not found")
        else:
            if expected and w.port_network != expected:
                problems.append(f"gateway port {w.port} belongs to '{w.port_network or 'no WAN'}', "
                                f"not {expected.upper()} ({w.label}) - ports changed?")
            if w.ifname and w.port_ifname != w.ifname:
                problems.append(f"port {w.port} is {w.port_ifname} but {w.label} runs on {w.ifname}")
        if w.wan_port_idx and int(w.wan_port_idx) != w.port:
            problems.append(f"UniFi says {w.label} is on port {w.wan_port_idx}, the settings say port {w.port}")
        learned = self.settings.get(f"{w.key}_fingerprint") or {}
        for k, name in (("poe_class", "PoE"), ("vendor", "modem MAC vendor")):
            now_v = w.fingerprint.get(k)
            if learned.get(k) and now_v and learned[k] != now_v:
                problems.append(f"{w.label}'s modem looks different ({name} {learned[k]} -> {now_v}) - cables "
                                f"swapped? If the hardware changed on purpose, re-learn it on the Settings page")
        return problems

    def relearn(self, key):
        with self.lock:
            w = self._wan(key)
            self.settings.set(**{f"{key}_fingerprint": None})
            w.problems_logged = None
            self.events.add("info", key, f"{w.label}'s modem fingerprint cleared; it is re-learned the next time "
                                         f"{w.label} is healthy")

    def _release_busy(self, now):
        if not self.busy:
            return
        w = self._wan(self.busy["wan"])
        elapsed = now - self.busy["since"]
        if self.busy.get("pending"):          # the action is still running in another thread
            if elapsed >= PENDING_MAX_SECONDS:
                self.events.add("warn", w.key, f"{w.label}'s {self.busy['what']} never finished; freeing the slot")
                self.busy = None
            return
        if w.healthy and elapsed >= MIN_RECOVERY_SECONDS:
            self.events.add("info", w.key, f"{w.label} recovered {int(elapsed // 60)} min after the {self.busy['what']}")
            self.busy = None
        elif now >= self.busy["until"]:
            if self.busy["what"] == "bounce":
                self.events.add("warn", w.key, f"{w.label} is still {w.state} {int(elapsed // 60)} min after the "
                                               f"port bounce")
            else:
                self.events.add("warn", w.key, f"{w.label} recovery window ended without it coming back healthy")
            self.busy = None

    def _reason(self, w, now):
        if w.down_since and now - w.down_since >= self.cfg["down_minutes"] * 60:
            what = "no internet" if w.state == "offline" else "down"
            return f"{what} for {int((now - w.down_since) // 60)} min"
        if w.private_since and now - w.private_since >= self.cfg["private_minutes"] * 60:
            return f"still a private IP ({w.ip}) after {int((now - w.private_since) // 60)} min"
        return None

    def _can_bounce(self, w):
        return bool(self.bouncer and self.bounce_access["ok"] and w.ifname and w.bounced_at is None)

    def _counters(self, w):
        """(last cycle, cycles today) for the current mode: dry-run cycles never count against real ones."""
        self._roll_day(w)
        if self.settings.get("dry_run"):
            return w.dry["last_cycle"], w.dry["cycles"]
        return w.last_cycle, w.cycles_today

    def _blocked(self, w, now):
        """Why this WAN may not be PoE-cycled right now (cooldown / daily cap), else None."""
        last, count = self._counters(w)
        if last and now - last < self.cfg["cooldown_minutes"] * 60:
            left = int((self.cfg["cooldown_minutes"] * 60 - (now - last)) // 60) + 1
            return f"cooldown ({left} min left)"
        if count >= self.cfg["max_cycles_per_day"]:
            return f"daily limit reached ({count})"
        return None

    def _next_step(self, w, now):
        """(step, reason) for a WAN that needs help now, or (None, note)."""
        reason = self._reason(w, now)
        if not reason:
            return None, ""
        if self._can_bounce(w):
            return "bounce", reason
        if w.bounced_at and now - w.bounced_at < self.cfg["bounce_wait_minutes"] * 60:
            return None, f"port bounced, waiting to see if {w.label} recovers"
        no_poe = self.poe_problem(w)
        if no_poe:
            if not w.no_poe_logged:
                self.events.add("warn", w.key, f"{w.label} needs a power cycle ({reason}) but it is SKIPPED: {no_poe}")
                w.no_poe_logged = True
            return None, f"needs a power cycle ({reason}) but won't: {no_poe}"
        blocked = self._blocked(w, now)
        if blocked:
            return None, f"needs a power cycle: {reason}; {blocked}"
        return "cycle", reason + (" (port bounce didn't help)" if w.bounced_at else "")

    @staticmethod
    def poe_problem(w):
        """Why a PoE power cycle can't restart this WAN's modem (the port isn't powering it), else None.
        Unknown PoE data is not a problem: the gateway then decides."""
        p = w.poe
        if not p:
            return None
        if p.get("enabled") is False or p.get("mode") == "off":
            return f"PoE is off on gateway port {w.port}, so a power cycle can't restart the modem"
        if p.get("good") is False or (p.get("power") is not None and p["power"] < 0.3):
            return (f"the modem isn't on PoE (port {w.port} supplies {p.get('power') or 0:g} W): it is unplugged, "
                    f"running on its own 12 V supply, or PoE dropped")
        return None

    def _reserve(self, w, what, now):
        """Take the one-WAN-at-a-time slot before slow I/O starts (call with the lock held)."""
        self.busy = {"wan": w.key, "since": now, "what": what, "until": now + PENDING_MAX_SECONDS, "pending": True}
        self._waiting_logged = None

    def _decide(self, now):
        """Pick the one action to run now and reserve the slot for it. Returns (wan, step, reason) or None."""
        due = []
        for w in self.wans:  # self.wans is already in priority order (AT&T first)
            if not self._enabled(w.key):
                w.note = ""             # the page already shows "not managed" at the top of its card
                continue
            if w.bouncing:
                w.note = "manual port bounce running"
                continue
            step, why = self._next_step(w, now)
            w.note = f"needs a {'port bounce' if step == 'bounce' else 'power cycle'}: {why}" if step else why
            if step and w.problems:
                w.note = f"needs a {step} but WON'T touch the port: " + "; ".join(w.problems)
                if w.problems_logged != w.problems:
                    self.events.add("error", w.key, f"Not touching {w.label}'s port: " + "; ".join(w.problems))
                    w.problems_logged = list(w.problems)
                continue
            if step:
                due.append((w, step, why))
        if not due:
            self._waiting_logged = None
            return None
        running = next((o for o in self.wans if o.bouncing), None)     # a manual bounce without the slot
        if self.busy or running:
            busy = self._wan(self.busy["wan"]) if self.busy else running
            others = [w for w, _, _ in due if not self._same_port(w, busy)]
            for w, _, _ in due:
                if self._same_port(w, busy):
                    w.note = f"waiting for its own {self.busy['what'] if self.busy else 'bounce'} to finish"
            key = tuple(w.key for w in others)
            if others and self._waiting_logged != key:
                names = ", ".join(w.label for w in others)
                self.events.add("info", None, f"{names} waiting: only one WAN at a time and {busy.label} is still recovering")
                self._waiting_logged = key
            return None
        w, step, why = due[0]
        self._reserve(w, "bounce" if step == "bounce" else "power cycle", now)
        if step == "bounce":
            w.bounced_at = now                    # don't pick the bounce again while it runs
        return w, step, why

    # ---------- actions ----------
    def _gateway_log(self, w):
        """[(page, html)] with the Dream Machine's recent syslog lines about this WAN's port, if bounce access works."""
        if not (self.bouncer and self.bounce_access.get("ok") and w.ifname):
            return []
        try:
            code, out = self.bouncer.wanlog(w.ifname)
        except Exception as e:                       # the modem's own pages are still saved
            code, out = 255, f"{e.__class__.__name__}: {e}"
        if code != 0:
            return [("gateway_wan_log", text_html("gateway WAN log", f"not available: {out}"))]
        return [("gateway_wan_log", gateway_log_html(f"Dream Machine log for {w.ifname} ({w.label})", out))]

    def save_pages(self, w, why, quiet=False):
        """Save the modem's pages (if configured for this WAN) plus the gateway's WAN log. Never raises.
        quiet: only log problems (used for the scheduled captures)."""
        if not (self.capture and self.capture.has(w.key)):
            return None
        try:
            extra = self._gateway_log(w) + (self.modem.sensor_page(w.key) if self.modem else [])
            name, saved, errors = self.capture(w.key, why, extra=extra)
        except Exception as e:
            self.events.add("error", w.key, f"Saving {w.label} modem pages failed: {e}")
            return None
        if name and self.modem:
            self.modem.ingest_capture(w.key, name)
        msg = f"Saved {saved} {w.label} modem page(s) {why}" + (f" as {name}" if name else "")
        if errors:
            msg += " - not saved: " + "; ".join(errors)
        if errors or not quiet:
            self.events.add("warn" if errors else "info", w.key, msg)
        if name:
            self._check_dsl(w, name)
        return name

    # ---------- bonded DSL (AT&T): a pair down, rates since the reboot, error counts ----------
    def _dsl_sample(self, name):
        """{"ts", "boot", "lines"} from a save's Broadband Status (+ System Information for the box's uptime), or
        None when the save has no DSL table. Never raises."""
        try:
            keys = [k for k, _ in (self.capture.pages(name) or [])]
            page = next((k for k in keys if "broadbandstatistics" in k), None)
            if not page:
                return None
            lines = dsl_lines(self.capture.raw(name, page))
            if not lines:
                return None
            ts = self.capture.meta(name).get("time") or _name_time(name)
            if not ts:
                return None
            info = next((k for k in keys if "sysinfo" in k), None)
            up = box_uptime(self.capture.raw(name, info)) if info else None
            return {"ts": ts, "boot": ts - up if up is not None else None, "lines": lines}
        except Exception:
            return None

    def _dsl_text(self, w, d):
        up = [ln for ln in d["lines"] if ln["line"] not in d["down"]]
        rate = sum(ln["down"] or 0 for ln in up), sum(ln["up"] or 0 for ln in up)
        since = time.strftime("%Y-%m-%d %H:%M", time.localtime(d["since"])) if d.get("since") else "?"
        return (f"{w.label} bonded DSL degraded: {' and '.join(d['down'])} "
                f"{'is' if len(d['down']) == 1 else 'are'} down since {since}, running on "
                f"{' and '.join(ln['line'] for ln in up)} only ({rate[0] / 1000:.1f}/{rate[1] / 1000:.1f} Mbps)")

    def _setting(self, key, default):
        v = self.settings.get(key)
        return default if v is None else v

    def _dsl_alerts(self, w):
        """Run the rate/error checks on the WAN's samples; log what's new (warn) and what cleared (info)."""
        found = dsl_checks(w.dsl_samples, w.label, drop_pct=self._setting("dsl_drop_pct", 10),
                           min_down=self._setting("dsl_min_down_kbps", 60000),
                           min_up=self._setting("dsl_min_up_kbps", 10000),
                           error_factor=self._setting("dsl_error_factor", 3))
        with self.lock:
            old = (w.dsl or {}).get("alerts") or {}
            if w.dsl is not None:
                w.dsl["alerts"] = found
        for key, msg in found.items():
            if key not in old:
                self.events.add("warn", w.key, msg)
        for key, msg in old.items():
            if key not in found:
                self.events.add("info", w.key, "Back to normal: " + msg)

    def _keep_samples(self, samples):
        """The last 7 days of samples, plus every sample since the box's latest boot (the rate baseline)."""
        if not samples:
            return samples
        cur = samples[-1]
        return [s for s in samples if s["ts"] >= cur["ts"] - DSL_WEEK - 3600 or dsl_same_boot(s, cur)]

    def load_dsl(self):
        """At start: each WAN's DSL samples from its saves (the last 7 days, and back to the box's latest boot),
        since when a pair has been down, and the current checks, so the dashboard shows them before the next
        save. A pair already down in saves at least DSL_CONFIRM_SECONDS apart, and every check that fails now,
        is logged once."""
        if not (self.capture and hasattr(self.capture, "list")):
            return
        for w in self.wans:
            try:
                names = self.capture.list(w.key)
            except Exception:
                continue
            samples, d, walking = [], None, True
            for i, name in enumerate(names):         # newest first
                s = self._dsl_sample(name)
                if s is None:
                    continue
                if i >= DSL_HISTORY_CAPTURES and samples and not dsl_same_boot(s, samples[0]):
                    break                            # older ones only as far as the box's latest boot (the rate baseline)
                if samples and not walking and s["ts"] < samples[0]["ts"] - DSL_WEEK - 3600 \
                        and not dsl_same_boot(s, samples[0]):
                    break
                samples.append(s)
                down = dsl_degraded(s["lines"])
                if not walking or (not down and not all(_dsl_up(ln) for ln in s["lines"])):
                    continue                         # no line up (WAN down / retraining): says nothing
                if d is None:
                    d = {"lines": s["lines"], "ts": s["ts"], "down": down, "since": s["ts"] if down else None,
                         "confirmed": False, "alerts": {}}
                    walking = bool(down)
                elif down == d["down"]:
                    d["since"] = s["ts"]
                else:
                    walking = False
            if not samples:
                continue
            if d is None:
                d = {"lines": samples[0]["lines"], "ts": samples[0]["ts"], "down": [], "since": None,
                     "confirmed": False, "alerts": {}}
            if d["down"] and d["ts"] and d["since"] and d["ts"] - d["since"] >= DSL_CONFIRM_SECONDS:
                d["confirmed"] = True
                self.events.add("warn", w.key, self._dsl_text(w, d))
            with self.lock:
                w.dsl = d
                w.dsl_samples = self._keep_samples(list(reversed(samples)))
            self._dsl_alerts(w)

    def _check_dsl(self, w, name):
        """After a save: add the sample, update the pair states (logged when a pair is down in two saves at least
        DSL_CONFIRM_SECONDS apart - a retrain after a reboot is shorter - and when all pairs are up again), then
        run the rate/error checks."""
        s = self._dsl_sample(name)
        if s is None:
            return
        lines, ts = s["lines"], s["ts"]
        down = dsl_degraded(lines)
        all_up = all(_dsl_up(ln) for ln in lines)
        newly = recovered = False
        with self.lock:
            w.dsl_samples = self._keep_samples(sorted(w.dsl_samples + [s], key=lambda x: x["ts"]))
            prev = w.dsl or {}
            alerts = prev.get("alerts") or {}
            if not down and not all_up:          # no line up: the WAN is down or retraining - keep what we knew
                w.dsl = dict(prev, lines=lines, ts=ts) if prev else {"lines": lines, "ts": ts, "down": [],
                                                                     "since": None, "confirmed": False, "alerts": {}}
            else:
                same = bool(down) and prev.get("down") == down
                d = {"lines": lines, "ts": ts, "down": down, "alerts": alerts,
                     "since": prev.get("since") if same else (ts if down else None),
                     "confirmed": bool(same and prev.get("confirmed"))}
                newly = bool(down) and not d["confirmed"] and d["since"] is not None \
                    and ts - d["since"] >= DSL_CONFIRM_SECONDS
                d["confirmed"] = d["confirmed"] or newly
                recovered = bool(prev.get("confirmed")) and all_up
                w.dsl = d
        if newly:
            self.events.add("warn", w.key, self._dsl_text(w, w.dsl))
        elif recovered:
            states = ", ".join(f"{ln['line']} {ln['state']}" for ln in lines)
            self.events.add("info", w.key, f"{w.label} bonded DSL back to normal: {states}")
        self._dsl_alerts(w)

    def capture_async(self, w, why):
        """Save the modem's state in the background so the checks keep running (one at a time per WAN)."""
        if not (self.capture and self.capture.has(w.key)) or (w.capturing and w.capturing.is_alive()):
            return
        if not self.async_captures:          # tests
            self.save_pages(w, why)
            return
        w.capturing = threading.Thread(target=self.save_pages, args=(w, why), daemon=True, name=f"capture-{w.key}")
        w.capturing.start()

    def _bounce(self, w, reason, now, manual=False, slot=None):
        """Run a bounce whose slot is already reserved. Called WITHOUT the lock (the SSH call can take ~46 s).

        A manual bounce only bounces: it never counts as the automatic bounce step (so it can't lead to
        a PoE cycle) and it restarts the automatic timers, giving the WAN a fresh chance.
        slot: the reservation made for this bounce, None when it runs beside another WAN's reset. Only its own
        reservation is given back or replaced."""
        who = "Manual" if manual else "Automatic"
        dry = self.settings.get("dry_run") and not manual    # dry run only covers automatic actions
        with self.lock:
            if manual:
                w.down_since = w.private_since = None
        if dry:
            self.events.add("action", w.key, f"DRY RUN: would bounce {w.label}'s gateway port ({w.ifname}) - {reason}")
            code, out = 0, None
        else:
            code, out = self.bouncer.bounce(w.ifname)
            if code == 255:              # ssh itself failed: re-check once to tell a blip from lost access
                still_ok, detail = self.bouncer.check()
                if not still_ok:
                    with self.lock:
                        self.bounce_access = {"ok": False, "checked": self.clock(), "detail": detail, "lost": True}
        done = self.clock()
        with self.lock:
            if code != 0:
                what = {2: "was refused by the gateway", 3: "ran but the link did NOT come back up",
                        4: "ran but the link never dropped", 255: "couldn't run"}.get(code, f"failed (exit {code})")
                self.events.add("error", w.key, f"{who} port bounce of {w.label} ({w.ifname}) {what}: {out}"
                                                + ("" if manual else "; going to the PoE power cycle instead"))
                if not manual:
                    w.bounced_at = now - self.cfg["bounce_wait_minutes"] * 60   # skip the wait
                if slot is not None and self.busy is slot:
                    # give back the window a manual bounce reserved over (a WAN still recovering, maybe this one)
                    self.busy = slot.get("prev")
                return False, f"Bounce {what}: {out}"
            if not dry:
                self.events.add("action", w.key, f"{who} port bounce of {w.label} - verified on the gateway: {out} - {reason}")
            w.last_bounce = now
            if (slot is not None and self.busy is slot) or not (self.busy and self.busy.get("pending")):
                # the latest reset holds the automation back (an action still running on another port keeps
                # the slot and sets its own window when it finishes)
                before = slot.get("prev") if slot is not None and self.busy is slot else self.busy
                until = done + self.cfg["bounce_wait_minutes"] * 60
                if before and before["wan"] == w.key:          # e.g. its power cycle's longer window: not cut short
                    until = max(until, before["until"])
                self.busy = {"wan": w.key, "since": done, "what": "bounce", "until": until}
            return True, "dry run logged" if dry else f"Bounce verified: {out}"

    def _cycle(self, w, reason, now, manual):
        """Run a power cycle whose slot is already reserved. Called WITHOUT the lock (pages are saved first)."""
        dry = self.settings.get("dry_run") and not manual    # dry run only covers automatic actions
        who = "Manual" if manual else "Automatic"
        self.save_pages(w, "before the power cycle")
        error = via = None
        if dry:
            self.events.add("action", w.key, f"DRY RUN: would power-cycle {w.label} (gateway port {w.port}) - {reason}")
        else:
            try:
                refused = self._recheck_port(w)
                if refused:
                    raise UniFiError(f"not sent, the safety check just before it failed: {refused}")
                via = self.client.power_cycle(self.gw_mac, w.port)
            except MaybeDone as e:
                # Booked as done: the modem may be restarting now, so it counts and gets its recovery time.
                via = f"an unknown API, answer lost ({e})"
            except UniFiError as e:
                error = str(e)
                if "not-supplying-power" in error:
                    error = (f"the gateway refused: port {w.port} isn't supplying PoE (the modem is unplugged, on "
                             f"its own 12 V supply, or PoE dropped) - {error}")
        done = self.clock()
        with self.lock:
            self._roll_day(w)
            if dry:
                w.dry["last_cycle"], w.dry["cycles"] = now, w.dry["cycles"] + 1
            else:
                w.last_cycle = now  # also after a failure: don't retry every check; cooldown applies
            if error:
                self._save_cycle_state()
                self.events.add("error", w.key, f"{who} power cycle of {w.label} port {w.port} FAILED: {error}")
                self.busy = None
                return False, error
            if not dry:
                w.cycles_today += 1
                self.events.add("action", w.key, f"{who} power cycle of {w.label} (gateway port {w.port}) via {via} - {reason}")
            self._save_cycle_state()
            w.down_since = w.private_since = None   # timers restart from the next check
            w.bounced_at = None
            self.busy = {"wan": w.key, "since": done, "what": "power cycle",
                         "until": done + self.cfg["recovery_minutes"] * 60}
            return True, "dry run logged" if dry else "power cycle sent"

    def _recheck_port(self, w):
        """Read the gateway again right before a power cycle: saving the modem's pages took a while, and the port may
        have been changed on the Settings page. Returns what is wrong, or None."""
        gw = self.client.gateway()
        with self.lock:
            port = next((p for p in gw.get("port_table", []) if p.get("port_idx") == w.port), {})
            self._read_port(w, gw.get(w.key) or {}, port)
            w.problems = self.verify(w)
            return "; ".join(w.problems) or None

    def apply_config(self, cfg):
        """Settings page saved: new limits apply from the next check; WAN names/ports/order update in place."""
        with self.lock:
            self.cfg.update({k: v for k, v in cfg.items() if k != "wans"})
            by_key = {w.key: w for w in self.wans}
            wans = []
            for i, (key, label, port) in enumerate(cfg["wans"]):
                w = by_key.get(key) or Wan(key, label, port, i)
                if w.port != int(port):
                    w.seen, w.problems = False, []        # nothing is known about the new port until the next check
                w.label, w.port, w.priority = label, int(port), i
                wans.append(w)
            self.wans = wans
            self.cfg["wans"] = cfg["wans"]

    # ---------- helpers / UI ----------
    def _wan(self, key):
        return next(w for w in self.wans if w.key == key)

    @staticmethod
    def _same_port(a, b):
        """The same WAN (id) or the same gateway port: never "another WAN", whatever either is called."""
        return a.key == b.key or a.port == b.port

    def _enabled(self, key):
        """A WAN the watchdog manages. Only an explicit False disables it (missing/True = enabled)."""
        return self.settings.get(f"{key}_enabled") is not False

    def _load_cycle_state(self):
        """The cooldown and the daily count of power cycles survive a restart of the container: without this an
        outage plus a restart allowed a fresh daily allowance."""
        saved = self.settings.get("cycle_state") if self.settings is not None else None
        if not isinstance(saved, dict):
            return
        for w in self.wans:
            rec = saved.get(w.key)
            if not isinstance(rec, dict):
                continue
            try:
                w.last_cycle = float(rec["last"]) if rec.get("last") is not None else None
                w.cycle_day = rec.get("day")
                w.cycles_today = int(rec.get("count") or 0)
            except (TypeError, ValueError):
                w.last_cycle, w.cycle_day, w.cycles_today = None, None, 0

    def _save_cycle_state(self):
        try:
            self.settings.set(cycle_state={w.key: {"last": w.last_cycle, "day": w.cycle_day, "count": w.cycles_today}
                                           for w in self.wans})
        except Exception as e:
            self._safe_error(f"saving the power-cycle counters failed: {e}")

    @staticmethod
    def _roll_day(w):
        today = date.today().isoformat()
        if w.cycle_day != today:
            w.cycle_day, w.cycles_today = today, 0
        if w.dry["day"] != today:
            w.dry["day"], w.dry["cycles"] = today, 0

    def _manual_guard(self, key):
        try:
            w = self._wan(key)
        except StopIteration:
            return None, "unknown WAN"
        if any(o.bouncing and self._same_port(o, w) for o in self.wans):
            return None, f"port {w.port} ({w.label}) is being bounced right now - wait for it"
        if self.busy:
            other = self._wan(self.busy["wan"])
            if self._same_port(other, w):
                return None, f"{w.label} is still recovering from its {self.busy['what']} - try again when it's done"
            return None, f"{other.label} is still recovering from a {self.busy['what']}; only one WAN at a time"
        if not w.seen:
            return None, f"{w.label} hasn't been read from the gateway yet - try again in a moment"
        if w.problems:
            return None, "Refused, safety check failed: " + "; ".join(w.problems)
        return w, None

    def reboot_box(self, wan_key, reason, manual=False):
        """Reboot a WAN's modem through its own Device -> Restart page. Reserves the one-at-a-time slot first so
        the watchdog doesn't also bounce/power-cycle while it reboots, then holds a recovery window until the WAN
        comes back. Dry run only logs. Returns (ok, detail)."""
        with self.lock:
            try:
                w = self._wan(wan_key)
            except StopIteration:
                return False, "unknown WAN"
            if self.busy:
                return False, f"{self._wan(self.busy['wan']).label} is being reset first"
            if any(o.bouncing and self._same_port(o, w) for o in self.wans):
                return False, f"{w.label}'s port is being bounced right now"
            now = self.clock()
            self._reserve(w, "modem reboot", now)
        if self.settings.get("dry_run") and not manual:
            self.events.add("action", wan_key, f"DRY RUN: would reboot {w.label}'s modem (Device -> Restart) - {reason}")
            with self.lock:
                self.busy = None
            return True, "dry run"
        if not (self.capture and self.capture.can_reboot(wan_key)):
            self.events.add("error", wan_key, f"Can't reboot {w.label}'s modem: no address or access code configured")
            with self.lock:
                self.busy = None
            return False, "not configured"
        error = None
        try:
            self.capture.reboot(wan_key)
        except (PermissionError, RuntimeError) as e:
            error = str(e)
        except Exception as e:
            error = f"{e.__class__.__name__}: {e}"
        done = self.clock()
        with self.lock:
            if error:
                self.events.add("error", wan_key, f"Couldn't reboot {w.label}'s modem: {error} - {reason}")
                self.busy = None
                return False, error
            self.events.add("action", wan_key, f"Rebooted {w.label}'s modem (Device -> Restart) - {reason}")
            w.down_since = w.private_since = None     # timers restart from the next check
            self.busy = {"wan": w.key, "since": done, "what": "modem reboot",
                         "until": done + self.cfg["recovery_minutes"] * 60}
        return True, "reboot sent"

    def box_reboot_tick(self, now_dt):
        """Called about once a minute. Once a day, in the configured hour, reboot the chosen WAN's modem when its
        last-hour average probe latency is at least the threshold (0 = always). Returns True if a reboot was sent."""
        if not self.settings.get("box_reboot") or not self.settings.get("enabled"):
            return False                          # Automation off = only watch and log, the modem reboot too
        key = now_dt.strftime("%Y%m%d")
        if self.settings.get("box_reboot_last") == key:
            return False
        wan = self.settings.get("box_reboot_wan") or "wan2"
        if now_dt.hour != self._box_hour():
            # The hour is over and the reboot was still waiting: say so once, instead of skipping the day silently.
            if self._box_waiting and self._box_waiting[0] == key:
                why, self._box_waiting = self._box_waiting[1], None
                self.settings.set(box_reboot_last=key)
                self.events.add("info", wan, f"Scheduled modem reboot skipped today: {why} for the whole hour")
            return False
        if not self._enabled(wan):
            return False                          # a WAN turned off on the dashboard is left alone, modem too
        try:
            label = self._wan(wan).label
        except StopIteration:
            self.settings.set(box_reboot_last=key)
            return False
        thresh = int(self.settings.get("box_reboot_latency_ms") or 0)
        avg = None
        if thresh > 0:
            if self.probe_history is None:
                self.settings.set(box_reboot_last=key)
                return False
            _n, avg, _loss = self.probe_history.recent(wan, self.clock() - 3600)
            if avg is None:
                self.settings.set(box_reboot_last=key)
                self.events.add("info", wan, f"{label} modem reboot skipped: no probe data to judge latency")
                return False
            if avg < thresh:
                self.settings.set(box_reboot_last=key)
                self.events.add("info", wan, f"{label} modem reboot skipped: latency OK ({avg:.0f} ms, under {thresh} ms)")
                return False
        wait = self._box_must_wait(wan)
        if wait:
            # Not marked as done: tried again every tick of this hour. Logged once.
            if not self._box_waiting or self._box_waiting != (key, wait):
                self._box_waiting = (key, wait)
                self.events.add("info", wan, f"Scheduled reboot of {label}'s modem is waiting: {wait}")
            return False
        self._box_waiting = None
        self.settings.set(box_reboot_last=key)     # mark the day first: a failed reboot won't retry in a loop
        reason = f"scheduled {now_dt.hour:02d}:00" + (f", last hour averaged {avg:.0f} ms" if avg is not None else "")
        ok, _ = self.reboot_box(wan, reason)
        return ok

    def _box_hour(self):
        """The hour of the scheduled modem reboot. 0 is midnight, not "unset" (it used to be read as 4)."""
        hour = self.settings.get("box_reboot_hour")
        try:
            return int(hour) % 24 if hour not in (None, "") else 4
        except (TypeError, ValueError):
            return 4

    def _box_must_wait(self, wan):
        """Why the scheduled modem reboot can't run this minute, or None. It takes the line down for minutes, so it
        waits while another reset is going on and while no other line is up to carry the traffic."""
        with self.lock:
            if self.busy:
                return f"{self._wan(self.busy['wan']).label} is being reset"
            running = next((o for o in self.wans if o.bouncing), None)
            if running:
                return f"{running.label} is being bounced"
            others = [w for w in self.wans if w.key != wan and self._enabled(w.key)]
            if others and not any(w.healthy for w in others):
                return "no other line is up (" + ", ".join(f"{w.label} is {w.state}" for w in others) + ")"
        return None

    def manual_cycle(self, key):
        with self.lock:
            w, err = self._manual_guard(key)
            if err:
                return False, err
            if not self.gw_mac:
                return False, "gateway not read yet - try again in a moment"
            no_poe = self.poe_problem(w)
            if no_poe:
                return False, f"Not sent: {no_poe}"
            now = self.clock()
            self._reserve(w, "power cycle", now)
        return self._cycle(w, "requested from the web page", now, manual=True)

    def manual_bounce(self, key, reason="requested from the web page"):
        """A user's bounce: always allowed, whatever the one-WAN-at-a-time slot holds (v3.12). Refused only when
        the very same port is being bounced or power-cycled at this moment, or a safety check fails."""
        with self.lock:
            try:
                w = self._wan(key)
            except StopIteration:
                return False, "unknown WAN"
            if not w.seen:
                return False, f"{w.label} hasn't been read from the gateway yet - try again in a moment"
            if w.problems:
                return False, "Refused, safety check failed: " + "; ".join(w.problems)
            if not (self.bouncer and self.bounce_access["ok"]):
                return False, "port-bounce access isn't working - see the status card"
            if not w.ifname:
                return False, f"{w.label}'s gateway interface isn't known yet"
            for o in self.wans:
                if self._same_port(o, w) and o.bouncing:
                    return False, f"port {w.port} ({w.label}) is already being bounced right now - wait for it"
            if self.busy and self.busy.get("pending") and self._same_port(self._wan(self.busy["wan"]), w):
                return False, (f"a {self.busy['what']} of port {w.port} ({w.label}) is running right now - "
                               f"wait for it")
            now = self.clock()
            w.bouncing = True
            slot = None
            if not (self.busy and self.busy.get("pending")):      # nothing running: take the slot as usual
                prev = self.busy
                self._reserve(w, "bounce", now)
                self.busy["prev"] = prev
                slot = self.busy
            if prev_note := (self.busy and self.busy["wan"] != w.key and self.busy["what"]):
                self.events.add("info", w.key, f"Manual bounce of {w.label} goes ahead while "
                                               f"{self._wan(self.busy['wan']).label}'s {prev_note} runs")
        try:
            return self._bounce(w, reason, now, manual=True, slot=slot)
        finally:
            with self.lock:
                w.bouncing = False

    def snapshot(self):
        with self.lock:
            now = self.clock()
            busy = None
            if self.busy:
                bw = self._wan(self.busy["wan"])
                busy = {k: v for k, v in self.busy.items() if k != "prev"}
                busy.update(label=bw.label, port=bw.port, left=max(0, int(self.busy["until"] - now)),
                            others=[w.label for w in self.wans
                                    if self._enabled(w.key) and not self._same_port(w, bw)])
            # pages list the WANs by number (WAN 1, WAN 2); self.wans stays in reset-priority order
            return {"wans": [dict(w.as_dict(now), enabled=self._enabled(w.key))
                             for w in sorted(self.wans, key=lambda w: w.key)], "busy": busy,
                    "first_label": self.wans[0].label if self.wans else "",
                    "last_check": self.last_check, "last_error": self.last_error, "now": now,
                    "settings_problem": getattr(self.settings, "problem", None),
                    "settings": dict(self.settings.data), "cfg": self.cfg, "gw_version": self.gw_version,
                    "bounce": dict(self.bounce_access, configured=bool(self.bouncer and self.bouncer.configured())),
                    "vpn": dict(self.vpn.as_dict(now), label=self.vpn_label, iface=self.settings.get("vpn_iface"),
                                watched=bool(self.probe_dir and self.settings.get("vpn_check")),
                                configured=bool(self.probe_dir and self.settings.get("vpn_iface"))),
                    "capture_keys": [w.key for w in self.wans if self.capture and self.capture.has(w.key)],
                    "box_reboot": self._box_reboot_status(now)}

    def _box_reboot_status(self, now):
        """What the scheduled modem reboot is watching, for the dashboard (call with the lock held)."""
        if not self.settings.get("box_reboot"):
            return {"on": False}
        wan = self.settings.get("box_reboot_wan") or "wan2"
        try:
            label = self._wan(wan).label
        except StopIteration:
            label = wan
        recent = None
        if self.probe_history is not None:
            _n, recent, _loss = self.probe_history.recent(wan, now - 3600)
        return {"on": True, "wan": wan, "label": label, "hour": self._box_hour(),
                "threshold": int(self.settings.get("box_reboot_latency_ms") or 0), "recent_ms": recent,
                "last": self.settings.get("box_reboot_last"), "wan_enabled": self._enabled(wan),
                "automation": bool(self.settings.get("enabled")),
                "can": bool(self.capture and self.capture.can_reboot(wan))}
