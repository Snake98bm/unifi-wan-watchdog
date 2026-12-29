"""Editable settings: defaults, limits and help text, saved in /data/settings.json and changed on the
Settings page. Environment variables with the same name in capitals (e.g. DOWN_MINUTES) only seed a
setting the first time, when settings.json doesn't have it yet. Secrets (API key, password, access
code) and addresses (UNIFI_URL, ATT_GATEWAY) stay in the environment; page URLs refer to an address
as {ATT_GATEWAY}.
"""
import os
import re
from urllib.parse import quote

WAN_KEYS = ("wan1", "wan2")
# RM520N-GL QManager read-only endpoints (GET, behind its login): the dashboard status (uptime, signal, CA,
# temperature), QManager's network-event log (band/cell changes, drops), its watchcat (ping watchdog, which
# reboots the modem when set up) and its own log. None of them sends anything to the modem.
QM = "https://{QUECTEL_GATEWAY}/cgi-bin/quecmanager/"
QUECTEL_PAGES = [QM + "at_cmd/fetch_data.sh", QM + "at_cmd/fetch_events.sh", QM + "monitoring/watchdog.sh",
                 QM + "system/logs.sh?lines=200"]
QUECTEL_AT_URL = QM + "at_cmd/send_command.sh"
# the RMIITools toolkit (SimpleAdmin) pages these replaced, for the settings migration in main.py
TOOLKIT_PAGES = ["https://{QUECTEL_GATEWAY}/cgi-bin/get_uptime", "https://{QUECTEL_GATEWAY}/cgi-bin/get_watchcat_status"]
# why it dropped: last disconnect reason, LTE/5G registration (+ reject cause), data session state and details
CAUSE_AT = ("AT+CEER", "AT+CEREG?", "AT+C5GREG?", "AT+CGACT?", "AT+CGCONTRDP")
TEMP_UNITS = {"F": "Fahrenheit (°F)", "C": "Celsius (°C)"}
SCHEDULES = {"hourly": "Hourly (on the hour)", "daily": "Daily (23:55)", "off": "Off"}

# key: (group, label, kind, default, min, max, help)
FIELDS = {
    "enabled": ("General", "Automation", "bool", True, None, None,
                "Off = only watch and log, never bounce or power-cycle on its own."),
    "dry_run": ("General", "Dry run", "bool", True, None, None,
                "On = the watchdog only logs what it would do on its own. The Bounce and Power-cycle "
                "buttons always really act."),
    "check_interval": ("General", "Check every (seconds)", "int", 30, 10, 300,
                       "How often the gateway is read."),
    "down_minutes": ("Reset rules", "Down for (minutes) before acting", "int", 5, 1, 120,
                     "A modem's own quick reboot takes about 1 minute, so keep this above 2."),
    "private_minutes": ("Reset rules", "Private IP for (minutes) before acting", "int", 5, 1, 120,
                        "A WAN with a private IP is re-checked this long before acting."),
    "recovery_minutes": ("Reset rules", "Recovery window after a power cycle (minutes)", "int", 10, 1, 60,
                         "No other WAN is touched until this one is healthy again or this time has passed."),
    "cooldown_minutes": ("Reset rules", "Cooldown between power cycles of one WAN (minutes)", "int", 30, 5, 1440, ""),
    "max_cycles_per_day": ("Reset rules", "Max power cycles per WAN per day", "int", 6, 0, 48,
                           "0 = never power-cycle automatically."),
    "first_wan": ("Reset rules", "If both need it, reset first", "wan", "wan2", None, None,
                  "Only one WAN is ever reset at a time."),
    "probe_check": ("Internet check", "Use the internet probes", "bool", True, None, None,
                    "On = a WAN whose probe (on a VLAN routed out of that WAN only) gets no reply twice in a row "
                    "counts as offline even when its link and IP look fine, and is reset after the same 'Down "
                    "for' time. Off = probes are only shown and logged."),
    "speedtest_enabled": ("Speed test", "Run scheduled speed tests", "bool", True, None, None,
                          "Each WAN in turn (managed or not), through its own internet probe container, against Cloudflare's speed test "
                          "(speed.cloudflare.com). The result is saved with the line at that moment: carriers and channel "
                          "widths for the cellular modem, sync rates for DSL (Speed tests page). Run now works even "
                          "when this is off."),
    "speedtest_times": ("Speed test", "Run at (HH:MM, local)", "times", "01:30, 04:30, 19:00", None, None,
                        "Comma-separated, 24-hour clock. A plain time tests every WAN; 19:00=wan1 tests only WAN 1 "
                        "(wan1, wan2 or vpn). Easier to change on the Speed tests page."),
    "speedtest_seconds": ("Speed test", "Seconds per direction", "int", 10, 5, 30,
                          "Download, then upload, this long each (plus 2 s of ramp-up not counted). Data used is about "
                          "speed x time: 10 s at 500 Mbps is about 0.6 GB."),
    "speedtest_vpn": ("Speed test", "Also test the VPN", "bool", False, None, None,
                      "Through the VPN probe, after the WANs. Needs 'Watch the VPN' on."),
    "vpn_check": ("VPN", "Watch the VPN", "bool", True, None, None,
                  "Needs the vpn-probe container (on a VLAN routed through the VPN only, kill switch on). On = the "
                  "VPN is reconnected when its probe gets no reply for the time below, or when a ban-check site "
                  "shows Cloudflare's 'banned your IP address' page. Off = only shown and logged."),
    "vpn_label": ("VPN", "VPN name", "text", "VPN", None, None, ""),
    "vpn_iface": ("VPN", "VPN tunnel interface on the gateway", "tun", "", None, None,
                  "The UniFi OpenVPN client's interface, e.g. tunovpnc1 (ip link on the gateway). It must also be "
                  "in VPN_IFACES when install-bounce.sh is run. Empty = never reconnect."),
    "vpn_ban_urls": ("VPN", "Ban-check sites", "weburls", "", None, None,
                     "One URL per line (at most 4), fetched through the VPN. Cloudflare's 'The owner of this website "
                     "has banned your IP address' page (error 1006) on any of them = reconnect for a new exit IP."),
    "vpn_ban_minutes": ("VPN", "Check the sites every (minutes)", "int", 60, 5, 1440,
                        "Hourly by default, so the sites aren't hammered. One extra check runs right after each "
                        "reconnect, to see whether the new exit IP is banned too."),
    "vpn_down_minutes": ("VPN", "No internet for (minutes) before reconnecting", "int", 2, 1, 60, ""),
    "vpn_cooldown_minutes": ("VPN", "Wait between reconnects (minutes)", "int", 5, 2, 1440, ""),
    "vpn_max_restarts_per_day": ("VPN", "Max reconnects per day", "int", 24, 0, 96,
                                 "0 = never reconnect automatically."),
    "bounce_wait_minutes": ("Port bounce", "Wait after a bounce before the power cycle (minutes)", "int", 3, 1, 30, ""),
    "signal_sample_minutes": ("Modem", "Read QManager's antenna history every (minutes)", "int", 25, 0, 29,
                              "QManager keeps about 30 minutes of per-antenna readings (one every 10-15 s) in RAM; "
                              "reading it this often keeps all of them for the Signal page (45 days). Each read also "
                              "saves its status (temperature, carriers). It's a read from RAM, not extra AT commands. "
                              "0 = off (only the hourly saved pages)."),
    "temp_unit": ("General", "Show temperatures in", "tempunit", "F", None, None,
                  "On every page and in new log lines. Readings are stored, and the limits under Modem set, in °C."),
    "modem_temp_warn": ("Modem", "Warn at (°C)", "int", 70, 40, 100,
                        "Modem temperature (the higher of QManager's reading and the CPU sensor) for a warning on "
                        "its card and in the log."),
    "modem_temp_alert": ("Modem", "Alert at (°C)", "int", 75, 40, 110,
                         "Logged as an error. Quectel's normal operating range ends near 75 °C."),
    "modem_hot_c": ("Modem", "Check for heat slow-down from (°C)", "int", 60, 30, 100,
                    "At or above this, fewer antennas or carriers than the modem's usual count when cooler (two "
                    "readings in a row) is logged as a possible slow-down from heat."),
    "poe_step_w": ("Modem", "Log a PoE draw change of at least (W)", "float", 0.5, 0, 20,
                   "The modem port's PoE watts over 5 minutes against the 30 minutes before. A fan starting or "
                   "stopping shows up as a step. 0 = don't log steps (the draw is still saved and charted)."),
    "modem_ssh": ("Modem", "Read the modem's own sensors over SSH", "bool", False, None, None,
                  "Case, board and amplifier temperatures and the supply rail, read with each saved set of modem "
                  "pages. Needs the watchdog's key on the modem, locked to a read-only command "
                  "(modem/install-sensors-key.sh)."),
    "capture_schedule": ("Modem logs", "Save modem logs", "schedule", "hourly", None, None,
                         "Pages are always saved before a power cycle as well."),
    "capture_keep_days": ("Modem logs", "Keep saved logs (days)", "int", 45, 1, 365, ""),
    "box_reboot": ("Modem reboot", "Auto-reboot the modem", "bool", False, None, None,
                   "On = once a day, in the hour below, reboot the whole AT&T/Arris modem (its Device -> Restart "
                   "page) when its internet-probe latency has been high. The BGW210's latency climbs with its own "
                   "uptime and only a full reboot clears it - a line/DSL reset does not. Needs the WAN's access "
                   "code, and the internet probe for the latency check. The modem is offline about 3 minutes; the "
                   "watchdog holds off its own bounce/power-cycle while it reboots."),
    "box_reboot_wan": ("Modem reboot", "Which WAN's modem", "wan", "wan2", None, None,
                       "The WAN whose modem is rebooted (the one behind the access-code login)."),
    "box_reboot_hour": ("Modem reboot", "Reboot during hour (0-23, local)", "int", 4, 0, 23,
                        "Checked once a day in this hour; pick a quiet time."),
    "box_reboot_latency_ms": ("Modem reboot", "Only if the last hour averaged at least (ms)", "int", 90, 0, 2000,
                              "Average internet-probe latency over the hour before. 0 = reboot every day regardless "
                              "of latency."),
    "dsl_drop_pct": ("DSL", "Flag a rate drop since the box's last reboot of more than (%)", "int", 10, 1, 90,
                     "Read from the AT&T/Arris box's saved Broadband Status page. Total sync (all pairs that are up, "
                     "added up) and each pair's max attainable are compared with the first save after the box's "
                     "latest reboot. Also flagged: a pair down while the other is up."),
    "dsl_min_down_kbps": ("DSL", "After a reboot, each pair's max attainable downstream at least (kbps)", "int", 60000,
                          0, 1000000, "Checked on the first save after each reboot. 0 = no minimum."),
    "dsl_min_up_kbps": ("DSL", "After a reboot, each pair's max attainable upstream at least (kbps)", "int", 10000,
                        0, 1000000, "0 = no minimum."),
    "dsl_error_factor": ("DSL", "Flag FEC/CRC errors above (x the 7-day average)", "int", 3, 2, 100,
                         "A pair's FEC or CRC errors in the last hour, against its hourly average over the last 7 days "
                         "of saves. At least 1000 FEC or 10 CRC errors an hour, so a near-zero average doesn't flag a "
                         "few."),
    "wan1_label": ("WANs", "WAN 1 name", "text", "Verizon", None, None, ""),
    "wan1_enabled": ("WANs", "WAN 1 enabled", "bool", True, None, None,
                     "Off = the watchdog still shows this WAN but never acts on it or alerts: no down timer, no "
                     "bounce or power cycle, no down/offline log entries. Use it for a WAN that is unplugged or "
                     "being worked on. The Bounce / Power-cycle buttons still work by hand."),
    "wan1_port": ("WANs", "WAN 1 gateway port", "int", 8, 1, 11, "Port number on the UniFi gateway (the WAN cable's port)."),
    "capture_wan1": ("WANs", "WAN 1 modem pages to save", "urls",
                     "\n".join("at:" + c for c in ('AT+QENG="servingcell"', "AT+QCAINFO", "AT+QTEMP", "AT+QNWINFO",
                                                   "AT+COPS?", "AT+CSQ", "AT+CFUN?", "AT+CPIN?", 'AT+QMAP="WWAN"',
                                                   "AT+QUIMSLOT?", "AT+QGMR") + CAUSE_AT)
                     + "\n" + "\n".join(QUECTEL_PAGES),
                     None, None, "One per line: a URL, or at:<AT command> (run through the AT URL below). "
                                 "QManager pages log in with QUECTEL_PASSWORD."),
    "at_url_wan1": ("WANs", "WAN 1 AT-command URL", "aturl", QUECTEL_AT_URL, None, None,
                    "RM520N-GL QManager: .../quecmanager/at_cmd/send_command.sh (the command is POSTed as JSON). "
                    "A URL with {AT} in it is fetched with {AT} replaced by the command instead (older web UIs)."),
    "wan2_label": ("WANs", "WAN 2 name", "text", "AT&T", None, None, ""),
    "wan2_enabled": ("WANs", "WAN 2 enabled", "bool", True, None, None,
                     "Off = the watchdog still shows this WAN but never acts on it or alerts: no down timer, no "
                     "bounce or power cycle, no down/offline log entries. Use it for a WAN that is unplugged or "
                     "being worked on. The Bounce / Power-cycle buttons still work by hand."),
    "wan2_port": ("WANs", "WAN 2 gateway port", "int", 1, 1, 11, "Port number on the UniFi gateway (the WAN cable's port)."),
    "capture_wan2": ("WANs", "WAN 2 modem pages to save", "urls",
                     "\n".join("http://{ATT_GATEWAY}/cgi-bin/" + p + ".ha" for p in
                               ("home", "broadbandstatistics", "sysinfo", "logs", "syslog", "events")),
                     None, None, "One per line. {ATT_GATEWAY} is filled in from the ATT_GATEWAY variable "
                                 "(any {NAME_GATEWAY} variable works). Syslog and Events need ATT_ACCESS_CODE."),
    "at_url_wan2": ("WANs", "WAN 2 AT-command URL", "aturl", "", None, None, "Empty = no at: lines for this WAN."),
}
GATEWAY_DEFAULTS = {"ATT_GATEWAY": "192.168.1.254", "QUECTEL_GATEWAY": "192.168.225.1"}
PLACEHOLDER_RE = re.compile(r"\{([A-Z0-9_]+_GATEWAY)\}")


def gateway_value(name):
    """A *_GATEWAY variable as a bare host[:port]: 'https://192.168.225.1/' -> '192.168.225.1'."""
    v = (os.environ.get(name) or GATEWAY_DEFAULTS.get(name) or "").strip()
    return re.sub(r"^[a-z]+://", "", v, flags=re.I).rstrip("/")


def expand(url):
    """Fill {NAME_GATEWAY} placeholders from the environment (only *_GATEWAY names, so no secret can leak
    into a URL). Unknown names are left as they are, which makes the fetch fail visibly in the log."""
    return PLACEHOLDER_RE.sub(lambda m: gateway_value(m.group(1)) or m.group(0), url)
GROUPS = ["General", "Reset rules", "Internet check", "Speed test", "Port bounce", "VPN", "Modem", "Modem logs", "Modem reboot",
          "DSL", "WANs"]
WEB_URL_RE = re.compile(r"^https?://[^\s/]+(/\S*)?$")
MAX_BAN_URLS = 4


def show_temp(celsius, unit):
    """A stored °C reading as the number to show, in the chosen unit."""
    return celsius * 9 / 5 + 32 if unit == "F" else celsius


def _from_env(key, kind):
    if key in ("enabled", "dry_run"):
        name = "AUTOMATION" if key == "enabled" else "DRY_RUN"
    else:
        name = key.upper()
    raw = os.environ.get(name)
    if raw is None:
        return None
    if kind == "bool":
        return raw.strip().lower() in ("1", "true", "yes", "on")
    if kind in ("urls", "weburls"):
        return "\n".join(u.strip() for u in raw.split(",") if u.strip())
    return raw


def initial_values():
    """Defaults, overridden by the old environment variables (used only when settings.json lacks a key)."""
    values = {}
    old_wans = os.environ.get("WANS")            # "wan2:AT&T:1,wan1:Verizon:8" (order = priority)
    if old_wans:
        items = [i.split(":") for i in old_wans.split(",")]
        for key, label, port in (tuple(p.strip() for p in i) for i in items if len(i) == 3):
            if key in WAN_KEYS:
                values[f"{key}_label"], values[f"{key}_port"] = label, port
        if items and items[0][0].strip() in WAN_KEYS:
            values["first_wan"] = items[0][0].strip()
    for key, (_, _, kind, default, *_rest) in FIELDS.items():
        env = _from_env(key, kind)
        values.setdefault(key, env if env is not None else default)
    ok, _ = validate({k: v for k, v in values.items()}, partial=False)
    return {**{k: f[3] for k, f in FIELDS.items()}, **ok}


def validate(form, partial=True):
    """form: dict of raw values (strings or already-typed). Returns (clean values, errors)."""
    clean, errors = {}, []
    for key, (_, label, kind, default, lo, hi, _) in FIELDS.items():
        if key not in form:
            if kind == "bool" and not partial:
                clean[key] = False
            continue
        raw = form[key]
        if kind == "bool":
            clean[key] = raw if isinstance(raw, bool) else str(raw).lower() in ("on", "1", "true", "yes")
        elif kind == "int":
            try:
                v = int(str(raw).strip())
            except ValueError:
                errors.append(f"{label}: not a whole number")
                continue
            if (lo is not None and v < lo) or (hi is not None and v > hi):
                errors.append(f"{label}: must be {lo} to {hi}")
                continue
            clean[key] = v
        elif kind == "float":
            try:
                v = round(float(str(raw).strip()), 2)
            except ValueError:
                errors.append(f"{label}: not a number")
                continue
            if (lo is not None and v < lo) or (hi is not None and v > hi):
                errors.append(f"{label}: must be {lo} to {hi}")
                continue
            clean[key] = v
        elif kind == "wan":
            if raw not in WAN_KEYS:
                errors.append(f"{label}: unknown WAN")
                continue
            clean[key] = raw
        elif kind == "tempunit":
            if raw not in TEMP_UNITS:
                errors.append(f"{label}: must be F or C")
                continue
            clean[key] = raw
        elif kind == "schedule":
            if raw not in SCHEDULES:
                errors.append(f"{label}: unknown schedule")
                continue
            clean[key] = raw
        elif kind == "text":
            v = str(raw).strip()[:40]
            if not v:
                errors.append(f"{label}: can't be empty")
                continue
            clean[key] = v
        elif kind == "urls":
            items = [u.strip() for u in str(raw).replace("\r", "").split("\n") if u.strip()]
            bad = [u for u in items if not (re.match(r"^at:\s*AT[A-Z0-9+&%$#^*=?\",._-]*$", u, re.I) or (
                re.match(r"^https?://[^\s/]+(/\S*)?$", u) and not re.search(r"\{(?![A-Z0-9_]+_GATEWAY\})", u)))]
            if bad:
                errors.append(f"{label}: not a URL or at:AT command: {bad[0]}")
                continue
            clean[key] = "\n".join(items)
        elif kind == "weburls":
            items = [u.strip() for u in str(raw).replace("\r", "").split("\n") if u.strip()]
            bad = [u for u in items if not WEB_URL_RE.match(u)]
            if bad:
                errors.append(f"{label}: not a http(s) URL: {bad[0]}")
                continue
            if len(items) > MAX_BAN_URLS:
                errors.append(f"{label}: at most {MAX_BAN_URLS}")
                continue
            clean[key] = "\n".join(items)
        elif kind == "times":
            items = [t for t in re.split(r"[\s,;]+", str(raw).strip()) if t]
            bad = [t for t in items if not re.fullmatch(r"([01]?\d|2[0-3]):[0-5]\d(=(wan1|wan2|vpn))?", t)]
            if bad:
                errors.append(f"{label}: not a time (HH:MM, or HH:MM=wan1): {bad[0]}")
                continue
            if len(items) > 24:
                errors.append(f"{label}: at most 24 times")
                continue
            times = {f"{int(t.split(':')[0]):02d}:{t.split(':')[1]}" for t in items}
            # a plain time already covers every WAN (the VPN has its own switch, so it keeps its entry)
            clean[key] = ", ".join(sorted(t for t in times if "=wan" not in t or t[:5] not in times))
        elif kind == "tun":
            v = str(raw).strip()
            if v and not re.fullmatch(r"tun[a-z0-9]{1,12}", v):
                errors.append(f"{label}: must look like tunovpnc1 (or be empty)")
                continue
            clean[key] = v
        elif kind == "aturl":
            v = str(raw).strip()
            if v and not (re.match(r"^https?://[^\s/]+(/\S*)?$", v)
                          and not re.search(r"\{(?!AT\}|[A-Z0-9_]+_GATEWAY\})", v)):
                errors.append(f"{label}: must be a URL (QManager's send_command.sh, or one containing {{AT}})")
                continue
            clean[key] = v
    return clean, errors


def wans_of(values):
    """[(key, label, port)] in reset order (first_wan first)."""
    first = values.get("first_wan", "wan2")
    order = [first] + [k for k in WAN_KEYS if k != first]
    return [(k, values[f"{k}_label"], int(values[f"{k}_port"])) for k in order]


def monitor_cfg(values):
    keys = ("check_interval", "down_minutes", "private_minutes", "recovery_minutes", "cooldown_minutes",
            "max_cycles_per_day", "bounce_wait_minutes", "capture_keep_days")
    return {**{k: int(values[k]) for k in keys}, "wans": wans_of(values)}


def ban_urls(values):
    return [u for u in str(values.get("vpn_ban_urls") or "").split("\n") if u.strip()][:MAX_BAN_URLS]


def capture_urls(values):
    """What to save per WAN: [{"url", "name", "at", "post"}] with {NAME_GATEWAY} filled in. "at" is the AT
    command for at: lines, else None. An AT URL with {AT} gets the command in the URL (GET); one without it
    (QManager's send_command.sh) is POSTed {"command": ...} as JSON ("post")."""
    out = {}
    for k in WAN_KEYS:
        items, at_url = [], str(values.get(f"at_url_{k}") or "")
        for line in str(values.get(f"capture_{k}", "")).split("\n"):
            line = line.strip()
            if not line:
                continue
            if line.lower().startswith("at:"):
                cmd = line[3:].strip()
                if at_url:
                    get = "{AT}" in at_url
                    items.append({"url": expand(at_url).replace("{AT}", quote(cmd, safe="")),
                                  "name": re.sub(r"[^A-Za-z0-9]+", "_", cmd).strip("_"), "at": cmd,
                                  "post": None if get else {"command": cmd}})
            else:
                items.append({"url": expand(line), "name": None, "at": None, "post": None})
        out[k] = items
    return out
