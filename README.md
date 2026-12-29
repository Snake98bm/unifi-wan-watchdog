# UniFi WAN Watchdog

A small Docker web app that watches the WAN connections of a UniFi gateway (built on a UDM SE) and fixes a stuck
WAN on its own: it **bounces the WAN port** first and, if that doesn't help, **PoE power-cycles** the port the
modem is powered from. Before resetting anything it saves the modem's status pages, so you can see afterwards
why the line went down.

## What it does

- **Watches both WANs** through the UniFi API (API key) every 30 s.
- **Real internet check per WAN:** a small probe container on a VLAN that the gateway routes out of that WAN
  only pings 1.1.1.1 / 8.8.8.8 and asks Cloudflare which public IP it left from. A WAN whose link and IP look
  fine but whose probe gets no reply is **offline**. Results are ignored when the probe's traffic left through
  the other WAN, when they're stale, or when every probe fails at once. A probe that fails alone is not believed
  either while the gateway's own internet monitors reach the internet through that WAN without a miss, or when
  the probe can no longer reach its own gateway: both point at the probe's VLAN, not the line, so a working line
  is not reset. Loss and latency are kept per hour
  (Internet page). It also catches bad UniFi data: if UniFi reports a WAN down while its probe is getting out
  through that WAN's own public IP (e.g. the Network app restarting), no down timer starts.
- **Down, offline, or stuck on a private IP for 5 min** (a modem that lost IP passthrough; a carrier-grade NAT
  address 100.64.x.x from the carrier is not counted, a reset can't change it) → reset:
  1. bounce the gateway port (link down 5 s, modem stays powered), verified on the gateway;
  2. still bad after 3 min → PoE power-cycle the port.
- **VPN watch (optional):** a third probe on a VLAN that the gateway routes through a UniFi OpenVPN client only.
  When it gets no reply for 2 min, or when a ban-check site (Settings page, checked hourly) shows Cloudflare's
  "The owner of this website has banned your IP address" page (error 1006), the watchdog reconnects the OpenVPN
  client over the restricted SSH key. The reconnect looks the VPN server's name up again, which usually gives a
  new exit IP; the sites are checked again right after. It waits while a WAN is being reset or the primary WAN
  is unhealthy, has its own cooldown and daily limit, and logs an error (no reconnect) if the probe's traffic
  ever leaves through a WAN directly (broken kill switch).
- **Never resets both WANs at once on its own**; if both need it, the WAN you choose goes first. The Bounce
  button (or `POST /bounce/<wan>` with a full API token) is always allowed: it is only refused while that same
  port is being bounced or power-cycled at that moment, and it counts as the latest reset, so the automation
  waits after it. Everything is keyed by the WAN id (wan1 / wan2), so renaming a WAN (e.g. WAN 1 when its SIM
  switches from Verizon to T-Mobile) keeps its counters and history and never makes it "another WAN".
- **Safety checks before every reset:** the port must belong to that WAN in UniFi, match the WAN's interface,
  and the modem on it must match the fingerprint learned while it was healthy (PoE class and MAC vendor), so
  swapped cables are caught instead of power-cycling the wrong device.
- **Cooldown and daily limit** per WAN, **dry run** for the automation (the buttons always really act).
- **Modem logs:** saves modem pages before each power cycle, ~30 s after a WAN goes down, and hourly or daily:
  - **AT&T** gateways (BGW/NVG, `192.168.1.254`): status, broadband stats, logs; Syslog and Events with the
    device access code.
  - **Quectel RM520N-GL** with the [QManager](https://github.com/dr-dolomite/QManager-RM520N) web UI
    (`QUECTEL_PASSWORD`): AT commands (signal, cell, carrier aggregation, temperatures, registration and reject
    causes, data session, IP passthrough), QManager's status (uptime), network events, watchcat state and its
    own log. Read-only: the watchdog logs in, reads, and logs out; a refused password isn't retried, so
    QManager's login lockout never kicks in. (Older web UIs that take the AT command in the URL still work:
    put `{AT}` in the AT-command URL.)
  - the gateway's own syslog lines for that WAN port.

  **Bonded DSL checks** (AT&T, from the saved Broadband Status and System Information pages), shown on the WAN's
  dashboard card and logged once when they start and when they clear: a pair down while the other carries the
  line; total sync or a pair's max attainable down more than 10% since the box's last reboot; a pair whose max
  attainable after a reboot is under 60/10 Mbps; FEC or CRC errors in the last hour well above the pair's 7-day
  average. The limits are on the Settings page (DSL).

  Shown in the modem's own table style, by date, or merged over the last 30 days.
- **Modem health (QManager modem):** a **Signal & health** page in QManager's style: LTE and 5G cards with the 4
  antenna ports each (RSRP / RSRQ / SINR with coloured bars; "no signal" values such as -140 / -20 show as "—",
  never "Poor"), and charts over 6 h to 45 days of the best antenna per technology, temperatures (QManager, CPU,
  ambient, amplifiers), PoE watts / volts / mA, supply voltage, carriers and antennas reporting.
  - **Antenna history:** every 25 min (setting) the watchdog reads QManager's last ~30 min of per-antenna readings
    (`fetch_signal_history.sh`, from its RAM, no extra AT commands), so about one reading every 10-15 s is kept
    45 days in `modem.db`. Numbers from the saves already on disk are read at start, so the charts reach back
    right away.
  - **Temperatures** show in °F, or °C (Settings, General); they are stored, and the limits set, in °C.
  - **Heat:** a warning (70 °C) and an alert (75 °C) on the modem's card and in the log; and, at 60 °C or more,
    "may be slowing down from heat" when fewer antennas or carriers report than the modem's usual count when cool.
  - **PoE draw** of the modem's port every check: charted, and a step of 0.5 W or more for 5 minutes is logged
    (a fan starting or stopping shows up there), as is the port no longer supplying PoE.
  - **No PoE, no power cycle:** when the modem's port isn't supplying PoE (unplugged, running on its own 12 V
    supply, or PoE dropped), the power cycle is skipped with a clear warning instead of failing at the gateway.
  - **The modem's own sensors (optional):** case, board and amplifier temperatures and its supply rail, read over
    SSH with each save, see below.
- **Speed tests (scheduled):** at 01:30, 04:30 and 19:00 by default, each WAN in turn
  (also one the watchdog doesn't manage)
  runs a speed test **in its own probe container**, so it really goes out through that WAN: Cloudflare's speed
  test (`speed.cloudflare.com`, looked up over DNS-over-HTTPS at 1.1.1.1), idle ping, then 10 s download and 10 s
  upload over 6 connections (the first 2 s left out), with ping under load. While the download runs the watchdog
  notes the line: for the QManager modem the network type, the carriers with their **channel widths** (e.g.
  `B66: 20 MHz + N77: 100 MHz`), total MHz, signal and temperature; for the AT&T box the latest DSL sync rates.
  Cellular rows also keep the **provider** (QManager's carrier, e.g. T-Mobile, and SIM slot), shown on the page.
  The **Speed tests** page graphs download, upload and latency per WAN over the chosen period, lists every result
  (Mbps per MHz, or % of DSL sync) and averages them **per carrier
  setup**, so speed can be matched to channel width. Results are kept a year in `speed.db`. A WAN that is down,
  being reset, or whose probe isn't answering is skipped (and listed as skipped); the probe's normal results during
  a test are left out of the latency history. "Run now" on the page tests all WANs or one. Data used is about
  speed x time (10 s at 500 Mbps is about 0.6 GB each way). Optionally the VPN too.
  The page's **Schedule** card adds and removes daily tests, each for every WAN or just one, and turns the schedule
  on or off.
- **Web UI** with a password: status, confirmation pop-ups, event log, settings (saved in `/data`, applied
  live), diagnostics. Light and dark themes follow the browser.

## Setup

1. **UniFi API key:** UniFi Network → Settings → Control Plane → Integrations → Create API Key
   (on the gateway itself, not unifi.ui.com).
2. **Build the image** on the Docker host:
   ```sh
   docker build -t local/wan-watchdog:3.19 .
   ```
3. **Data folder and SSH key** for the port bounce:
   ```sh
   mkdir -p /docker/wan-watchdog/ssh && chmod 700 /docker/wan-watchdog /docker/wan-watchdog/ssh
   ssh-keygen -t ed25519 -N "" -C wan-watchdog -f /docker/wan-watchdog/ssh/id_ed25519
   chown -R 1000:1000 /docker/wan-watchdog
   ```
4. **Install the bounce access on the gateway.** It allows only check / bounce / wanlog for your WAN interfaces
   (and vpnrestart for the VPN tunnels in `VPN_IFACES`, if any), locked with `command=` in `authorized_keys`:
   ```sh
   ssh root@<gateway> "WATCHDOG_PUBKEY='$(cat /docker/wan-watchdog/ssh/id_ed25519.pub)' WAN_IFACES='eth8 eth9' VPN_IFACES='' sh" < gateway/install-bounce.sh
   ```
5. **`.env`:** copy `.env.example` to `.env` and fill it in. `.env` is in `.gitignore`; never commit it.
6. **Start:** `docker compose up -d`, then open `http://<WATCHDOG_IP>:8080`. It starts in **dry run**.
7. **Internet probes (optional):** in UniFi, create one VLAN per WAN with DHCP on, and a policy-based route
   sending that VLAN's internet traffic out of that WAN only, **kill switch on**. Give the Docker host a VLAN
   interface for each (no IP needed), and set `WAN1_PROBE_PARENT` / `WAN2_PROBE_PARENT` in `.env`. The
   `wan1-probe` / `wan2-probe` containers get a DHCP address there, listen on nothing, and write
   `probes/<wan>.json` into the data folder. Without them, leave the two services out of the compose file.
   **VPN probe:** the same for a VLAN whose policy-based route goes through your UniFi VPN client (kill switch
   on): set `VPN_PROBE_PARENT`, then on the Settings page the VPN's tunnel interface (`ip link` on the gateway,
   e.g. `tunovpnc1`) and the ban-check sites. To let the watchdog reconnect it, run install-bounce.sh with
   `VPN_IFACES='tunovpnc1'` as well. Without a VPN, leave `vpn-probe` out.
8. **Modems behind the gateway:** the watchdog has to reach the modem's own address (e.g. `192.168.1.254`)
   through the right WAN. Add a UniFi policy-based route for that address via that WAN, with the watchdog's
   network as a source.

9. **Modem sensors over SSH (optional, QManager modem):** lets the watchdog read the modem's own sensors. It adds
   the watchdog's key to the modem's root `authorized_keys`, locked to one read-only command (prints the sensor
   files; no shell, no pty, no forwarding), and shows what the watchdog will read:
   ```sh
   ssh root@<modem> "WATCHDOG_PUBKEY='$(cat /docker/wan-watchdog/ssh/id_ed25519.pub)' sh" < modem/install-sensors-key.sh
   ```
   Then turn on "Read the modem's own sensors over SSH" (Settings, Modem). Undo with `sh -s remove`.

## API

Scripts and tools can use the watchdog with an **API token** instead of the admin password, sent as
`Authorization: Bearer <token>`. Make one on the Settings page (API tokens), or from the Docker host:

```sh
docker exec wan-watchdog python apitokens.py create --name mytool --scope full   # prints the token once
docker exec wan-watchdog python apitokens.py list
docker exec wan-watchdog python apitokens.py revoke <id>
```

- **full** tokens can call every page and action the admin can (POSTs need no CSRF field with a token).
  **limited** tokens get the read-only pages and JSON, plus starting a speed test or saving the modem pages.
- Only a SHA-256 hash of each token is stored (`/data/api_tokens.json`); the token is shown once and never logged.
  Every call is logged with the token's name (changes in the event log, reads in the container log). Ten bad
  tokens from one address lock it out for 15 minutes.
- API callers get one speed test per WAN every 5 minutes and one modem-page save per WAN a minute.
- JSON endpoints: `GET /api/status`, `/api/speed?days=&wan=`, `/api/captures?wan=&date=&limit=`,
  `/api/captures/<name>`, `/api/events?limit=&wan=&level=`, `/api/whoami`, `/api/modem/<wan>/signal|series|stamp`;
  `POST /speed/run` (`{"wan": "wan1"}` or nothing for all), `POST /capture/<wan>`, and with a full token
  `POST /speed/schedule` (`{"action": "add", "time": "19:00", "wan": "wan1"}`, or `remove` with `"entry": "19:00=wan1"`).

```sh
curl -H "Authorization: Bearer $TOKEN" http://<watchdog>:8080/api/status
curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"wan":"wan1"}' http://<watchdog>:8080/speed/run
```

## The gateway's certificate

The gateway's certificate is self-signed, so it can't be checked against an authority. The watchdog pins it
instead: the first time it talks to the gateway it remembers the certificate's SHA-256 fingerprint in
`unifi-cert.sha256` in the data folder (an event-log line says so), and from then on the API key is only sent to
a gateway that shows that same certificate. If the gateway shows another one, nothing is sent and the event log
says "the gateway shows a DIFFERENT certificate". After renewing the gateway's certificate on purpose, delete
`unifi-cert.sha256` and restart the watchdog.

- `UNIFI_CERT_SHA256`: set the fingerprint by hand instead of remembering the first one seen.
- `UNIFI_CERT_PIN=off`: no pinning (as before 3.13).
- `UNIFI_VERIFY_SSL=true`: for a gateway with a real certificate; checks it the normal way, no pinning.

## The modem's password and SSH host key

A password QManager refused is not sent again, also not after a restart, because QManager locks sign-ins after a few
wrong ones. Changing `QUECTEL_PASSWORD` sends the new one. If you changed the modem's password to match instead, press
**Try the sign-in again** on the Signal & health page.

The modem's SSH host key is remembered in `ssh/known_hosts_modem` in the data folder. After a new modem or a firmware
update that changed it, press **Forget modem host key** on the same page.

## Health

`GET /healthz` answers `ok` while the watch loop is going round, also when the gateway can't be read (the
dashboard and event log say what is wrong; restarting the container would not help). It answers 503 when the
loop has stopped or is stuck. If the event log's database can't be written (disk full), events still go to the
container log and the watchdog keeps working.

## Tests

```sh
docker run --rm -v "$PWD:/w:ro" -w /w --entrypoint python local/wan-watchdog:3.19 tests/test_monitor.py
```
(also `test_modem`, `test_probe`, `test_speedtest`, `test_vpn`, `test_config`, `test_capture`, `test_pages`, `test_atparse`,
`test_dsl`, `test_unifi`, `test_bounce`, `test_main`, `test_api`, `test_review_313`, `test_v319`), or all at once with
`python -m pytest tests`.

## Notes

- A PoE power cycle only restarts a modem that is powered from that gateway port (PoE or a PoE splitter).
- UDM SE switch ports don't support `ethtool -r`, so the bounce is a 5 s link down/up.
- Use at your own risk: it power-cycles network equipment.

## License

[MIT](LICENSE)
