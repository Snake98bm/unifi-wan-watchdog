"""Small UniFi Network client using an API key (X-API-KEY header).

Status comes from the classic endpoint stat/device (the gateway's wan1/wan2 blocks and its
port_table). Power cycles use the official Integration API, falling back to the classic
devmgr command if that fails.
"""
import hashlib
import ipaddress
import os
import socket
import ssl
from urllib.parse import urlsplit

import requests
import urllib3
from requests.adapters import HTTPAdapter

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# "Private" here means: the modem handed out its own LAN address instead of passing the public one through.
# The carriers' shared range 100.64.0.0/10 is NOT in the list: a SIM behind carrier-grade NAT gets such an address
# from the carrier while everything works, and power-cycling the modem can't change it.
PRIVATE_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",  # RFC 1918
    "169.254.0.0/16",                                  # link-local (no DHCP answer)
)]
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


def is_cgnat(ip):
    try:
        return ipaddress.ip_address(ip) in CGNAT_NET
    except ValueError:
        return False


def is_private(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in PRIVATE_NETS)


class UniFiError(Exception):
    def __init__(self, message, status=None, sent=True):
        super().__init__(message)
        self.sent = sent           # False = the request certainly never reached the gateway
        self.status = status       # HTTP status if the gateway answered, None for timeouts / connection errors


class CertChanged(UniFiError):
    """The gateway shows another certificate than the remembered one: nothing is sent to it."""

    def __init__(self, message):
        super().__init__(message, sent=False)


class MaybeDone(UniFiError):
    """The gateway may have carried the request out, only its answer is missing or an error."""


def normalize_fingerprint(text):
    """A SHA-256 fingerprint as 64 lowercase hex digits ("AA:BB:..." and spaces are accepted), or None."""
    fp = "".join(c for c in str(text or "").lower() if c in "0123456789abcdef")
    return fp if len(fp) == 64 else None


def fetch_fingerprint(url, timeout=10):
    """SHA-256 of the certificate the server at `url` shows right now. Nothing is sent but the TLS handshake."""
    parts = urlsplit(url)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((parts.hostname, parts.port or 443), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=parts.hostname) as tls:
            return hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()


class _PinnedAdapter(HTTPAdapter):
    """Every connection must show the certificate with this SHA-256 fingerprint, or the handshake fails - before
    the request, and with it the API key, is sent."""

    def __init__(self, fingerprint, **kwargs):
        self._fingerprint = fingerprint
        super().__init__(**kwargs)

    def init_poolmanager(self, *args, **kwargs):
        kwargs["assert_fingerprint"] = self._fingerprint
        kwargs["assert_hostname"] = False
        super().init_poolmanager(*args, **kwargs)


class UniFi:
    """verify=True checks the gateway's certificate against the system's authorities (a gateway with a real
    certificate). Otherwise, with `pin_file` or `pin` given, the gateway's self-signed certificate is pinned:
    remembered the first time it is seen (in pin_file) or set by hand (pin), and from then on the API key is only
    ever sent to a gateway that shows that same certificate. With neither, nothing is checked (tests)."""

    def __init__(self, url, api_key, site="default", verify=False, timeout=10, pin=None, pin_file=None,
                 fetch=fetch_fingerprint):
        self.url = url.rstrip("/")
        self.site = site
        self.timeout = timeout
        self.session = requests.Session()
        self.session.verify = verify
        self.session.headers.update({"X-API-KEY": api_key, "Accept": "application/json"})
        self._site_id = None
        self._device_ids = {}
        self._pin_file, self._fetch = pin_file, fetch
        self.pin = normalize_fingerprint(pin)
        self.pin_source = "set by hand (UNIFI_CERT_SHA256)" if self.pin else None
        self.pin_note = None              # one line for the event log when a certificate was just remembered
        self._pinning = not verify and bool(pin or pin_file)
        if pin and not self.pin:
            raise ValueError("UNIFI_CERT_SHA256 is not a SHA-256 fingerprint (64 hex digits)")
        if self._pinning and not self.pin and pin_file and os.path.exists(pin_file):
            with open(pin_file) as f:
                self.pin = normalize_fingerprint(f.read())
            if not self.pin:
                raise ValueError(f"{pin_file} does not hold a SHA-256 fingerprint; delete it to remember the "
                                 f"gateway's certificate anew")
            self.pin_source = f"remembered in {os.path.basename(pin_file)}"
        if self.pin:
            self.session.mount("https://", _PinnedAdapter(self.pin))

    def _ensure_pin(self):
        """First contact: remember the certificate the gateway shows (trust on first use), before any request."""
        if not self._pinning or self.pin:
            return
        try:
            seen = normalize_fingerprint(self._fetch(self.url, self.timeout))
        except (OSError, ssl.SSLError) as e:
            raise UniFiError(f"can't read the gateway's certificate: {e.__class__.__name__}: {e}") from e
        if not seen:
            raise UniFiError("can't read the gateway's certificate")
        self.pin = seen
        self.pin_note = (f"Remembered the gateway's certificate (SHA-256 {seen[:16]}...). From now on the API key is "
                         f"only sent to a gateway that shows this certificate")
        try:
            tmp = self._pin_file + ".tmp"
            with open(tmp, "w") as f:
                f.write(seen + "\n")
            os.replace(tmp, self._pin_file)
            self.pin_source = f"remembered in {os.path.basename(self._pin_file)}"
        except OSError as e:
            # Still pinned for as long as this process runs; the next start remembers whatever it sees then.
            self.pin_source = "remembered until the next restart"
            self.pin_note += f" (it could not be saved: {e.__class__.__name__}: {e}; it holds until the next restart)"
        self.session.mount("https://", _PinnedAdapter(seen))

    def _request(self, method, path, **kwargs):
        self._ensure_pin()
        try:
            r = self.session.request(method, self.url + path, timeout=self.timeout, **kwargs)
        except requests.exceptions.SSLError as e:
            if self.pin and "ingerprint" in str(e):
                where = self._pin_file or "UNIFI_CERT_SHA256"
                raise CertChanged(
                    f"the gateway shows a DIFFERENT certificate than the one remembered ({self.pin[:16]}...). Nothing "
                    f"was sent to it. If the gateway's certificate was renewed on purpose, delete {where} (or set "
                    f"the new fingerprint) and restart the watchdog; if not, something else is answering at "
                    f"{self.url}") from e
            raise UniFiError(f"{method} {path}: {e.__class__.__name__}: {e}", sent=False) from e
        except requests.RequestException as e:
            # no connection was made at all: the gateway certainly didn't act
            sent = not (isinstance(e, requests.exceptions.ConnectTimeout) or "NewConnectionError" in repr(e))
            raise UniFiError(f"{method} {path}: {e.__class__.__name__}: {e}", sent=sent) from e
        if r.status_code >= 400:
            raise UniFiError(f"{method} {path} -> HTTP {r.status_code}: {r.text[:200]}", status=r.status_code)
        try:
            return r.json() if r.content else {}
        except ValueError as e:
            raise UniFiError(f"{method} {path}: response is not JSON") from e

    # ---- status (classic API) ----
    def gateway(self):
        data = self._request("GET", f"/proxy/network/api/s/{self.site}/stat/device").get("data", [])
        for dev in data:
            if dev.get("type") in ("udm", "ugw", "uxg"):
                return dev
        raise UniFiError("no gateway found in stat/device")

    def wans(self):
        """What UniFi has for each WAN: {"wan1": {"name", "port", "ifname"}, "wan2": {...}}.
        Names come from the WAN networks (WAN -> wan1, WAN2 -> wan2), ports from the gateway."""
        gw = self.gateway()
        nets = self._request("GET", f"/proxy/network/api/s/{self.site}/rest/networkconf").get("data", [])
        names = {n.get("wan_networkgroup"): n.get("name") for n in nets if n.get("purpose") == "wan"}
        out = {}
        for key, group in (("wan1", "WAN"), ("wan2", "WAN2")):
            info = gw.get(key) or {}
            if info.get("port_idx") or names.get(group):
                out[key] = {"name": names.get(group), "port": info.get("port_idx"), "ifname": info.get("ifname")}
        return out

    # ---- actions (Integration API, classic fallback) ----
    def site_id(self):
        if not self._site_id:
            sites = self._request("GET", "/proxy/network/integration/v1/sites").get("data", [])
            match = [s for s in sites if s.get("internalReference") == self.site] or sites
            if not match:
                raise UniFiError("Integration API returned no sites")
            self._site_id = match[0]["id"]
        return self._site_id

    def device_id(self, mac):
        mac = mac.lower()
        if mac not in self._device_ids:
            devices = self._request(
                "GET", f"/proxy/network/integration/v1/sites/{self.site_id()}/devices?limit=200").get("data", [])
            for dev in devices:
                if str(dev.get("macAddress", "")).lower() == mac:
                    self._device_ids[mac] = dev["id"]
                    break
            else:
                raise UniFiError(f"gateway {mac} not found in Integration API device list")
        return self._device_ids[mac]

    @staticmethod
    def _maybe_done(e):
        """The request reached the gateway (or may have), so it may have acted although the answer is an error."""
        return e.sent and (e.status is None or (e.status >= 500 and e.status != 501))

    def power_cycle(self, mac, port_idx):
        """PoE power-cycle one gateway port. Returns which API did it.

        Falls back to the classic API only when the Integration API certainly did NOT act: its site/device
        lookup failed, or it rejected the request (4xx / 501). A timeout or 5xx may mean the port was already
        cycled: MaybeDone is raised instead of cycling a second time."""
        errors = []
        try:
            path = (f"/proxy/network/integration/v1/sites/{self.site_id()}/devices/"
                    f"{self.device_id(mac)}/interfaces/ports/{port_idx}/actions")
        except UniFiError as e:
            errors.append(f"Integration API lookup: {e}")
        else:
            try:
                self._request("POST", path, json={"action": "POWER_CYCLE"})
                return "Integration API"
            except UniFiError as e:
                if self._maybe_done(e):
                    raise MaybeDone(f"Integration API: {e} - the power cycle may have happened, so it was not "
                                    f"sent again") from e
                errors.append(f"Integration API: {e}")
        try:
            self._request("POST", f"/proxy/network/api/s/{self.site}/cmd/devmgr",
                          json={"cmd": "power-cycle", "mac": mac, "port_idx": int(port_idx)})
            return "classic API"
        except UniFiError as e:
            if self._maybe_done(e):
                raise MaybeDone("; ".join(errors + [f"classic API: {e} - the power cycle may have happened"])) from e
            errors.append(f"classic API: {e}")
        raise UniFiError("; ".join(errors))

    def diagnostics(self, ports):
        """Raw facts for the Diagnostics page (no secrets)."""
        out = {}
        try:
            gw = self.gateway()
            out["gateway"] = {k: gw.get(k) for k in ("name", "model", "mac", "version", "state")}
            out["wan1"] = gw.get("wan1")
            out["wan2"] = gw.get("wan2")
            out["ports"] = [p for p in gw.get("port_table", []) if p.get("port_idx") in ports]
        except UniFiError as e:
            out["classic_api_error"] = str(e)
            return out
        try:
            out["integration_site_id"] = self.site_id()
            out["integration_device_id"] = self.device_id(gw["mac"])
        except UniFiError as e:
            out["integration_api_error"] = str(e)
        return out
