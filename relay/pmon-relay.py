#!/usr/bin/env python3
"""pmon-relay – sendet Wake-on-LAN-Pakete im lokalen Netz, beauftragt von pmon.

Das Relay
  * baut nur ausgehende HTTPS-Verbindungen zu pmon auf (keine offenen Ports),
  * kann ausschließlich Magic Packets senden – keine Befehle, keine Shell,
  * führt nur von pmon signierte, unverbrauchte und nicht abgelaufene Aufträge aus,
  * sendet nur an die Broadcast-Adressen seiner eigenen Netze.

Benötigt nur Python 3.9+ (keine Zusatzpakete) und Linux.

  pmon-relay enroll --url https://relay.mbit.solutions --code ABCD-EFGH-JKLM
  pmon-relay run
  pmon-relay status
  pmon-relay test --mac AA:BB:CC:DD:EE:FF        (Paket ohne pmon senden, zum Testen)
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import hmac
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import sys
import time
import urllib.error
import urllib.request

VERSION = "1.1.0"
DEFAULT_STATE = os.environ.get("STATE_DIR", "/var/lib/pmon-relay")
MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")
CLOCK_SKEW = 120          # Sekunden Toleranz für die Ablaufzeit
ALLOW_LOOPBACK = os.environ.get("PMON_RELAY_ALLOW_LOOPBACK") == "1"   # nur für Tests


def install_info(state_dir: str) -> dict:
    """Wie das Relay installiert wurde (für den passenden Deinstallationsbefehl in pmon)."""
    info = {}
    try:
        with open(os.path.join(state_dir, "install.json")) as f:
            info = json.load(f)
    except (OSError, ValueError):
        pass
    if os.environ.get("PMON_RELAY_METHOD"):
        info["method"] = os.environ["PMON_RELAY_METHOD"]
    info.setdefault("method", "unbekannt")
    return info


def log(msg: str) -> None:
    print(time.strftime("%Y-%m-%d %H:%M:%S"), msg, flush=True)


# ---------------------------------------------------------------- Zustand
class State:
    def __init__(self, directory: str):
        self.dir = directory
        self.path = os.path.join(directory, "relay.json")
        self.nonce_path = os.path.join(directory, "nonces.json")
        self.data: dict = {}
        if os.path.exists(self.path):
            with open(self.path) as f:
                self.data = json.load(f)

    @property
    def enrolled(self) -> bool:
        return bool(self.data.get("relay_id") and self.data.get("token") and self.data.get("sign_key"))

    def save(self) -> None:
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.data, f, indent=1)
        os.replace(tmp, self.path)

    def load_nonces(self) -> dict:
        try:
            with open(self.nonce_path) as f:
                return {k: v for k, v in json.load(f).items() if v > time.time() - CLOCK_SKEW}
        except (OSError, ValueError):
            return {}

    def save_nonces(self, nonces: dict) -> None:
        tmp = self.nonce_path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(nonces, f)
        os.replace(tmp, self.nonce_path)


# ---------------------------------------------------------------- Netze
SIOCGIFFLAGS, SIOCGIFADDR, SIOCGIFNETMASK = 0x8913, 0x8915, 0x891B
IFF_UP, IFF_BROADCAST, IFF_LOOPBACK = 0x1, 0x2, 0x8


def local_networks() -> list[dict]:
    """IPv4-Netze der eigenen Schnittstellen (Name, Netz, Broadcast)."""
    nets = []
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for _, name in socket.if_nameindex():
            req = struct.pack("256s", name[:15].encode())
            try:
                flags = struct.unpack("H", fcntl.ioctl(s.fileno(), SIOCGIFFLAGS, req)[16:18])[0]
                addr = socket.inet_ntoa(fcntl.ioctl(s.fileno(), SIOCGIFADDR, req)[20:24])
                mask = socket.inet_ntoa(fcntl.ioctl(s.fileno(), SIOCGIFNETMASK, req)[20:24])
            except OSError:
                continue
            if not flags & IFF_UP:
                continue
            if flags & IFF_LOOPBACK and not ALLOW_LOOPBACK:
                continue
            net = ipaddress.IPv4Network(f"{addr}/{mask}", strict=False)
            if net.prefixlen >= 31 and not flags & IFF_LOOPBACK:
                continue
            nets.append({"iface": name, "address": addr, "cidr": str(net), "broadcast": str(net.broadcast_address)})
    finally:
        s.close()
    return nets


def magic_packet(mac: str) -> bytes:
    raw = bytes.fromhex(re.sub(r"[^0-9A-Fa-f]", "", mac))
    if len(raw) != 6:
        raise ValueError("MAC-Adresse ungültig")
    return b"\xff" * 6 + raw * 16


def send_wake(mac: str, broadcast: str, port: int = 9, repeat: int = 3) -> None:
    pkt = magic_packet(mac)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for _ in range(repeat):
            s.sendto(pkt, (broadcast, port))
            time.sleep(0.1)
    finally:
        s.close()


# ---------------------------------------------------------------- Signatur
SIGNED_FIELDS = ("id", "relay_id", "mac", "broadcast", "port", "expires", "nonce")


def canonical(job: dict) -> bytes:
    return json.dumps({k: job.get(k) for k in SIGNED_FIELDS}, sort_keys=True, separators=(",", ":")).encode()


def sign(job: dict, key: str) -> str:
    return hmac.new(bytes.fromhex(key), canonical(job), hashlib.sha256).hexdigest()


def check_job(job: dict, relay_id: str, key: str, nonces: dict, networks: list[dict], now: float | None = None) -> str | None:
    """Gibt einen Fehlertext zurück oder None, wenn der Auftrag ausgeführt werden darf."""
    now = time.time() if now is None else now
    sig = str(job.get("sig", ""))
    if not hmac.compare_digest(sign(job, key), sig):
        return "Signatur ungültig – Auftrag verworfen"
    if str(job.get("relay_id")) != str(relay_id):
        return "Auftrag ist für ein anderes Relay"
    try:
        expires = int(job.get("expires", 0))
    except (TypeError, ValueError):
        return "Ablaufzeit ungültig"
    if expires + CLOCK_SKEW < now:
        return "Auftrag abgelaufen"
    nonce = str(job.get("nonce", ""))
    if len(nonce) < 16 or nonce in nonces:
        return "Auftrag wurde bereits ausgeführt (Wiederholung verworfen)"
    if not MAC_RE.match(str(job.get("mac", ""))):
        return "MAC-Adresse ungültig"
    if str(job.get("broadcast")) not in {n["broadcast"] for n in networks}:
        return "Ziel-Broadcast gehört nicht zu den Netzen dieses Relays"
    port = job.get("port", 9)
    if port not in (7, 9):
        return "Port nicht erlaubt"
    return None


# ---------------------------------------------------------------- HTTP
def post(url: str, body: dict, headers: dict | None = None, timeout: float = 40) -> dict:
    data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("User-Agent", f"pmon-relay/{VERSION}")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
        return json.loads(r.read().decode() or "{}")


def api(url: str, path: str) -> str:
    return url.rstrip("/") + path


# ---------------------------------------------------------------- Befehle
def cmd_enroll(args) -> int:
    st = State(args.state)
    url = (args.url or "").rstrip("/")
    if not url.startswith("https://") and not args.insecure_http:
        sys.exit("Die pmon-Adresse muss mit https:// beginnen.")
    code = re.sub(r"[^A-Za-z0-9]", "", args.code or "").upper()
    if len(code) < 8:
        sys.exit("Einmalcode fehlt oder ist zu kurz.")
    try:
        res = post(api(url, "/relay/api/v1/enroll"),
                   {"code": code, "hostname": socket.gethostname(), "version": VERSION,
                    "networks": local_networks()}, timeout=30)
    except urllib.error.HTTPError as e:
        detail = e.read().decode(errors="replace")[:200]
        sys.exit(f"Anmeldung abgelehnt ({e.code}): {detail}")
    except urllib.error.URLError as e:
        sys.exit(f"pmon nicht erreichbar ({url}): {e.reason}")
    st.data = {"url": url, "relay_id": res["relay_id"], "token": res["token"], "sign_key": res["sign_key"],
               "name": res.get("name", ""), "enrolled_at": int(time.time())}
    st.save()
    log(f"Relay angemeldet als „{st.data['name']}“ (ID {st.data['relay_id']}).")
    return 0


def cmd_run(args) -> int:
    st = State(args.state)
    if not st.enrolled:
        code = os.environ.get("CODE") or os.environ.get("PMON_CODE")
        url = os.environ.get("PMON_URL")
        if code and url:
            cmd_enroll(argparse.Namespace(state=args.state, url=url, code=code, insecure_http=False))
            st = State(args.state)
        else:
            sys.exit("Relay ist nicht angemeldet – zuerst „pmon-relay enroll“ ausführen.")
    url, rid, token, key = st.data["url"], st.data["relay_id"], st.data["token"], st.data["sign_key"]
    headers = {"Authorization": f"Bearer {token}", "X-Relay-Id": str(rid)}
    nonces = st.load_nonces()
    results: list[dict] = []
    backoff = 5
    log(f"pmon-relay {VERSION} läuft – verbunden mit {url} als Relay {rid}")
    while True:
        networks = local_networks()
        try:
            res = post(api(url, "/relay/api/v1/poll"),
                       {"version": VERSION, "hostname": socket.gethostname(), "networks": networks,
                        "results": results, "install": install_info(args.state)}, headers)
            results = []
            backoff = 5
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                log("pmon lehnt dieses Relay ab (gesperrt oder gelöscht?) – neuer Versuch in 5 Minuten.")
                time.sleep(300)
            else:
                log(f"pmon antwortet mit {e.code} – neuer Versuch in {backoff} s.")
                time.sleep(backoff)
                backoff = min(backoff * 2, 120)
            continue
        except (urllib.error.URLError, OSError, ValueError) as e:
            log(f"pmon nicht erreichbar ({e}) – neuer Versuch in {backoff} s.")
            time.sleep(backoff)
            backoff = min(backoff * 2, 120)
            continue

        for job in res.get("jobs", []):
            err = check_job(job, rid, key, nonces, networks)
            if err:
                log(f"Auftrag {job.get('id')}: {err}")
                results.append({"id": job.get("id"), "status": "fehler", "message": err})
                continue
            nonces[str(job["nonce"])] = int(job["expires"])
            st.save_nonces(nonces)
            try:
                send_wake(job["mac"], job["broadcast"], int(job.get("port", 9)))
                msg = f"Magic Packet an {job['mac']} über {job['broadcast']} gesendet"
                log(f"Auftrag {job['id']}: {msg}")
                results.append({"id": job["id"], "status": "gesendet", "message": msg})
            except (OSError, ValueError) as e:
                log(f"Auftrag {job['id']}: Senden fehlgeschlagen: {e}")
                results.append({"id": job["id"], "status": "fehler", "message": f"Senden fehlgeschlagen: {e}"})
        # abgelaufene Einmal-Kennungen vergessen
        cutoff = time.time() - CLOCK_SKEW
        nonces = {k: v for k, v in nonces.items() if v > cutoff}
        if args.once:
            if results:  # Ergebnisse noch melden
                try:
                    post(api(url, "/relay/api/v1/poll"), {"version": VERSION, "hostname": socket.gethostname(),
                         "networks": networks, "results": results, "no_wait": True}, headers)
                except (urllib.error.URLError, OSError, ValueError):
                    pass
            return 0
        if not res.get("jobs"):
            time.sleep(max(1, min(int(res.get("poll_interval", 2)), 60)))


def cmd_status(args) -> int:
    st = State(args.state)
    if not st.enrolled:
        print("Nicht angemeldet.")
    else:
        print(f"Angemeldet als „{st.data.get('name')}“ (ID {st.data['relay_id']}) bei {st.data['url']}")
    print("Netze dieses Relays:")
    for n in local_networks():
        print(f"  {n['iface']:<12} {n['cidr']:<20} Broadcast {n['broadcast']}")
    return 0


def cmd_test(args) -> int:
    if not MAC_RE.match(args.mac):
        sys.exit("MAC-Adresse ungültig (Format AA:BB:CC:DD:EE:FF).")
    nets = local_networks()
    targets = [n["broadcast"] for n in nets] if not args.broadcast else [args.broadcast]
    allowed = {n["broadcast"] for n in nets}
    for b in targets:
        if b not in allowed:
            sys.exit(f"{b} ist kein Broadcast eines eigenen Netzes ({', '.join(sorted(allowed))}).")
        send_wake(args.mac, b)
        print(f"Magic Packet an {args.mac} über {b} gesendet.")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(prog="pmon-relay", description="Wake-on-LAN-Relay für pmon")
    ap.add_argument("--state", default=DEFAULT_STATE, help="Ordner für Zugangsdaten (Standard: %(default)s)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("enroll", help="Relay mit Einmalcode bei pmon anmelden")
    e.add_argument("--url", required=True)
    e.add_argument("--code", required=True)
    e.add_argument("--insecure-http", action="store_true", help=argparse.SUPPRESS)
    r = sub.add_parser("run", help="Dauerbetrieb (für systemd/Docker)")
    r.add_argument("--once", action="store_true", help="nur eine Abfrage (Test)")
    sub.add_parser("status", help="Anmeldung und erkannte Netze anzeigen")
    t = sub.add_parser("test", help="Magic Packet direkt senden (ohne pmon)")
    t.add_argument("--mac", required=True)
    t.add_argument("--broadcast")
    sub.add_parser("version")
    args = ap.parse_args()
    if args.cmd == "version":
        print(VERSION)
        return 0
    return {"enroll": cmd_enroll, "run": cmd_run, "status": cmd_status, "test": cmd_test}[args.cmd](args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
