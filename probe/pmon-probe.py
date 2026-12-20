#!/usr/bin/env python3
"""pmon-probe – interner Schwachstellen-Scanner, beauftragt von pmon.

Increment 1: schonende Scanner ohne Angriff –
  discovery  Hosts im Netz finden (nmap -sn)
  ports      offene Ports und Dienste (nmap -sV), riskante Dienste markiert
  tls        Zertifikate und TLS-Version prüfen (reines Python, kein Zusatzwerkzeug)
  web        bekannte Web-Schwachstellen/Fehlkonfigurationen (nuclei, wenn vorhanden)

greenbone und exploit meldet die Probe nur als Fähigkeit, wenn die Werkzeuge installiert
sind; die Ausführung dieser beiden kommt im nächsten Schritt. Das Relay (Wecken) ist davon
getrennt. Die Probe verbindet sich nur ausgehend und führt nur Aufträge aus pmon aus.

  pmon-probe enroll --url https://relay.mbit.solutions --code ABCD-EFGH-JKLM
  pmon-probe run
  pmon-probe caps
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

VERSION = "1.1.0"
DEFAULT_STATE = os.environ.get("STATE_DIR", "/var/lib/pmon-probe")
RISKY = {23: "Telnet (unverschlüsselt)", 21: "FTP (unverschlüsselt)", 3389: "RDP aus dem Netz erreichbar",
         445: "SMB erreichbar", 139: "NetBIOS erreichbar", 512: "rexec", 513: "rlogin", 5900: "VNC",
         1900: "UPnP", 161: "SNMP"}
TLS_PORTS = {443, 8443, 993, 995, 465, 587, 990, 636, 989, 5986}
MAX_HOSTS = 4096


def log(m: str) -> None:
    print(time.strftime("%Y-%m-%d %H:%M:%S"), m, flush=True)


# ---------------------------------------------------------------- Werkzeuge
def detect_caps() -> list[str]:
    caps = ["tls"]  # reines Python, immer vorhanden
    if shutil.which("nmap"):
        caps += ["discovery", "ports"]
    if shutil.which("nuclei"):
        caps.append("web")
    # greenbone/exploit bewusst erst im nächsten Schritt
    return caps


# ---------------------------------------------------------------- Scanner
def _resolve(name: str) -> set[str]:
    return set(socket.gethostbyname_ex(name)[2])


def resolve_exclude(entries) -> set[str]:
    """Ausgeschlossene Geräte als IPv4-Adressen. Im Zweifel wird nicht gescannt: Lässt sich ein Eintrag nicht
    auflösen, bricht der Auftrag ab, statt ein geschütztes Gerät versehentlich anzusprechen."""
    import ipaddress

    out: set[str] = set()
    for entry in entries or []:
        name = str(entry).strip()
        try:
            out.add(str(ipaddress.IPv4Address(name)))
            continue
        except ValueError:
            pass
        try:
            ips = _resolve(name)
        except (OSError, UnicodeError):
            ips = set()
        if not ips:
            raise RuntimeError(f"Nicht gescannt: Das als fragil markierte Gerät „{name}“ lässt sich nicht auflösen. "
                               "Bitte beim Gerät eine IP-Adresse eintragen.")
        out |= ips
    return out


def _excluded(host: str, exclude: set[str]) -> bool:
    if host in exclude:
        return True
    if not exclude or not _is_name(host):
        return False
    try:
        return bool(_resolve(host) & exclude)
    except (OSError, UnicodeError):
        return False


def _nmap_exclude(exclude: set[str]) -> list[str]:
    """nmap muss die Adressen selbst auslassen. Nur die Ergebnisse zu filtern, würde die Geräte trotzdem ansprechen."""
    return ["--exclude", ",".join(sorted(exclude))] if exclude else []


def run_discovery(target: str, exclude: set[str]) -> list[dict]:
    out = _nmap(["-sn", "-n", "-T3", *_nmap_exclude(exclude), "--", *target.split()])
    return [{"host": h, "category": "new-host", "severity": "info", "title": "Gerät im Netz gefunden",
             "detail": f"Erreichbar bei einem Discovery-Scan ({name})" if name else "Erreichbar bei einem Discovery-Scan"}
            for h, name, _ in _parse_nmap_hosts(out) if not _excluded(h, exclude)]


def run_ports(target: str, exclude: set[str], params: dict) -> list[dict]:
    spec = params.get("ports", "--top-ports 1000")
    args = ["-sV", "-n", "-T3", "--open", *spec.split(), *_nmap_exclude(exclude), "--", *target.split()]
    findings = []
    for host, _name, ports in _parse_nmap_hosts(_nmap(args)):
        if _excluded(host, exclude):
            continue
        for p in ports:
            sev, extra = "info", ""
            if p["port"] in RISKY and p["proto"] == "tcp":
                sev, extra = "hoch", RISKY[p["port"]]
            findings.append({"host": host, "port": p["port"], "proto": p["proto"], "category": "open-service",
                             "service": p["service"], "product": p["product"], "version": p["version"],
                             "severity": sev,
                             "title": f"{p['service'] or 'Dienst'} offen auf Port {p['port']}/{p['proto']}",
                             "detail": (extra + ". " if extra else "") + (f"{p['product']} {p['version']}".strip())})
    return findings


def run_tls(target: str, exclude: set[str], params: dict) -> list[dict]:
    hosts = params.get("hosts") or _expand_targets(target)
    ports = params.get("tls_ports") or sorted(TLS_PORTS)
    findings = []
    for host in hosts[:MAX_HOSTS]:
        if _excluded(host, exclude):
            continue
        for port in ports:
            res = check_tls(host, int(port))
            if res:
                findings.append({**res, "host": host, "port": int(port), "proto": "tcp"})
    return findings


def check_tls(host: str, port: int, timeout: float = 4.0) -> dict | None:
    """Reiner Python-Check: erreichbar? Protokoll alt? Zertifikat abgelaufen/bald fällig?"""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host if _is_name(host) else None) as ss:
                proto = ss.version()
                cert = ss.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError):
        return None  # Port zu / kein TLS
    sev, issues = "info", []
    if proto in ("SSLv3", "TLSv1", "TLSv1.1"):
        sev, issues = "hoch", issues + [f"veraltetes Protokoll {proto}"]
    days = _cert_days_left(cert)
    if days is not None:
        if days < 0:
            sev, issues = "hoch", issues + [f"Zertifikat abgelaufen (seit {-days} Tagen)"]
        elif days < 21:
            sev = "hoch" if sev != "hoch" else sev
            issues.append(f"Zertifikat läuft in {days} Tagen ab")
    if not issues:
        return None
    return {"category": "weak-tls" if "Protokoll" in " ".join(issues) else "cert", "service": "tls",
            "severity": sev, "title": "; ".join(issues), "detail": f"TLS auf {host}:{port} – {proto}"}


def run_web(target: str, exclude: set[str], params: dict) -> list[dict]:
    if not shutil.which("nuclei"):
        return []
    hosts = [h for h in (params.get("hosts") or _expand_targets(target)) if not _excluded(h, exclude)]
    findings = []
    for host in hosts[:256]:
        for scheme, port in (("https", 443), ("http", 80)):
            url = f"{scheme}://{host}"
            try:
                proc = subprocess.run(["nuclei", "-silent", "-jsonl", "-duc", "-rate-limit", "50",
                                       "-severity", "medium,high,critical", "-u", url],
                                      capture_output=True, text=True, timeout=300)
            except (subprocess.TimeoutExpired, OSError):
                continue
            for line in proc.stdout.splitlines():
                findings.append(_nuclei_finding(line, host, port))
    return [f for f in findings if f]


# ---------------------------------------------------------------- Hilfen
def _is_name(h: str) -> bool:
    return not re.fullmatch(r"[0-9.]+", h or "")


def _cert_days_left(der: bytes) -> int | None:
    try:
        import datetime as _dt

        from cryptography import x509

        cert = x509.load_der_x509_certificate(der)
        na = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else \
            cert.not_valid_after.replace(tzinfo=_dt.timezone.utc)
        return (na - _dt.datetime.now(_dt.timezone.utc)).days
    except Exception:  # noqa: BLE001  (cryptography evtl. nicht vorhanden)
        return None


def _nmap(args: list[str]) -> str:
    try:
        return subprocess.run(["nmap", "-oX", "-", *args], capture_output=True, text=True,
                              timeout=3600).stdout
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise RuntimeError(f"nmap-Fehler: {exc}") from exc


def _parse_nmap_hosts(xml: str):
    """XML von nmap → (ip, hostname, [ports]). Ohne externe Abhängigkeit."""
    import xml.etree.ElementTree as ET

    try:
        root = ET.fromstring(xml) if xml.strip() else None
    except ET.ParseError:
        return
    for host in (root.findall("host") if root is not None else []):
        st = host.find("status")
        if st is not None and st.get("state") != "up":
            continue
        ip = ""
        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv4":
                ip = addr.get("addr", "")
        if not ip:
            continue
        hn = host.find("hostnames/hostname")
        name = hn.get("name", "") if hn is not None else ""
        ports = []
        for p in host.findall("ports/port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = p.find("service")
            ports.append({"port": int(p.get("portid", 0)), "proto": p.get("protocol", "tcp"),
                          "service": svc.get("name", "") if svc is not None else "",
                          "product": svc.get("product", "") if svc is not None else "",
                          "version": svc.get("version", "") if svc is not None else ""})
        yield ip, name, ports


def _nuclei_finding(line: str, host: str, port: int) -> dict | None:
    try:
        d = json.loads(line)
    except ValueError:
        return None
    info = d.get("info", {})
    sev_map = {"critical": "sofort", "high": "hoch", "medium": "mittel", "low": "niedrig"}
    cve = ""
    for c in (info.get("classification", {}) or {}).get("cve-id", []) or []:
        if re.fullmatch(r"CVE-\d{4}-\d{4,}", str(c).upper()):
            cve = str(c).upper()
    return {"host": host, "port": port, "proto": "tcp", "category": "cve" if cve else "web",
            "service": "http", "severity": sev_map.get(info.get("severity"), "mittel"), "cve": cve,
            "title": str(info.get("name", d.get("template-id", "Web-Fund")))[:300],
            "detail": f"{d.get('matched-at', '')} (nuclei: {d.get('template-id', '')})"}


def _expand_targets(target: str) -> list[str]:
    import ipaddress

    hosts = []
    for part in target.split():
        try:
            net = ipaddress.ip_network(part, strict=False)
            hosts += [str(h) for h in (net.hosts() if net.num_addresses > 1 else [net.network_address])]
        except ValueError:
            hosts.append(part)
    return hosts[:MAX_HOSTS]


SCANNERS = {"discovery": run_discovery, "ports": run_ports, "tls": run_tls, "web": run_web}


def run_job(job: dict) -> dict:
    kind = job.get("kind")
    try:
        exclude = resolve_exclude(job.get("params", {}).get("exclude", []))
        if kind in ("discovery",):
            findings = run_discovery(job["target"], exclude)
        elif kind in SCANNERS:
            findings = SCANNERS[kind](job["target"], exclude, job.get("params", {}))
        else:
            return {"id": job["id"], "done": True, "error": True,
                    "message": f"Scan-Art „{kind}“ wird von dieser Probe (noch) nicht ausgeführt."}
        return {"id": job["id"], "done": True, "findings": findings,
                "summary": {"funde": len(findings)}, "message": f"{len(findings)} Fund(e)"}
    except Exception as exc:  # noqa: BLE001
        return {"id": job["id"], "done": True, "error": True, "message": str(exc)[:500]}


# ---------------------------------------------------------------- Netz/Anmeldung
def local_networks() -> list[dict]:
    nets = []
    try:
        import fcntl
        import struct

        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for _, name in socket.if_nameindex():
            req = struct.pack("256s", name[:15].encode())
            try:
                addr = socket.inet_ntoa(fcntl.ioctl(s.fileno(), 0x8915, req)[20:24])
                mask = socket.inet_ntoa(fcntl.ioctl(s.fileno(), 0x891B, req)[20:24])
            except OSError:
                continue
            if addr.startswith("127."):
                continue
            import ipaddress

            net = ipaddress.IPv4Network(f"{addr}/{mask}", strict=False)
            nets.append({"iface": name, "cidr": str(net), "address": addr})
        s.close()
    except Exception:  # noqa: BLE001
        pass
    return nets


class State:
    def __init__(self, d: str):
        self.dir, self.path = d, os.path.join(d, "probe.json")
        self.data = json.load(open(self.path)) if os.path.exists(self.path) else {}

    @property
    def enrolled(self) -> bool:
        return bool(self.data.get("probe_id") and self.data.get("token"))

    def save(self) -> None:
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        fd = os.open(self.path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.data, f, indent=1)
        os.replace(self.path + ".tmp", self.path)


def _post(url: str, body: dict, headers: dict | None = None, timeout: float = 60) -> dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("User-Agent", f"pmon-probe/{VERSION}")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as r:
        return json.loads(r.read().decode() or "{}")


def cmd_enroll(args) -> int:
    st = State(args.state)
    url = (args.url or "").rstrip("/")
    if not url.startswith("https://") and not args.insecure_http:
        sys.exit("Die pmon-Adresse muss mit https:// beginnen.")
    code = re.sub(r"[^A-Za-z0-9]", "", args.code or "").upper()
    if len(code) < 8:
        sys.exit("Einmalcode fehlt oder ist zu kurz.")
    try:
        res = _post(url + "/probe/api/v1/enroll", {"code": code, "hostname": socket.gethostname(),
                    "version": VERSION, "networks": local_networks(), "caps": detect_caps()}, timeout=30)
    except urllib.error.HTTPError as e:
        sys.exit(f"Anmeldung abgelehnt ({e.code}): {e.read().decode(errors='replace')[:200]}")
    except urllib.error.URLError as e:
        sys.exit(f"pmon nicht erreichbar ({url}): {e.reason}")
    st.data = {"url": url, "probe_id": res["probe_id"], "token": res["token"], "name": res.get("name", "")}
    st.save()
    log(f"Probe angemeldet als „{st.data['name']}“ (ID {st.data['probe_id']}). Fähigkeiten: {', '.join(detect_caps())}")
    return 0


def cmd_run(args) -> int:
    st = State(args.state)
    if not st.enrolled:
        code, url = os.environ.get("CODE"), os.environ.get("PMON_URL")
        if code and url:
            cmd_enroll(argparse.Namespace(state=args.state, url=url, code=code, insecure_http=False))
            st = State(args.state)
        else:
            sys.exit("Probe ist nicht angemeldet – zuerst „pmon-probe enroll“.")
    url, pid, token = st.data["url"], st.data["probe_id"], st.data["token"]
    headers = {"Authorization": f"Bearer {token}", "X-Probe-Id": str(pid)}
    results, backoff = [], 5
    log(f"pmon-probe {VERSION} läuft – verbunden mit {url} als Probe {pid}")
    while True:
        try:
            res = _post(url + "/probe/api/v1/poll", {"version": VERSION, "hostname": socket.gethostname(),
                        "networks": local_networks(), "caps": detect_caps(), "results": results}, headers)
            results, backoff = [], 5
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                log("pmon lehnt diese Probe ab (gesperrt/gelöscht?) – 5 Minuten Pause.")
                time.sleep(300)
            else:
                log(f"pmon antwortet {e.code} – neuer Versuch in {backoff} s.")
                time.sleep(backoff)
                backoff = min(backoff * 2, 120)
            continue
        except (urllib.error.URLError, OSError, ValueError) as e:
            log(f"pmon nicht erreichbar ({e}) – neuer Versuch in {backoff} s.")
            time.sleep(backoff)
            backoff = min(backoff * 2, 120)
            continue
        for job in res.get("jobs", []):
            log(f"Auftrag {job.get('id')}: {job.get('kind')} auf {job.get('target')}")
            results.append(run_job(job))
        if args.once:
            if results:
                try:
                    _post(url + "/probe/api/v1/poll", {"results": results, "caps": detect_caps()}, headers)
                except (urllib.error.URLError, OSError, ValueError):
                    pass
            return 0
        if not res.get("jobs"):
            time.sleep(max(2, min(int(res.get("poll_interval", 10)), 60)))


def cmd_caps(args) -> int:
    print("Fähigkeiten dieser Probe:", ", ".join(detect_caps()))
    for n in local_networks():
        print(f"  {n['iface']:<12} {n['cidr']}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(prog="pmon-probe")
    ap.add_argument("--state", default=DEFAULT_STATE)
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("enroll")
    e.add_argument("--url", required=True)
    e.add_argument("--code", required=True)
    e.add_argument("--insecure-http", action="store_true", help=argparse.SUPPRESS)
    r = sub.add_parser("run")
    r.add_argument("--once", action="store_true")
    sub.add_parser("caps")
    sub.add_parser("version")
    args = ap.parse_args()
    if args.cmd == "version":
        print(VERSION)
        return 0
    return {"enroll": cmd_enroll, "run": cmd_run, "caps": cmd_caps}[args.cmd](args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
