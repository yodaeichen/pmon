"""Interner Scanner (pmon-probe): Anmeldung, Freigabe-Pflicht, Exploit-Stufen, Auftragslogik.

Sicherheitsregeln an einer Stelle gebündelt (alle in create_scan_job erzwungen):
  * Kein aktiver Scan ohne Scan-Freigabe des Kunden.
  * Als „fragil" markierte Geräte (OT, Drucker, TK, Feuerwehr …) werden von aktiven
    Scans und Exploits ausgenommen; ein Exploit direkt gegen ein fragiles Gerät wird abgelehnt.
  * Exploit-Stufe je Kunde: safe = nie ausnutzen, manual = nur auf Knopfdruck,
    auto = auch zeitgesteuert. pmon schreibt keine Exploits; das Ausnutzen erledigt
    auf der Probe das vorhandene Framework (Metasploit).
"""
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
from datetime import datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

from sqlalchemy.orm import Session

from .models import Device, ExploitRun, Probe, ProbeCode, ScanFinding, ScanJob, Tenant, utcnow

CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
CODE_VALID = timedelta(hours=24)
ONLINE_WINDOW = timedelta(minutes=3)
MIN_EXCLUDE_VERSION = (1, 1, 0)     # ältere Probes sprechen ausgeschlossene Geräte trotzdem an
TZ = ZoneInfo(os.environ.get("DISPLAY_TZ", "Europe/Berlin"))
ACTIVE_KINDS = ("ports", "tls", "web", "greenbone", "exploit")   # berühren Ziele aktiv
ALL_KINDS = ("discovery",) + ACTIVE_KINDS
POSTURES = {"safe": "Nur sichere Prüfung (nie ausnutzen)",
            "manual": "Ausnutzen nur auf Knopfdruck",
            "auto": "Ausnutzen auch zeitgesteuert"}
SEVERITY_RANK = {"sofort": 0, "hoch": 1, "mittel": 2, "niedrig": 3, "info": 4}


class ProbeError(Exception):
    pass


def _sha(v: str) -> str:
    return hashlib.sha256(v.encode()).hexdigest()


def norm_code(code: str) -> str:
    return "".join(c for c in (code or "").upper() if c.isalnum())


# ------------------------------------------------------------ Anmeldung
def new_code(db: Session, name: str, tenant_id: int, user: str) -> str:
    raw = "".join(secrets.choice(CODE_ALPHABET) for _ in range(12))
    db.add(ProbeCode(code_hash=_sha(raw), name=name.strip()[:160] or "Probe", tenant_id=tenant_id,
                     created_by=user, expires_at=utcnow() + CODE_VALID))
    db.commit()
    return f"{raw[:4]}-{raw[4:8]}-{raw[8:]}"


def enroll(db: Session, code: str, hostname: str, version: str, networks, caps, remote: str) -> dict:
    pc = db.query(ProbeCode).filter(ProbeCode.code_hash == _sha(norm_code(code))).first()
    if not pc or pc.used_at or pc.expires_at < utcnow():
        raise ProbeError("Einmalcode ungültig, abgelaufen oder schon benutzt.")
    token = secrets.token_urlsafe(32)
    probe = Probe(name=pc.name, tenant_id=pc.tenant_id, token_hash=_sha(token), enrolled_at=utcnow(),
                  last_seen=utcnow(), hostname=str(hostname)[:200], version=str(version)[:40],
                  remote_addr=remote[:80], networks_json=json.dumps(clean_networks(networks)),
                  caps_json=json.dumps(clean_caps(caps)))
    db.add(probe)
    db.flush()
    pc.used_at, pc.probe_id = utcnow(), probe.id
    db.commit()
    return {"probe_id": probe.id, "token": token, "name": probe.name}


def authenticate(db: Session, probe_id, token: str) -> Probe | None:
    try:
        probe = db.get(Probe, int(probe_id))
    except (TypeError, ValueError):
        return None
    if not probe or not probe.enabled or not token:
        return None
    return probe if hmac.compare_digest(probe.token_hash, _sha(token)) else None


def clean_networks(networks) -> list[dict]:
    out = []
    for n in networks if isinstance(networks, list) else []:
        try:
            net = ipaddress.IPv4Network(str(n.get("cidr")), strict=False)
        except (ValueError, AttributeError):
            continue
        out.append({"iface": str(n.get("iface", ""))[:32], "cidr": str(net),
                    "address": str(n.get("address", ""))[:40]})
    return out[:32]


def clean_caps(caps) -> list[str]:
    from .models import PROBE_CAPS

    return [c for c in (caps or []) if c in PROBE_CAPS]


def caps(probe: Probe) -> list[str]:
    try:
        return json.loads(probe.caps_json or "[]")
    except ValueError:
        return []


def networks(probe: Probe) -> list[dict]:
    try:
        return json.loads(probe.networks_json or "[]")
    except ValueError:
        return []


def is_online(probe: Probe) -> bool:
    return bool(probe.last_seen and utcnow() - probe.last_seen < ONLINE_WINDOW)


# ------------------------------------------------------------ Freigabe & Fenster
def has_consent(tenant: Tenant) -> bool:
    return bool(tenant and tenant.scan_consent_at)


def _parse_window(win: str):
    m = re.match(r"^\s*(\d{1,2}):(\d{2})\s*-\s*(\d{1,2}):(\d{2})\s*$", win or "")
    if not m:
        return None
    a, b, c, d = (int(x) for x in m.groups())
    if a > 23 or c > 23 or b > 59 or d > 59:
        return None
    return time(a, b), time(c, d)


def local_to_utc(value: datetime) -> datetime:
    """Eingabe in Ortszeit → UTC ohne Zeitzone, wie in der Datenbank."""
    return (value if value.tzinfo else value.replace(tzinfo=TZ)).astimezone(timezone.utc).replace(tzinfo=None)


def in_window(tenant: Tenant, now: datetime | None = None) -> bool:
    """Das Zeitfenster gilt in Ortszeit, now ist UTC."""
    w = _parse_window(tenant.scan_window or "")
    if not w:
        return True
    now = (now or utcnow()).replace(tzinfo=timezone.utc).astimezone(TZ).time()
    start, end = w
    return start <= now <= end if start <= end else (now >= start or now <= end)


def fragile_hosts(db: Session, tenant_id: int) -> set[str]:
    ips = set()
    for d in db.query(Device).filter(Device.tenant_id == tenant_id, Device.fragile.is_(True)).all():
        ip = (d.address or "").strip()
        if ip:
            ips.add(ip)
    return ips


def can_exclude(probe: Probe) -> bool:
    m = re.match(r"(\d+)\.(\d+)\.(\d+)", probe.version or "")
    return bool(m) and tuple(int(x) for x in m.groups()) >= MIN_EXCLUDE_VERSION


OLD_PROBE = ("Diese Probe ist zu alt, um fragile Geräte sicher auszulassen. Bitte auf der Probe "
             "„pmon-probe-update“ ausführen.")


# ------------------------------------------------------------ Aufträge
def create_scan_job(db: Session, probe: Probe, kind: str, target: str, user: str,
                    params: dict | None = None, scheduled_for: datetime | None = None,
                    licensed: set[str] | None = None) -> ScanJob:
    tenant = db.get(Tenant, probe.tenant_id)
    if kind not in ALL_KINDS:
        raise ProbeError(f"Unbekannte Scan-Art {kind}.")
    if not probe.enabled:
        raise ProbeError("Die Probe ist gesperrt.")
    if kind in ("greenbone", "exploit"):
        if kind not in (licensed or set()):
            raise ProbeError(f"„{kind}“ ist eine Pro-Funktion – dafür ist ein gültiger Sponsor-Token nötig "
                             "(Einstellungen → Pro).")
        if kind not in caps(probe):
            raise ProbeError(f"Diese Probe kann „{kind}“ nicht (Werkzeug nicht installiert).")

    # Freigabe-Pflicht für alles, was das Kundennetz berührt
    if not has_consent(tenant):
        raise ProbeError("Keine Scan-Freigabe des Kunden hinterlegt – unter „Kunden“ eintragen.")

    posture = ""
    params = dict(params or {})
    if kind == "exploit":
        posture = tenant.exploit_posture or "safe"
        if posture == "safe":
            raise ProbeError("Für diesen Kunden ist Ausnutzen nicht erlaubt (Stufe „nur sichere Prüfung“).")
        if scheduled_for is not None and posture != "auto":
            raise ProbeError("Zeitgesteuertes Ausnutzen ist nur bei Stufe „auch zeitgesteuert“ erlaubt.")
        # Exploit direkt gegen ein fragiles Gerät: hart ablehnen
        fr = fragile_hosts(db, tenant.id)
        if target.strip() in fr:
            raise ProbeError("Ziel ist als fragiles/kritisches Gerät markiert – Ausnutzen abgelehnt.")

    # Fragile Geräte aus allen Scans ausnehmen, auch aus der Gerätesuche (Probe überspringt diese Adressen)
    params["exclude"] = sorted(set(params.get("exclude", [])) | fragile_hosts(db, tenant.id))
    if params["exclude"] and not can_exclude(probe):
        raise ProbeError(OLD_PROBE)

    job = ScanJob(probe_id=probe.id, tenant_id=tenant.id, kind=kind, target=target.strip()[:2000],
                  params_json=json.dumps(params), posture=posture, created_by=user,
                  scheduled_for=scheduled_for, status="geplant")
    db.add(job)
    db.commit()
    return job


def due_jobs(db: Session, probe: Probe) -> list[dict]:
    now = utcnow()
    tenant = db.get(Tenant, probe.tenant_id)
    jobs = (db.query(ScanJob).filter(ScanJob.probe_id == probe.id, ScanJob.status == "geplant")
            .order_by(ScanJob.id).all())
    out = []
    for j in jobs:
        if j.scheduled_for and j.scheduled_for > now:
            continue
        # Freigabe kann zwischenzeitlich entzogen worden sein → erneut prüfen
        if not has_consent(tenant):
            j.status, j.message, j.done_at = "abgebrochen", "Scan-Freigabe fehlt.", now
            continue
        if j.kind in ACTIVE_KINDS and not in_window(tenant, now):
            continue  # außerhalb des erlaubten Zeitfensters: später
        # Geräte können nach dem Anlegen des Auftrags als fragil markiert worden sein
        params = json.loads(j.params_json or "{}")
        fragile = fragile_hosts(db, probe.tenant_id)
        params["exclude"] = sorted(set(params.get("exclude", [])) | fragile)
        if params["exclude"] and not can_exclude(probe):
            j.status, j.message, j.done_at = "abgebrochen", OLD_PROBE, now
            continue
        if j.kind == "exploit" and j.target.strip() in fragile:
            j.status, j.message, j.done_at = "abgebrochen", "Ziel ist als fragil markiert.", now
            continue
        j.params_json = json.dumps(params)
        j.status, j.delivered_at = "laeuft", now
        out.append({"id": j.id, "kind": j.kind, "target": j.target, "params": params, "posture": j.posture})
    db.commit()
    return out


def _match_device(db: Session, tenant_id: int, host: str) -> Device | None:
    return db.query(Device).filter(Device.tenant_id == tenant_id, Device.address == host).first()


def apply_results(db: Session, probe: Probe, results) -> None:
    now = utcnow()
    for r in results if isinstance(results, list) else []:
        job = db.get(ScanJob, int(r.get("id", 0) or 0)) if str(r.get("id", "")).isdigit() else None
        if not job or job.probe_id != probe.id:
            continue
        for f in r.get("findings", []) if isinstance(r.get("findings"), list) else []:
            _store_finding(db, probe, job, f, now)
        for ex in r.get("exploits", []) if isinstance(r.get("exploits"), list) else []:
            db.add(ExploitRun(job_id=job.id, tenant_id=job.tenant_id, host=str(ex.get("host", ""))[:60],
                              port=int(ex.get("port", 0) or 0), module=str(ex.get("module", ""))[:200],
                              posture=job.posture, result=str(ex.get("result", ""))[:16],
                              detail=str(ex.get("detail", ""))[:2000], created_by=job.created_by))
        if r.get("done"):
            job.status = "fehler" if r.get("error") else "fertig"
            job.message = str(r.get("message", ""))[:1000]
            job.summary_json = json.dumps(r.get("summary", {}))[:4000]
            job.done_at = now
    db.commit()


def _store_finding(db: Session, probe: Probe, job: ScanJob, f: dict, now: datetime) -> None:
    host = str(f.get("host", ""))[:60]
    if not host:
        return
    cat = str(f.get("category", ""))[:24]
    title = str(f.get("title", ""))[:300]
    port = int(f.get("port", 0) or 0)
    row = (db.query(ScanFinding).filter_by(tenant_id=job.tenant_id, host=host, port=port, category=cat,
                                           title=title).first())
    if row is None:
        row = ScanFinding(tenant_id=job.tenant_id, host=host, port=port, category=cat, title=title,
                          first_seen=now)
        db.add(row)
    elif row.status == "resolved":
        row.status, row.resolved_at = "open", None
    row.probe_id = probe.id
    row.job_id = job.id
    row.proto = str(f.get("proto", "tcp"))[:8]
    row.service = str(f.get("service", ""))[:80]
    row.product = str(f.get("product", ""))[:200]
    row.version = str(f.get("version", ""))[:120]
    row.severity = f.get("severity") if f.get("severity") in SEVERITY_RANK else "info"
    row.detail = str(f.get("detail", ""))[:4000]
    cve = str(f.get("cve", "")).upper()
    row.cve_id = cve if re.fullmatch(r"CVE-\d{4}-\d{4,}", cve) else None
    dev = _match_device(db, job.tenant_id, host)
    row.device_id = dev.id if dev else None
    row.last_seen = now


def seen(db: Session, probe: Probe, body: dict, remote: str) -> None:
    probe.last_seen = utcnow()
    probe.hostname = str(body.get("hostname", probe.hostname))[:200]
    probe.version = str(body.get("version", probe.version))[:40]
    probe.remote_addr = remote[:80]
    if "networks" in body:
        probe.networks_json = json.dumps(clean_networks(body.get("networks")))
    if "caps" in body:
        probe.caps_json = json.dumps(clean_caps(body.get("caps")))
    db.commit()


def install(probe: Probe) -> dict:
    try:
        return json.loads(probe.install_json or "{}") or {"method": "unbekannt"}
    except ValueError:
        return {"method": "unbekannt"}
