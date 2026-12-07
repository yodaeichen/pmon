"""Wake-on-LAN über pmon-relays: Anmeldung, signierte Aufträge, Zuordnung zum richtigen Netz."""
import hashlib
import hmac
import ipaddress
import json
import secrets
from datetime import timedelta

from sqlalchemy.orm import Session

from .models import Device, Relay, RelayCode, WakeJob, utcnow
from .security import decrypt_json, encrypt_json

CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # ohne 0/O, 1/I
CODE_VALID = timedelta(hours=24)
JOB_VALID = timedelta(minutes=10)
ONLINE_WINDOW = timedelta(minutes=2)
SIGNED_FIELDS = ("id", "relay_id", "mac", "broadcast", "port", "expires", "nonce")


class RelayError(Exception):
    pass


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def norm_code(code: str) -> str:
    return "".join(c for c in (code or "").upper() if c.isalnum())


# ------------------------------------------------------------ Anmeldung
def new_code(db: Session, name: str, tenant_id: int, user: str) -> str:
    raw = "".join(secrets.choice(CODE_ALPHABET) for _ in range(12))
    db.add(RelayCode(code_hash=_sha(raw), name=name.strip()[:160] or "Relay", tenant_id=tenant_id,
                     created_by=user, expires_at=utcnow() + CODE_VALID))
    db.commit()
    return f"{raw[:4]}-{raw[4:8]}-{raw[8:]}"


def enroll(db: Session, code: str, hostname: str, version: str, networks, remote: str) -> dict:
    rc = db.query(RelayCode).filter(RelayCode.code_hash == _sha(norm_code(code))).first()
    if not rc or rc.used_at or rc.expires_at < utcnow():
        raise RelayError("Einmalcode ungültig, abgelaufen oder schon benutzt.")
    token = secrets.token_urlsafe(32)
    key = secrets.token_hex(32)
    relay = Relay(name=rc.name, tenant_id=rc.tenant_id, token_hash=_sha(token),
                  sign_key_enc=encrypt_json({"k": key}), enrolled_at=utcnow(), last_seen=utcnow(),
                  hostname=str(hostname)[:200], version=str(version)[:40], remote_addr=remote[:80],
                  networks_json=json.dumps(clean_networks(networks)))
    db.add(relay)
    db.flush()
    rc.used_at = utcnow()
    rc.relay_id = relay.id
    db.commit()
    return {"relay_id": relay.id, "token": token, "sign_key": key, "name": relay.name}


def authenticate(db: Session, relay_id, token: str) -> Relay | None:
    try:
        relay = db.get(Relay, int(relay_id))
    except (TypeError, ValueError):
        return None
    if not relay or not relay.enabled or not token:
        return None
    if not hmac.compare_digest(relay.token_hash, _sha(token)):
        return None
    return relay


def clean_networks(networks) -> list[dict]:
    out = []
    for n in networks if isinstance(networks, list) else []:
        try:
            net = ipaddress.IPv4Network(str(n.get("cidr")), strict=False)
            bc = str(ipaddress.IPv4Address(str(n.get("broadcast"))))
        except (ValueError, AttributeError):
            continue
        out.append({"iface": str(n.get("iface", ""))[:32], "cidr": str(net), "broadcast": bc,
                    "address": str(n.get("address", ""))[:40]})
    return out[:32]


def networks(relay: Relay) -> list[dict]:
    try:
        return json.loads(relay.networks_json or "[]")
    except ValueError:
        return []


def is_online(relay: Relay) -> bool:
    return bool(relay.last_seen and utcnow() - relay.last_seen < ONLINE_WINDOW)


def sign_key(relay: Relay) -> str:
    return decrypt_json(relay.sign_key_enc).get("k", "")


# ------------------------------------------------------------ Aufträge
def candidates(db: Session, device: Device) -> list[tuple[Relay, dict, bool]]:
    """Mögliche (Relay, Netz, passt_zur_IP) für ein Gerät – nur Relays desselben Kunden."""
    relays = db.query(Relay).filter(Relay.tenant_id == device.tenant_id, Relay.enabled.is_(True)).all()
    ip = None
    try:
        ip = ipaddress.IPv4Address((device.address or "").strip())
    except ValueError:
        pass
    out = []
    for r in relays:
        for n in networks(r):
            match = bool(ip and ip in ipaddress.IPv4Network(n["cidr"]))
            out.append((r, n, match))
    out.sort(key=lambda x: (not x[2], not is_online(x[0]), x[0].name))
    return out


def auto_target(db: Session, device: Device):
    c = candidates(db, device)
    matches = [x for x in c if x[2]]
    if len(matches) >= 1:
        return matches[0]
    if len(c) == 1:
        return c[0]
    return None


def create_job(db: Session, device: Device, relay: Relay, broadcast: str, user: str) -> WakeJob:
    if not device.mac:
        raise RelayError("Für dieses Gerät ist keine MAC-Adresse bekannt.")
    if relay.tenant_id != device.tenant_id:
        raise RelayError("Das Relay gehört zu einem anderen Kunden.")
    if not relay.enabled:
        raise RelayError("Das Relay ist gesperrt.")
    if broadcast not in {n["broadcast"] for n in networks(relay)}:
        raise RelayError("Dieses Netz meldet das Relay nicht.")
    job = WakeJob(relay_id=relay.id, device_id=device.id, mac=device.mac, broadcast=broadcast, port=9,
                  nonce=secrets.token_hex(16), expires_at=utcnow() + JOB_VALID, created_by=user)
    db.add(job)
    db.commit()
    return job


def canonical(payload: dict) -> bytes:
    return json.dumps({k: payload.get(k) for k in SIGNED_FIELDS}, sort_keys=True, separators=(",", ":")).encode()


def payload(job: WakeJob, key: str) -> dict:
    from calendar import timegm

    p = {"id": job.id, "relay_id": job.relay_id, "mac": job.mac, "broadcast": job.broadcast, "port": job.port,
         "expires": timegm(job.expires_at.timetuple()), "nonce": job.nonce}
    p["sig"] = hmac.new(bytes.fromhex(key), canonical(p), hashlib.sha256).hexdigest()
    return p


def expire_old(db: Session) -> None:
    now = utcnow()
    for j in db.query(WakeJob).filter(WakeJob.status.in_(("wartend", "abgeholt")), WakeJob.expires_at < now).all():
        j.status = "abgelaufen" if j.status == "wartend" else "fehler"
        j.message = j.message or ("Relay hat den Auftrag nicht rechtzeitig abgeholt."
                                  if j.status == "abgelaufen" else "Keine Rückmeldung vom Relay.")
        j.done_at = now
    db.commit()


def take_pending(db: Session, relay: Relay) -> list[dict]:
    expire_old(db)
    jobs = db.query(WakeJob).filter(WakeJob.relay_id == relay.id, WakeJob.status == "wartend").all()
    if not jobs:
        return []
    key = sign_key(relay)
    out = []
    for j in jobs:
        j.status, j.delivered_at = "abgeholt", utcnow()
        out.append(payload(j, key))
    db.commit()
    return out


def apply_results(db: Session, relay: Relay, results) -> None:
    for r in results if isinstance(results, list) else []:
        try:
            job = db.get(WakeJob, int(r.get("id")))
        except (TypeError, ValueError, AttributeError):
            continue
        if not job or job.relay_id != relay.id or job.status not in ("abgeholt", "wartend"):
            continue
        job.status = "gesendet" if r.get("status") == "gesendet" else "fehler"
        job.message = str(r.get("message", ""))[:500]
        job.done_at = utcnow()
    db.commit()


def seen(db: Session, relay: Relay, body: dict, remote: str) -> None:
    relay.last_seen = utcnow()
    relay.hostname = str(body.get("hostname", relay.hostname))[:200]
    relay.version = str(body.get("version", relay.version))[:40]
    relay.remote_addr = remote[:80]
    if "networks" in body:
        relay.networks_json = json.dumps(clean_networks(body.get("networks")))
    if isinstance(body.get("install"), dict):
        relay.install_json = json.dumps(clean_install(body["install"]))
    db.commit()


METHODS = {"linux": "Linux / Raspberry Pi", "proxmox-lxc": "Proxmox-Container", "docker": "Docker"}


def clean_install(info: dict) -> dict:
    import re

    out = {"method": info.get("method") if info.get("method") in METHODS else "unbekannt"}
    try:
        if info.get("ctid") is not None:
            out["ctid"] = int(info["ctid"])
    except (TypeError, ValueError):
        pass
    host = str(info.get("pve_host", ""))
    if re.fullmatch(r"[A-Za-z0-9.-]{1,63}", host):
        out["pve_host"] = host
    vlans = str(info.get("vlans", ""))
    if re.fullmatch(r"[0-9,=./]{0,200}", vlans):
        out["vlans"] = vlans
    cons = [c for c in info.get("nm_connections", []) if isinstance(c, str) and re.fullmatch(r"pmon-vlan\d{1,4}", c)]
    if cons:
        out["nm_connections"] = cons
    return out


def install(relay: Relay) -> dict:
    try:
        return json.loads(relay.install_json or "{}") or {"method": "unbekannt"}
    except ValueError:
        return {"method": "unbekannt"}
