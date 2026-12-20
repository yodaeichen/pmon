"""Durchlauftest ohne Internet: Action1, NVD, KEV, EPSS und OSV werden simuliert.

  python tests/smoke_test.py
"""
import json
import os
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="pmon-test-")
os.environ["SCHEDULER"] = "false"
os.environ["ADMIN_PASSWORD"] = "Test-Passwort-123"

# Pro-Lizenz: Testschlüsselpaar erzeugen, öffentlichen Schlüssel setzen
import base64 as _b64, json as _json, time as _time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as _K
_PRIV = _K.generate()
os.environ["PMON_LICENSE_PUBKEY"] = _b64.b64encode(_PRIV.public_key().public_bytes_raw()).decode()

def _sign_token(features, days=30, sub="octocat", tier="$15"):
    now = int(_time.time())
    payload = {"v": 1, "sub": sub, "tier": tier, "features": list(features), "iat": now,
               "exp": now + days * 86400}
    pb = _b64.urlsafe_b64encode(_json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()).rstrip(b"=").decode()
    sig = _b64.urlsafe_b64encode(_PRIV.sign(pb.encode())).rstrip(b"=").decode()
    return f"{pb}.{sig}"

import httpx  # noqa: E402

# ------------------------------------------------------------ Simulierte APIs
KEV = {"vulnerabilities": [{"cveID": "CVE-2024-1111", "dateAdded": "2024-05-01", "dueDate": "2024-05-22",
                            "knownRansomwareCampaignUse": "Known", "requiredAction": "Apply mitigations per vendor instructions.",
                            "vulnerabilityName": "7-Zip Remote Code Execution"}]}


def nvd_cve(cid, score, desc, cfg=None):
    return {"cve": {"id": cid, "published": "2024-04-01T10:00:00.000",
                    "descriptions": [{"lang": "en", "value": desc}],
                    "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
                        "baseScore": score, "baseSeverity": "CRITICAL" if score >= 9 else "HIGH",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
                    "weaknesses": [{"description": [{"lang": "en", "value": "CWE-787"}]}],
                    "references": [{"url": "https://example.org/advisory", "tags": ["Vendor Advisory"]}],
                    "configurations": cfg or []}}


STATE = {"second": False}


def handler(request: httpx.Request) -> httpx.Response:
    u = request.url
    path = u.path
    if u.host.endswith("action1.com"):
        if path.endswith("/oauth2/token"):
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        assert request.headers.get("authorization") == "Bearer tok"
        if path.endswith("/organizations"):
            return httpx.Response(200, json={"items": [{"id": "org1", "name": "Frisch Motorgeräte"}], "total_items": 1})
        if path.endswith("/endpoints/managed/org1"):
            if STATE.get("cancel"):
                from app import scanner as _sc

                _sc.request_cancel(STATE["cancel"])  # simuliert Klick auf „Abbrechen" während des Scans
            return httpx.Response(200, json={"items": [
                {"id": "ep1", "name": "PC-BUERO-01", "OS": "Windows 11 Pro", "last_seen": "2026-11-25T08:00:00Z",
                 "online_status": "ONLINE"},
                {"id": "ep2", "name": "PC-WERKSTATT", "OS": "Windows 10 Pro", "last_seen": "2026-10-01T08:00:00Z",
                 "online_status": "OFFLINE"}], "total_items": 2})
        if path.endswith("/vulnerabilities/org1"):
            assert u.params.get("remediation_status") == "All_except_control_applied"
            items = [{"cve_id": "CVE-2024-1111", "cvss_score": 9.8, "base_severity": "Critical",
                      "remediation_status": "Overdue"},
                     {"cve_id": "CVE-2015-0319", "cvss_score": 9.8, "base_severity": "Critical",
                      "remediation_status": "Overdue"}]
            if not STATE["second"]:
                items.append({"cve_id": "CVE-2024-2222", "cvss_score": 5.3, "base_severity": "Medium",
                              "remediation_status": "Due later"})
            return httpx.Response(200, json={"items": items, "total_items": len(items)})
        if path.endswith("/CVE-2015-0319/endpoints"):
            STATE["calls_500"] = STATE.get("calls_500", 0) + 1
            return httpx.Response(500, json={"error": "internal"})
        if path.endswith("/CVE-2024-1111/endpoints") and STATE.get("limit_left", 0) > 0:
            STATE["limit_left"] -= 1
            return httpx.Response(429, json={"retry_after": 1})
        if path.endswith("/CVE-2024-1111/endpoints"):
            return httpx.Response(200, json={"items": [{"endpoint_id": "ep1", "endpoint_name": "PC-BUERO-01",
                "software": [{"product_name": "7-Zip", "versions": [{"version": "23.01"}],
                              "available_updates": [{"name": "7-Zip 24.08 (x64)"}]}]}], "total_items": 1})
        if path.endswith("/CVE-2024-2222/endpoints"):
            return httpx.Response(200, json={"items": [{"endpoint_id": "ep2", "endpoint_name": "PC-WERKSTATT",
                "software": [{"product_name": "Notepad++", "versions": [{"version": "8.5"}], "available_updates": []}]}]})
        if "/apps/org1/data/" in path:
            return httpx.Response(200, json={"items": [{"name": "7-Zip", "version": "23.01", "vendor": "Igor Pavlov"}],
                                             "total_items": 1})
        return httpx.Response(404)
    if u.host == "www.cisa.gov":
        return httpx.Response(200, json=KEV)
    if u.host == "api.first.org":
        ids = u.params.get("cve", "").split(",")
        return httpx.Response(200, json={"data": [{"cve": c, "epss": "0.42" if c == "CVE-2024-1111" else "0.003",
                                                   "percentile": "0.97"} for c in ids]})
    if u.host == "services.nvd.nist.gov":
        if u.params.get("virtualMatchString", "").startswith("cpe:2.3:o:synology:diskstation_manager"):
            assert u.params["versionStart"] == "7.2.1-69057-5"
            cfg = [{"nodes": [{"cpeMatch": [{"vulnerable": True,
                    "criteria": "cpe:2.3:o:synology:diskstation_manager:*:*:*:*:*:*:*:*",
                    "versionEndExcluding": "7.2.2-72806"}]}]}]
            return httpx.Response(200, json={"totalResults": 1, "resultsPerPage": 1,
                                             "vulnerabilities": [nvd_cve("CVE-2024-3333", 8.1, "DSM flaw.", cfg)]})
        if u.params.get("virtualMatchString"):
            return httpx.Response(200, json={"totalResults": 0, "resultsPerPage": 0, "vulnerabilities": []})
        cid = u.params.get("cveId")
        return httpx.Response(200, json={"vulnerabilities": [nvd_cve(cid, 9.8 if cid.endswith("1111") else 6.5,
                                                                     f"Description of {cid}.")]})
    if u.host == "api.osv.dev":
        if path.endswith("/querybatch"):
            body = json.loads(request.content)
            res = []
            for q in body["queries"]:
                assert q["package"]["ecosystem"] == "Debian:12"
                res.append({"vulns": [{"id": "DSA-5555-1"}]} if q["package"]["name"] == "openssl" else {})
            return httpx.Response(200, json={"results": res})
        if path.endswith("/vulns/DSA-5555-1"):
            return httpx.Response(200, json={"id": "DSA-5555-1", "aliases": ["CVE-2024-4444"], "affected": [
                {"package": {"name": "openssl", "ecosystem": "Debian:12"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.15-1~deb12u1"}]}]}]})
    return httpx.Response(404)


transport = httpx.MockTransport(handler)

from app.collectors import action1, linux, nas  # noqa: E402

action1.wait = lambda seconds, should_stop=None: should_stop() if should_stop else None  # nicht warten
from app.enrich import feeds  # noqa: E402

action1._transport = transport
feeds._transport = transport
_orig_nvd_init = feeds.Nvd.__init__


def _fast_nvd_init(self, api_key=None, should_stop=None):
    _orig_nvd_init(self, api_key, should_stop)
    self.delay = 0


feeds.Nvd.__init__ = _fast_nvd_init

# --- SSH simulieren
SYNO = {
    "version": 'majorversion="7"\nminorversion="2"\nproductversion="7.2.1"\nbuildnumber="69057"\nsmallfixnumber="5"',
    "hw": "DS920+", "synoinfo": 'unique="synology_geminilake_920+"', "hostname": "nas-frisch",
    "packages": "== /var/packages/SurveillanceStation/INFO\npackage=\"SurveillanceStation\"\nversion=\"9.2.0-11289\"\n"
                "displayname=\"Surveillance Station\"\n== /var/packages/HyperBackup/INFO\npackage=\"HyperBackup\"\nversion=\"4.1.0-3718\"",
}
DEB = {
    "osrelease": 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"',
    "hostname": "pve-eichen", "machineid": "abc123", "mac": "bc:24:11:aa:bb:cc", "pve": "pve-manager/8.2.4/faa83925 (running kernel: 6.8.8-2-pve)",
    "dpkg": "ii \topenssl\t3.0.14-1~deb12u2\topenssl\t3.0.14-1~deb12u2\nii \tlibssl3\t3.0.14-1~deb12u2\topenssl\t3.0.14-1~deb12u2\n"
            "ii \tbash\t5.2.15-2+b7\tbash\t5.2.15-2",
}


def fake_ssh(config, secrets, sections, timeout=20):
    data = SYNO if "packages" in sections else DEB
    return {k: data.get(k, "") for k in sections}, "ssh-ed25519 AAAATESTKEY"


nas.run_sections = fake_ssh
linux.run_sections = fake_ssh

# ------------------------------------------------------------ Test
from fastapi.testclient import TestClient  # noqa: E402

from app import scanner  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Cve, Device, Finding, Source  # noqa: E402


def csrf(html: str) -> str:
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    assert m, "kein CSRF-Token"
    return m.group(1)


def main():
    with TestClient(app, base_url="https://pmon.test") as c:
        r = c.get("/", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"].startswith("/login"), r.status_code
        r = c.get("/login")
        tok = csrf(r.text)
        r = c.post("/login", data={"username": "admin", "password": "falsch", "csrf": tok})
        assert r.status_code == 401
        r = c.post("/login", data={"username": "admin", "password": "Test-Passwort-123", "csrf": tok},
                   follow_redirects=False)
        assert r.status_code == 303, r.text
        assert "secure" in r.headers.get("set-cookie", "").lower(), "Cookie ohne Secure trotz HTTPS"
        r = c.get("/")
        assert r.status_code == 200 and "Sicherheitslage" in r.text
        tok = csrf(r.text)

        # Kunde für NAS/Linux
        r = c.post("/kunden", data={"name": "LG Eichen", "csrf": tok})
        assert r.status_code == 200 and "LG Eichen" in r.text

        # Quellen anlegen
        r = c.post("/quellen/speichern", data={"kind": "action1", "name": "Action1 EU", "region": "eu",
                   "client_id": "id", "client_secret": "geheim", "only_open": "on", "inventory": "on",
                   "enabled": "on", "interval_minutes": "60", "csrf": tok})
        assert r.status_code == 200 and "gespeichert" in r.text, r.text[:400]
        db = SessionLocal()
        from app.models import Tenant

        eichen = db.query(Tenant).filter_by(name="LG Eichen").one()
        db.close()
        r = c.post("/quellen/speichern", data={"kind": "synology", "name": "NAS", "host": "10.0.0.5", "port": "22",
                   "username": "pmon", "password": "x", "tenant_id": str(eichen.id), "csrf": tok})
        assert "gespeichert" in r.text
        r = c.post("/quellen/speichern", data={"kind": "linux", "name": "PVE", "host": "10.0.0.2", "port": "22",
                   "username": "pmon", "password": "x", "tenant_id": str(eichen.id), "csrf": tok})
        assert "gespeichert" in r.text
        r = c.post("/quellen/speichern", data={"kind": "linux", "name": "Ohne Kunde", "host": "10.0.0.3",
                   "username": "pmon", "password": "x", "csrf": tok})
        assert "Bitte einen Kunden zuordnen" in r.text

        db = SessionLocal()
        ids = [s.id for s in db.query(Source).order_by(Source.id).all()]
        db.close()
        for sid in ids:
            scanner.run_source(sid)
        db = SessionLocal()
        for s in db.query(Source).all():
            assert s.last_status == "ok", (s.name, s.last_message)
        a1 = db.query(Source).filter_by(kind="action1").one()
        assert "CVE-2015-0319" in a1.last_message and "Serverfehler" in a1.last_message, a1.last_message
        assert STATE["calls_500"] == 6, STATE  # je 3 Versuche mit Seitengröße 200 und 50
        names = sorted(d.name for d in db.query(Device).all())
        assert names == ["PC-BUERO-01", "PC-WERKSTATT", "nas-frisch", "pve-eichen"], names
        assert db.query(Tenant).filter_by(action1_org_id="org1").count() == 1
        cve = db.get(Cve, "CVE-2024-1111")
        assert cve.kev and cve.epss == 0.42 and cve.description.startswith("Description"), vars(cve)
        f_dsm = db.query(Finding).filter_by(cve_id="CVE-2024-3333").one()
        assert f_dsm.product == "DSM" and f_dsm.fixed_version == "ab 7.2.2-72806", (f_dsm.product, f_dsm.fixed_version)
        f_ssl = db.query(Finding).filter_by(cve_id="CVE-2024-4444").one()
        assert f_ssl.product == "openssl" and f_ssl.fixed_version == "3.0.15-1~deb12u1"
        pve = db.query(Device).filter_by(name="pve-eichen").one()
        assert pve.kind == "proxmox"
        syn = db.query(Source).filter_by(kind="synology").one()
        assert json.loads(syn.config_json)["host_key"] == "ssh-ed25519 AAAATESTKEY"
        db.close()

        # Seiten
        r = c.get("/")
        assert "CVE-2024-1111" in r.text and "Frisch Motorgeräte" in r.text and "Aktiv ausgenutzt" in r.text
        r = c.get("/schwachstellen?prio=sofort")
        assert "CVE-2024-1111" in r.text and "CVE-2024-2222" not in r.text
        r = c.get("/schwachstellen/CVE-2024-1111")
        assert "7-Zip 24.08" in r.text and "Ransomware" in r.text and "Action1" in r.text
        r = c.get("/schwachstellen/CVE-2024-3333")
        assert "Systemsteuerung → Aktualisieren" in r.text and "Synology Security Advisories" in r.text
        r = c.get("/schwachstellen/CVE-2024-4444")
        assert "apt full-upgrade" in r.text
        db = SessionLocal()
        did = db.query(Device).filter_by(name="nas-frisch").one().id
        db.close()
        r = c.get(f"/geraete/{did}")
        assert "Surveillance Station" in r.text and "DS920+" in r.text
        for url in ("/geraete", "/kunden", "/quellen", "/quellen/neu", "/quellen/neu?typ=qnap", f"/quellen/{ids[0]}",
                    "/protokoll", "/einstellungen", "/benutzer", "/konto"):
            r = c.get(url)
            assert r.status_code == 200, (url, r.status_code, r.text[:300])
        r = c.get("/export/schwachstellen.csv")
        assert r.status_code == 200 and "CVE-2024-1111" in r.text and "Frisch" in r.text

        # Zweiter Lauf: CVE-2024-2222 verschwindet → behoben
        STATE["second"] = True
        scanner.run_source(ids[0])
        db = SessionLocal()
        resolved = [f.cve_id for f in db.query(Finding).filter_by(status="resolved").all()]
        assert resolved == ["CVE-2024-2222"], resolved
        db.close()

        # Rate-Limit: zweimal 429, dann klappt es
        STATE["limit_left"] = 2
        scanner.run_source(ids[0])
        db = SessionLocal()
        a1 = db.get(Source, ids[0])
        assert a1.last_status == "ok" and "2× gedrosselt" in a1.last_message, a1.last_message
        db.close()
        # Dauerhaft 429 → verständliche Fehlermeldung
        STATE["limit_left"] = 100
        scanner.run_source(ids[0])
        db = SessionLocal()
        a1 = db.get(Source, ids[0])
        assert a1.last_status == "fehler" and "dauerhaft" in a1.last_message, a1.last_message
        db.close()
        STATE["limit_left"] = 0

        # Abbrechen während der Abfrage
        db = SessionLocal()
        open_before = db.query(Finding).filter_by(status="open").count()
        db.close()
        STATE["cancel"] = ids[0]
        scanner.run_source(ids[0])
        STATE["cancel"] = None
        db = SessionLocal()
        a1 = db.get(Source, ids[0])
        assert a1.last_status == "abgebrochen" and "Abfrage der Quelle" in a1.last_message, a1.last_message
        from app.models import ScanRun

        last = db.query(ScanRun).filter_by(source_id=ids[0]).order_by(ScanRun.id.desc()).first()
        assert last.status == "abgebrochen" and last.finished
        assert db.query(Finding).filter_by(status="open").count() == open_before
        db.close()
        r = c.get("/quellen")
        assert "abgebrochen" in r.text
        r = c.post(f"/quellen/{ids[0]}/abbrechen", data={"csrf": tok})
        assert "läuft gerade kein Scan" in r.text
        # Hängende Läufe nach Neustart aufräumen
        db = SessionLocal()
        db.add(ScanRun(source_id=ids[1], status="laeuft"))
        db.get(Source, ids[1]).last_status = "laeuft"
        db.commit()
        db.close()
        scanner.cleanup_stale()
        db = SessionLocal()
        assert db.query(ScanRun).filter_by(status="laeuft").count() == 0
        assert db.get(Source, ids[1]).last_status == "abgebrochen"
        db.close()

        # ---------------- Fernstart über pmon-relay
        import importlib.util

        spec = importlib.util.spec_from_file_location("pmon_relay", ROOT / "relay" / "pmon-relay.py")
        relay_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(relay_mod)
        db = SessionLocal()
        pve = db.query(Device).filter_by(name="pve-eichen").one()
        assert pve.mac == "BC:24:11:AA:BB:CC", pve.mac
        pve_id, frisch_dev = pve.id, db.query(Device).filter_by(name="PC-BUERO-01").one().id
        db.close()
        r = c.get(f"/geraete/{pve_id}")
        assert "Fernstart" in r.text and "noch kein Relay" in r.text
        r = c.post("/relays/neu", data={"name": "Eichen Gerätehaus", "tenant_id": str(eichen.id), "csrf": tok})
        m = re.search(r"<b>([A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4})</b>", r.text)
        assert m and "relay/install.sh" in r.text and "--network host" in r.text, r.text[:500]
        code = m.group(1)
        nets = [{"iface": "eth0", "cidr": "10.0.0.0/24", "broadcast": "10.0.0.255", "address": "10.0.0.9"}]
        r = c.post("/relay/api/v1/enroll", json={"code": "FALSCH-CODE-1234", "hostname": "x", "networks": nets})
        assert r.status_code == 403
        r = c.post("/relay/api/v1/enroll", json={"code": code.lower(), "hostname": "pi-eichen", "version": "1.0.0",
                                                 "networks": nets})
        assert r.status_code == 200, r.text
        cred = r.json()
        assert c.post("/relay/api/v1/enroll", json={"code": code, "networks": nets}).status_code == 403  # verbraucht
        hdr = {"Authorization": "Bearer " + cred["token"], "X-Relay-Id": str(cred["relay_id"])}
        assert c.post("/relay/api/v1/poll", json={"no_wait": True},
                      headers={"Authorization": "Bearer falsch", "X-Relay-Id": str(cred["relay_id"])}).status_code == 401
        r = c.post("/relay/api/v1/poll", json={"no_wait": True, "networks": nets, "version": "1.0.0"}, headers=hdr)
        assert r.status_code == 200 and r.json()["jobs"] == []
        # Gerät pve-eichen hat die Adresse 10.0.0.2 → Netz 10.0.0.0/24 passt automatisch
        db = SessionLocal()
        db.get(Device, pve_id).address = "10.0.0.2"
        db.commit()
        db.close()
        r = c.get(f"/geraete/{pve_id}")
        assert "Automatisch: Eichen Gerätehaus – 10.0.0.0/24" in r.text, r.text[r.text.find("Fernstart"):][:800]
        r = c.post(f"/geraete/{pve_id}/einschalten", data={"target": "auto", "csrf": tok})
        assert "Weckauftrag an „Eichen Gerätehaus“" in r.text, r.text[:300]
        r = c.post("/relay/api/v1/poll", json={"no_wait": True}, headers=hdr)
        jobs = r.json()["jobs"]
        assert len(jobs) == 1 and jobs[0]["mac"] == "BC:24:11:AA:BB:CC" and jobs[0]["broadcast"] == "10.0.0.255"
        job = jobs[0]
        local = [{"broadcast": "10.0.0.255"}]
        assert relay_mod.check_job(job, cred["relay_id"], cred["sign_key"], {}, local) is None
        assert "Signatur" in relay_mod.check_job({**job, "mac": "11:22:33:44:55:66"}, cred["relay_id"], cred["sign_key"], {}, local)
        assert "Signatur" in relay_mod.check_job(job, cred["relay_id"], "00" * 32, {}, local)
        assert "bereits" in relay_mod.check_job(job, cred["relay_id"], cred["sign_key"], {job["nonce"]: job["expires"]}, local)
        assert "Netzen" in relay_mod.check_job(job, cred["relay_id"], cred["sign_key"], {}, [{"broadcast": "192.168.1.255"}])
        assert "abgelaufen" in relay_mod.check_job(job, cred["relay_id"], cred["sign_key"], {}, local, now=job["expires"] + 999)
        assert relay_mod.check_job(job, 999, cred["sign_key"], {}, local) is not None
        # zweite Abfrage liefert den Auftrag nicht erneut
        assert c.post("/relay/api/v1/poll", json={"no_wait": True}, headers=hdr).json()["jobs"] == []
        r = c.post("/relay/api/v1/poll", json={"no_wait": True, "results": [
            {"id": job["id"], "status": "gesendet", "message": "Magic Packet gesendet"}]}, headers=hdr)
        r = c.get(f"/geraete/{pve_id}")
        assert "gesendet" in r.text and "Magic Packet gesendet" in r.text
        r = c.get("/relays")
        assert "Eichen Gerätehaus" in r.text and "verbunden" in r.text and "10.0.0.0/24" in r.text
        # Relay eines Kunden weckt keine Geräte anderer Kunden
        r = c.post(f"/geraete/{frisch_dev}/einschalten", data={"target": f"{cred['relay_id']}|10.0.0.255", "csrf": tok})
        assert "anderen Kunden" in r.text or "keine MAC" in r.text, r.text[:300]
        r = c.post(f"/geraete/{frisch_dev}/mac", data={"mac": "aa-bb-cc-dd-ee-ff", "csrf": tok})
        assert "AA:BB:CC:DD:EE:FF gespeichert" in r.text
        r = c.post(f"/geraete/{frisch_dev}/einschalten", data={"target": f"{cred['relay_id']}|10.0.0.255", "csrf": tok})
        assert "anderen Kunden" in r.text, r.text[:300]
        # Fremdes Netz wird abgelehnt
        r = c.post(f"/geraete/{pve_id}/einschalten", data={"target": f"{cred['relay_id']}|192.168.99.255", "csrf": tok})
        assert "meldet das Relay nicht" in r.text
        # Öffentliche Relay-Adresse zeigt nur die Relay-Schnittstelle
        assert c.get("/", headers={"host": "relay.mbit.solutions"}).status_code == 404
        assert c.get("/login", headers={"host": "relay.mbit.solutions"}).status_code == 404
        assert c.post("/relay/api/v1/poll", json={"no_wait": True},
                      headers={**hdr, "host": "relay.mbit.solutions"}).status_code == 200
        # Installationsart melden → passender Deinstallationsbefehl
        c.post("/relay/api/v1/poll", json={"no_wait": True, "install": {
            "method": "proxmox-lxc", "ctid": 151, "pve_host": "prox", "vlans": "20,30=10.0.30.5/24"}}, headers=hdr)
        r = c.get("/relays")
        assert "Proxmox-Container 151" in r.text and "Deinstallieren" in r.text
        r = c.get(f"/relays/{cred['relay_id']}/deinstallieren")
        assert "CTID=151 bash -c" in r.text and "relay/uninstall.sh" in r.text and "auf prox" in r.text, r.text[:600]
        c.post("/relay/api/v1/poll", json={"no_wait": True, "install": {
            "method": "linux", "nm_connections": ["pmon-vlan20", "evil;rm -rf /"]}}, headers=hdr)
        r = c.get(f"/relays/{cred['relay_id']}/deinstallieren")
        assert "uninstall.sh | bash" in r.text and "pmon-vlan20" in r.text and "evil" not in r.text
        c.post("/relay/api/v1/poll", json={"no_wait": True, "install": {"method": "$(reboot)", "ctid": "x"}}, headers=hdr)
        r = c.get(f"/relays/{cred['relay_id']}/deinstallieren")
        assert "nicht bekannt" in r.text and "reboot" not in r.text
        r = c.post("/relays/neu", data={"name": "Test", "tenant_id": str(eichen.id), "csrf": tok})
        assert "relay/proxmox-install.sh" in r.text and "PMON_RELAY_METHOD=docker" in r.text

        # Sperren
        r = c.post(f"/relays/{cred['relay_id']}", data={"name": "Eichen Gerätehaus", "csrf": tok})
        assert "gesperrt" in r.text
        assert c.post("/relay/api/v1/poll", json={"no_wait": True}, headers=hdr).status_code == 401

        # Risiko akzeptieren
        db = SessionLocal()
        fid = db.query(Finding).filter_by(cve_id="CVE-2024-4444").one().id
        db.close()
        r = c.post(f"/funde/{fid}/status", data={"status": "accepted", "note": "Gerät ausgemustert", "csrf": tok})
        assert "akzeptiert" in r.text.lower()

        # ---------------- Interner Scanner (pmon-probe)
        import importlib.util as _ilu
        pspec = _ilu.spec_from_file_location("pmon_probe", ROOT / "probe" / "pmon-probe.py")
        pmod = _ilu.module_from_spec(pspec); pspec.loader.exec_module(pmod)

        r = c.get("/scanner"); assert r.status_code == 200 and "Interner Scanner" in r.text
        # Probe anlegen + anmelden (mit Fähigkeiten inkl. exploit zum Test des Gatings)
        r = c.post("/scanner/probes/neu", data={"name": "Eichen Serverraum", "tenant_id": str(eichen.id), "csrf": tok})
        pcode = re.search(r"<b>([A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4})</b>", r.text).group(1)
        assert "probe/proxmox-install.sh" in r.text and "keine Scan-Freigabe" in r.text  # Warnung, da noch keine Freigabe
        pnets = [{"iface": "eth0", "cidr": "10.0.0.0/24", "address": "10.0.0.9"}]
        r = c.post("/probe/api/v1/enroll", json={"code": pcode, "hostname": "probe-eichen", "version": "1.1.0",
                                                 "networks": pnets, "caps": ["discovery", "ports", "tls", "exploit"]})
        assert r.status_code == 200, r.text
        pcred = r.json(); phdr = {"Authorization": "Bearer " + pcred["token"], "X-Probe-Id": str(pcred["probe_id"])}
        assert c.post("/probe/api/v1/enroll", json={"code": pcode, "networks": pnets}).status_code == 403  # verbraucht

        # Ohne Scan-Freigabe: aktiver Scan wird abgelehnt
        r = c.post("/scanner/scan", data={"pid": str(pcred["probe_id"]), "kind": "discovery",
                                          "target": "10.0.0.0/24", "csrf": tok})
        assert "Scan-Freigabe" in r.text, r.text[r.text.find("flash"):][:200]
        # Freigabe erteilen + Exploit-Stufe setzen
        r = c.post("/kunden", data={"tid": str(eichen.id), "name": "LG Eichen", "scan_consent": "on",
                                    "scan_window": "", "exploit_posture": "manual", "csrf": tok})
        assert "gespeichert" in r.text
        # Jetzt klappt der Discovery-Scan
        r = c.post("/scanner/scan", data={"pid": str(pcred["probe_id"]), "kind": "ports",
                                          "target": "10.0.0.0/24", "csrf": tok})
        assert "übergeben" in r.text
        # pve-eichen (10.0.0.2) als fragil markieren → aus aktivem Scan ausgeschlossen
        r = c.post(f"/geraete/{pve_id}/fragil", data={"fragile": "on", "reason": "Alarmierung", "csrf": tok})
        assert "fragil" in r.text
        # Exploit-Gating: Stufe manual → sofort erlaubt, geplant verboten; gegen fragiles Gerät verboten
        db = SessionLocal(); probe = db.get(__import__("app.models", fromlist=["Probe"]).Probe, pcred["probe_id"])
        from app import probe as pbmod
        from app.models import Tenant as _T
        t = db.get(_T, eichen.id)
        try:
            pbmod.create_scan_job(db, probe, "exploit", "10.0.0.50", "admin", licensed={"exploit"}); okmanual = True
        except pbmod.ProbeError: okmanual = False
        assert okmanual, "Exploit auf Knopfdruck muss bei Stufe manual gehen"
        import datetime as _dt
        try:
            pbmod.create_scan_job(db, probe, "exploit", "10.0.0.50", "admin", licensed={"exploit"},
                                  scheduled_for=_dt.datetime(2099, 1, 1)); sched_ok = True
        except pbmod.ProbeError: sched_ok = False
        assert not sched_ok, "Geplanter Exploit darf bei manual NICHT gehen"
        try:
            pbmod.create_scan_job(db, probe, "exploit", "10.0.0.2", "admin", licensed={"exploit"}); frag_ok = True
        except pbmod.ProbeError: frag_ok = False
        assert not frag_ok, "Exploit gegen fragiles Gerät muss abgelehnt werden"
        # aktiver Ports-Scan: fragile IP landet in exclude
        job = pbmod.create_scan_job(db, probe, "ports", "10.0.0.0/24", "admin")
        assert "10.0.0.2" in json.loads(job.params_json)["exclude"]
        job = pbmod.create_scan_job(db, probe, "discovery", "10.0.0.0/24", "admin")
        assert "10.0.0.2" in json.loads(job.params_json)["exclude"], "auch die Gerätesuche lässt fragile Geräte aus"
        # Alte Probe: kein Auftrag, weil sie fragile Geräte trotzdem ansprechen würde
        probe.version = "1.0.0"; db.commit()
        for kind in ("ports", "discovery"):
            try:
                pbmod.create_scan_job(db, probe, kind, "10.0.0.0/24", "admin"); old_ok = True
            except pbmod.ProbeError as exc: old_ok = "pmon-probe-update" not in str(exc)
            assert not old_ok, "alte Probe darf mit fragilen Geräten nicht scannen"
        assert pbmod.due_jobs(db, probe) == [], "alte Probe bekommt auch wartende Aufträge nicht"
        probe.version = "1.1.0"; db.commit()
        pbmod.create_scan_job(db, probe, "ports", "10.0.0.0/24", "admin")
        # nmap selbst muss die Adressen auslassen
        _calls, _run = [], pmod.subprocess.run
        pmod.subprocess.run = lambda cmd, **k: (_calls.append(cmd), __import__("types").SimpleNamespace(stdout=""))[1]
        _res = pmod._resolve
        pmod._resolve = lambda n: {"10.0.0.7"} if n == "fme.lan" else (_ for _ in ()).throw(OSError())
        try:
            for kind in ("ports", "discovery"):
                _calls.clear()
                out = pmod.run_job({"id": 1, "kind": kind, "target": "10.0.0.0/24", "params": {"exclude": ["10.0.0.2", "fme.lan"]}})
                assert not out.get("error") and _calls[0][_calls[0].index("--exclude") + 1] == "10.0.0.2,10.0.0.7", _calls
                assert _calls[0].index("--exclude") < _calls[0].index("--")
            _calls.clear()
            out = pmod.run_job({"id": 1, "kind": "ports", "target": "10.0.0.0/24", "params": {"exclude": ["weg.lan"]}})
            assert out["error"] and "Nicht gescannt" in out["message"] and not _calls, "im Zweifel nicht scannen"
            assert pmod._excluded("fme.lan", {"10.0.0.7"}) and not pmod._excluded("10.0.0.8", {"10.0.0.7"})
        finally:
            pmod.subprocess.run, pmod._resolve = _run, _res
        # Zeitfenster und geplante Scans in Ortszeit
        t.scan_window = "02:00-05:00"
        assert pbmod.in_window(t, _dt.datetime(2026, 1, 10, 1, 30)) and not pbmod.in_window(t, _dt.datetime(2026, 1, 10, 4, 30))
        assert pbmod.in_window(t, _dt.datetime(2026, 7, 10, 0, 30))
        t.scan_window = ""
        assert pbmod.local_to_utc(_dt.datetime(2026, 7, 10, 2, 0)) == _dt.datetime(2026, 7, 10, 0, 0)
        # Anmeldesperre hält auch bei wechselnder Absenderadresse
        from app.security import LoginThrottle
        th = LoginThrottle()
        for i in range(30): th.fail("Admin", f"1.2.3.{i}")
        assert th.blocked("admin", "9.9.9.9") and not th.blocked("anderer", "9.9.9.9")
        db.close()
        # ----- Lizenz-Gating (Pro) -----
        # Ohne Token: exploit/greenbone werden über die Route als Pro-Funktion abgelehnt
        c.post("/kunden", data={"tid": str(eichen.id), "name": "LG Eichen", "scan_consent": "on",
                                "exploit_posture": "auto", "csrf": tok})
        r = c.post("/scanner/scan", data={"pid": str(pcred["probe_id"]), "kind": "exploit",
                                          "target": "10.0.0.50", "csrf": tok})
        assert "Pro-Funktion" in r.text, "Ohne Token muss Exploit als Pro-Funktion gesperrt sein"
        # Direkt in der Logik: greenbone ohne Lizenz gesperrt, mit Lizenz erlaubt (Fähigkeit vorausgesetzt)
        _db = SessionLocal(); _pb = _db.get(__import__("app.models", fromlist=["Probe"]).Probe, pcred["probe_id"])
        _pb.caps_json = json.dumps(["discovery", "ports", "tls", "greenbone", "exploit"]); _db.commit()
        try:
            pbmod.create_scan_job(_db, _pb, "greenbone", "10.0.0.0/24", "admin", licensed=set()); _gb_free = True
        except pbmod.ProbeError: _gb_free = False
        assert not _gb_free, "Greenbone ohne Lizenz muss gesperrt sein"
        gj = pbmod.create_scan_job(_db, _pb, "greenbone", "10.0.0.0/24", "admin", licensed={"greenbone"})
        assert gj.kind == "greenbone", "Greenbone mit Lizenz muss durchlaufen"
        _db.close()
        # Verfälschter Token schaltet nichts frei
        import app.license as _lic
        _bad = _sign_token(["exploit"]); _bad = _bad[:-4] + ("AAAA" if _bad[-4:] != "AAAA" else "BBBB")
        assert _lic.status(_bad)["active"] is False, "Verfälschter Token darf nicht aktiv sein"
        # Abgelaufener Token ist inaktiv
        assert _lic.status(_sign_token(["exploit"], days=-1))["active"] is False, "Abgelaufener Token inaktiv"

        # Pro-Token hinterlegen (sonst greift zuerst die Lizenzsperre in den Routentests)
        from app import settings_store as _ss
        _db = SessionLocal(); _ss.set_many(_db, {"pro_token": _sign_token(["greenbone", "exploit", "ai-compliance"])}); _db.close()
        # Stufe safe → Exploit komplett verboten (über die Route)
        c.post("/kunden", data={"tid": str(eichen.id), "name": "LG Eichen", "scan_consent": "on",
                                "exploit_posture": "safe", "csrf": tok})
        r = c.post("/scanner/scan", data={"pid": str(pcred["probe_id"]), "kind": "exploit",
                                          "target": "10.0.0.50", "csrf": tok})
        assert "nicht erlaubt" in r.text
        # Probe ohne exploit-Fähigkeit lehnt exploit ab (unabhängig von Stufe)
        c.post("/kunden", data={"tid": str(eichen.id), "name": "LG Eichen", "scan_consent": "on",
                                "exploit_posture": "auto", "csrf": tok})
        db = SessionLocal(); probe = db.get(__import__("app.models", fromlist=["Probe"]).Probe, pcred["probe_id"])
        probe.caps_json = json.dumps(["discovery", "ports", "tls"]); db.commit()
        try:
            pbmod.create_scan_job(db, probe, "exploit", "10.0.0.50", "admin", licensed={"exploit"}); cap_ok = True
        except pbmod.ProbeError: cap_ok = False
        assert not cap_ok, "Ohne exploit-Fähigkeit kein Exploit"
        probe.caps_json = json.dumps(["discovery", "ports", "tls", "exploit"]); db.commit(); db.close()

        # poll liefert Aufträge, Agent-Logik läuft, Ergebnisse landen in pmon
        r = c.post("/probe/api/v1/poll", json={"version": "1.1.0", "networks": pnets,
                                               "caps": ["discovery", "ports", "tls"]}, headers=phdr)
        got = r.json()["jobs"]; assert any(j["kind"] == "ports" for j in got), got
        # Agent verarbeitet einen ports-Job mit gemocktem nmap
        import unittest.mock as _mock
        xml = ('<nmaprun><host><status state="up"/><address addr="10.0.0.50" addrtype="ipv4"/>'
               '<ports><port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port>'
               '</ports></host></nmaprun>')
        portsjob = next(j for j in got if j["kind"] == "ports")
        with _mock.patch.object(pmod, "_nmap", return_value=xml):
            result = pmod.run_job(portsjob)
        assert result["findings"][0]["severity"] == "hoch"
        r = c.post("/probe/api/v1/poll", json={"results": [result]}, headers=phdr)
        r = c.get("/scanner")
        assert "Telnet" in r.text and "10.0.0.50" in r.text
        # Fund erscheint auch auf der Geräteseite nicht (anderer Host) – aber Ports-Scan-Fund für pve? n/a
        # Host-Sperre: /scanner nicht über relay-Host, /probe/api schon
        assert c.get("/scanner", headers={"host": "relay.mbit.solutions"}).status_code == 404
        assert c.post("/probe/api/v1/poll", json={}, headers={**phdr, "host": "relay.mbit.solutions"}).status_code == 200
        # Leser darf nicht an den Scanner
        # (wird weiter unten mit dem Leser-Konto geprüft)

        # Einstellungen
        r = c.post("/einstellungen", data={"smtp_host": "mail.example.org", "smtp_port": "587", "notify_enabled": "on",
                   "notify_min_priority": "hoch", "stale_days": "7", "nvd_api_key": "abc", "csrf": tok})
        assert "gespeichert" in r.text and "Leer lassen = unverändert" in r.text

        # Leser mit nur LG Eichen
        r = c.post("/benutzer", data={"username": "kunde", "role": "leser", "password": "Kunde-Passwort-1",
                   "tenants": str(eichen.id), "is_active": "on", "csrf": tok})
        assert "gespeichert" in r.text
        r = c.post("/logout", data={"csrf": tok})
        r = c.get("/login")
        tok2 = csrf(r.text)
        r = c.post("/login", data={"username": "kunde", "password": "Kunde-Passwort-1", "csrf": tok2})
        assert r.status_code == 200 and "LG Eichen" in r.text and "Frisch" not in r.text
        assert "CVE-2024-1111" not in c.get("/schwachstellen").text
        assert c.get("/quellen").status_code == 403
        assert c.get("/relays").status_code == 403
        assert c.get("/scanner").status_code == 403
        assert c.get("/schwachstellen/CVE-2024-1111").status_code == 404
        # CSRF-Schutz
        assert c.post("/logout", data={"csrf": "falsch"}).status_code == 400
    print("Alle Tests erfolgreich.")


if __name__ == "__main__":
    main()
