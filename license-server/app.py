"""pmon Pro – Prüfdienst: GitHub-Login, Sponsor-Prüfung, signierter Token.

Ablauf: Sponsor öffnet diese Seite → meldet sich mit GitHub an → der Dienst prüft über die
GitHub-API, ob die Person den Maintainer sponsert (und mit welcher Stufe) → stellt einen
signierten Token aus, den die Person in pmon unter Einstellungen → Pro einfügt.

Nur dieser Dienst (und der Entwickler) besitzt den privaten Signierschlüssel; pmon prüft den
Token offline mit dem eingebauten öffentlichen Schlüssel.

Konfiguration über Umgebungsvariablen:
  GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET   OAuth-App des Maintainers
  MAINTAINER            GitHub-Login, der gesponsert wird (Standard: yodaeichen)
  PMON_LICENSE_PRIVKEY  privater Ed25519-Schlüssel (base64) – GEHEIM
  BASE_URL              öffentliche Adresse dieses Dienstes (für den OAuth-Rücksprung)
  TOKEN_DAYS            Gültigkeit der Tokens (Standard 60)
  TIERS_JSON            Zuordnung Mindest-$ → Features, z. B.
                        {"5":["greenbone"],"15":["greenbone","exploit","ai-compliance"]}
  PMON_RETURN_URL       optional: pmon-Adresse, dorthin mit ?pro_token= zurückspringen
"""
import base64
import json
import os
import secrets
import time

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse

ALL_FEATURES = ("greenbone", "exploit", "ai-compliance")
MAINTAINER = os.environ.get("MAINTAINER", "yodaeichen")
TOKEN_DAYS = int(os.environ.get("TOKEN_DAYS", "60"))
DEFAULT_TIERS = {"1": ["greenbone"], "15": ["greenbone", "exploit", "ai-compliance"]}
_transport = None  # für Tests austauschbar
app = FastAPI(title="pmon Pro", docs_url=None, redoc_url=None, openapi_url=None)
_states: dict[str, float] = {}


def _tiers() -> dict:
    try:
        return json.loads(os.environ.get("TIERS_JSON", "")) or DEFAULT_TIERS
    except ValueError:
        return DEFAULT_TIERS


def entitlement(monthly_dollars: int | None) -> list[str]:
    """Freigeschaltete Features für einen monatlichen Sponsor-Betrag (None = kein Sponsor)."""
    if monthly_dollars is None:
        return []
    best, feats = -1, []
    for min_d, fl in _tiers().items():
        if monthly_dollars >= int(min_d) and int(min_d) > best:
            best, feats = int(min_d), [f for f in fl if f in ALL_FEATURES]
    return feats


def sign_token(sub: str, tier: str, features: list[str]) -> str:
    raw = os.environ.get("PMON_LICENSE_PRIVKEY", "")
    if not raw:
        raise RuntimeError("PMON_LICENSE_PRIVKEY fehlt.")
    priv = Ed25519PrivateKey.from_private_bytes(base64.b64decode(raw))
    now = int(time.time())
    payload = {"v": 1, "sub": sub, "tier": tier, "features": features, "iat": now,
               "exp": now + TOKEN_DAYS * 86400}
    pb = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()).rstrip(b"=").decode()
    sig = base64.urlsafe_b64encode(priv.sign(pb.encode())).rstrip(b"=").decode()
    return f"{pb}.{sig}"


def _client() -> httpx.Client:
    return httpx.Client(timeout=20, transport=_transport)


def sponsorship_dollars(user_token: str) -> tuple[str, int | None]:
    """(Login, monatlicher Sponsor-Betrag zum Maintainer) über die GitHub-API."""
    q = """query($m:[String!]){ viewer{ login
      sponsorshipsAsSponsor(maintainerLogins:$m, first:1, activeOnly:true){
        nodes{ tier{ monthlyPriceInDollars } } } } }"""
    with _client() as http:
        r = http.post("https://api.github.com/graphql", json={"query": q, "variables": {"m": [MAINTAINER]}},
                      headers={"Authorization": f"bearer {user_token}"})
        r.raise_for_status()
        v = (r.json().get("data") or {}).get("viewer") or {}
    login = v.get("login", "")
    nodes = ((v.get("sponsorshipsAsSponsor") or {}).get("nodes")) or []
    if not nodes:
        return login, None
    return login, int((nodes[0].get("tier") or {}).get("monthlyPriceInDollars") or 0)


@app.get("/", response_class=HTMLResponse)
def home():
    cid = os.environ.get("GITHUB_CLIENT_ID", "")
    base = os.environ.get("BASE_URL", "").rstrip("/")
    if not cid or not base:
        return HTMLResponse("<p>Dienst nicht konfiguriert (GITHUB_CLIENT_ID / BASE_URL).</p>", 500)
    state = secrets.token_urlsafe(16)
    _states[state] = time.time()
    url = (f"https://github.com/login/oauth/authorize?client_id={cid}"
           f"&redirect_uri={base}/callback&scope=read:user&state={state}")
    return HTMLResponse(f"""<!doctype html><meta charset=utf-8><title>pmon Pro</title>
    <div style="font-family:sans-serif;max-width:560px;margin:60px auto;text-align:center">
    <h1>pmon Pro aktivieren</h1>
    <p>Melde dich mit GitHub an. Wenn du <b>{MAINTAINER}</b> bei GitHub Sponsors unterstützt,
    bekommst du einen Freischalt-Token für pmon.</p>
    <p><a href="{url}" style="display:inline-block;padding:12px 20px;background:#1B5FA8;color:#fff;
    border-radius:8px;text-decoration:none">Mit GitHub anmelden</a></p></div>""")


@app.get("/callback", response_class=HTMLResponse)
def callback(code: str = "", state: str = ""):
    if state not in _states or time.time() - _states.pop(state, 0) > 600:
        return HTMLResponse("<p>Sitzung abgelaufen – bitte erneut starten.</p>", 400)
    try:
        with _client() as http:
            tr = http.post("https://github.com/login/oauth/access_token",
                           headers={"Accept": "application/json"},
                           data={"client_id": os.environ.get("GITHUB_CLIENT_ID"),
                                 "client_secret": os.environ.get("GITHUB_CLIENT_SECRET"),
                                 "code": code, "redirect_uri": os.environ.get("BASE_URL", "").rstrip("/") + "/callback"})
            tr.raise_for_status()
            user_token = tr.json().get("access_token")
        if not user_token:
            return HTMLResponse("<p>GitHub-Anmeldung fehlgeschlagen.</p>", 400)
        login, dollars = sponsorship_dollars(user_token)
    except httpx.HTTPError:
        return HTMLResponse("<p>GitHub nicht erreichbar – später erneut versuchen.</p>", 502)

    feats = entitlement(dollars)
    if not feats:
        return HTMLResponse(f"""<div style="font-family:sans-serif;max-width:560px;margin:60px auto">
        <h2>Noch kein passendes Sponsoring</h2><p>Hallo {login}, wir konnten kein aktives Sponsoring für
        <b>{MAINTAINER}</b> in passender Höhe finden. <a href="https://github.com/sponsors/{MAINTAINER}">Jetzt sponsern</a>,
        dann hier erneut aktivieren.</p></div>""", 403)

    token = sign_token(login, f"${dollars}", feats)
    ret = os.environ.get("PMON_RETURN_URL", "").rstrip("/")
    if ret:
        return RedirectResponse(f"{ret}/einstellungen?pro_token={token}", status_code=303)
    return HTMLResponse(f"""<div style="font-family:sans-serif;max-width:620px;margin:60px auto">
    <h2>pmon Pro freigeschaltet 🎉</h2><p>Danke, {login}! Freigeschaltet: <b>{', '.join(feats)}</b>.</p>
    <p>Diesen Token in pmon unter <b>Einstellungen → Pro</b> einfügen:</p>
    <textarea style="width:100%;height:90px;font-family:monospace">{token}</textarea>
    <p style="color:#666">Gültig {TOKEN_DAYS} Tage – danach hier erneut aktivieren.</p></div>""")


@app.get("/healthz")
def healthz():
    return {"status": "ok"}
