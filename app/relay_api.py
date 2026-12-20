"""Schnittstelle für pmon-relays (JSON, Token im Authorization-Header – keine Sitzung, kein CSRF)."""
import asyncio
import time

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from . import relay as rl
from .db import SessionLocal
from .security import LoginThrottle

router = APIRouter(prefix="/relay/api/v1")
_enroll_throttle = LoginThrottle(limit=10, window=600, user_limit=100)
LONG_POLL = 25      # Sekunden, die eine Abfrage auf neue Aufträge wartet
POLL_INTERVAL = 2


def _remote(request: Request) -> str:
    return request.client.host if request.client else ""


async def _json(request: Request) -> dict:
    try:
        body = await request.json()
        return body if isinstance(body, dict) else {}
    except ValueError:
        return {}


@router.post("/enroll")
async def enroll(request: Request):
    ip = _remote(request)
    if _enroll_throttle.blocked("enroll", ip):
        return JSONResponse({"error": "Zu viele Versuche – bitte später erneut."}, status_code=429)
    body = await _json(request)
    db = SessionLocal()
    try:
        res = rl.enroll(db, str(body.get("code", "")), body.get("hostname", ""), body.get("version", ""),
                        body.get("networks"), ip)
        _enroll_throttle.reset("enroll", ip)
        return res
    except rl.RelayError as exc:
        _enroll_throttle.fail("enroll", ip)
        return JSONResponse({"error": str(exc)}, status_code=403)
    finally:
        db.close()


@router.post("/poll")
async def poll(request: Request):
    auth = request.headers.get("authorization", "")
    token = auth[7:] if auth.lower().startswith("bearer ") else ""
    rid = request.headers.get("x-relay-id", "")
    body = await _json(request)
    db = SessionLocal()
    try:
        relay = rl.authenticate(db, rid, token)
        if not relay:
            return JSONResponse({"error": "Relay unbekannt, gesperrt oder Schlüssel ungültig."}, status_code=401)
        rl.seen(db, relay, body, _remote(request))
        rl.apply_results(db, relay, body.get("results"))
        jobs = rl.take_pending(db, relay)
        relay_id = relay.id
    finally:
        db.close()

    # Lange Abfrage: bis zu LONG_POLL Sekunden auf neue Aufträge warten → Wecken ohne Verzögerung
    deadline = time.monotonic() + (0 if body.get("no_wait") else LONG_POLL)
    while not jobs and time.monotonic() < deadline:
        await asyncio.sleep(1)
        if await request.is_disconnected():
            break
        db = SessionLocal()
        try:
            relay = rl.authenticate(db, relay_id, token)
            if not relay:
                return JSONResponse({"error": "Relay gesperrt."}, status_code=401)
            jobs = rl.take_pending(db, relay)
            if jobs or int(time.monotonic()) % 10 == 0:
                rl.seen(db, relay, {}, _remote(request))
        finally:
            db.close()
    return {"jobs": jobs, "poll_interval": POLL_INTERVAL, "server_time": int(time.time())}
