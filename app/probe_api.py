"""Schnittstelle für pmon-probes (JSON, Token im Authorization-Header – keine Sitzung, kein CSRF)."""
import time

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from . import probe as pb
from .db import SessionLocal
from .security import LoginThrottle

router = APIRouter(prefix="/probe/api/v1")
_enroll_throttle = LoginThrottle(limit=10, window=600, user_limit=100)
POLL_INTERVAL = 10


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
        res = pb.enroll(db, str(body.get("code", "")), body.get("hostname", ""), body.get("version", ""),
                        body.get("networks"), body.get("caps"), ip)
        _enroll_throttle.reset("enroll", ip)
        return res
    except pb.ProbeError as exc:
        _enroll_throttle.fail("enroll", ip)
        return JSONResponse({"error": str(exc)}, status_code=403)
    finally:
        db.close()


@router.post("/poll")
async def poll(request: Request):
    auth = request.headers.get("authorization", "")
    token = auth[7:] if auth.lower().startswith("bearer ") else ""
    pid = request.headers.get("x-probe-id", "")
    body = await _json(request)
    db = SessionLocal()
    try:
        probe = pb.authenticate(db, pid, token)
        if not probe:
            return JSONResponse({"error": "Probe unbekannt, gesperrt oder Schlüssel ungültig."}, status_code=401)
        pb.seen(db, probe, body, _remote(request))
        pb.apply_results(db, probe, body.get("results"))
        jobs = pb.due_jobs(db, probe)
        return {"jobs": jobs, "poll_interval": POLL_INTERVAL, "server_time": int(time.time())}
    finally:
        db.close()
