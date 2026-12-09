"""Pro-Lizenz: signierte Sponsor-Tokens prüfen und Pro-Funktionen freischalten.

Ein Token wird vom Prüfdienst (GitHub Sponsors) mit einem Ed25519-Schlüssel signiert.
pmon prüft die Signatur offline mit dem eingebauten öffentlichen Schlüssel – kein Server
zur Laufzeit nötig. Der private Schlüssel liegt nur beim Entwickler bzw. im Prüfdienst.

Pro-Funktionen (Module aus dem privaten Paket):
  greenbone       Greenbone-Tiefenscan
  exploit         Ausnutzen bekannter Schwachstellen (Metasploit-Steuerung)
  ai-compliance   KI-gestützte ISO-27001-/NIS2-Bewertung
"""
import base64
import json
import os
import time

PRO_FEATURES = ("greenbone", "exploit", "ai-compliance")

# Öffentlicher Schlüssel des Entwicklers (Ed25519, base64). Mit tools/pmon_license.py keygen
# erzeugen und hier eintragen – oder zur Laufzeit über PMON_LICENSE_PUBKEY überschreiben.
PUBLIC_KEY_B64 = "WzdNAGwckx5lY0SU4niLUEyFLtqJtdqjHiCp/0pnUnk="


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _pubkey():
    raw = os.environ.get("PMON_LICENSE_PUBKEY", PUBLIC_KEY_B64)
    if not raw or raw.startswith("PLATZHALTER"):
        return None
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        return Ed25519PublicKey.from_public_bytes(base64.b64decode(raw))
    except Exception:  # noqa: BLE001
        return None


def verify_token(token: str) -> dict | None:
    """Gibt die geprüfte, nicht abgelaufene Nutzlast zurück oder None."""
    if not token or token.count(".") != 1:
        return None
    pub = _pubkey()
    if pub is None:
        return None
    payload_b64, sig_b64 = token.strip().split(".")
    try:
        from cryptography.exceptions import InvalidSignature

        pub.verify(_b64d(sig_b64), payload_b64.encode())
        data = json.loads(_b64d(payload_b64))
    except (InvalidSignature, ValueError, TypeError):
        return None
    exp = data.get("exp")
    if not isinstance(exp, (int, float)) or exp < time.time():
        return None
    return data


def _dev_mode() -> bool:
    return os.environ.get("PMON_DEV", "").lower() in ("1", "true", "yes")


def status(token: str | None) -> dict:
    """Lizenzstatus für Anzeige und Prüfung."""
    if _dev_mode():
        return {"active": True, "dev": True, "sub": "Entwicklermodus", "tier": "dev",
                "features": list(PRO_FEATURES), "exp": None}
    data = verify_token(token or "")
    if not data:
        return {"active": False, "features": []}
    feats = data.get("features") or []
    if "*" in feats:
        feats = list(PRO_FEATURES)
    return {"active": True, "dev": False, "sub": data.get("sub", ""), "tier": data.get("tier", ""),
            "features": [f for f in feats if f in PRO_FEATURES], "exp": data.get("exp")}


def has_feature(token: str | None, feature: str) -> bool:
    return feature in status(token)["features"]
