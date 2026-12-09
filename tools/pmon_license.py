#!/usr/bin/env python3
"""Lizenz-Werkzeug für den Entwickler: Schlüsselpaar erzeugen und Sponsor-Tokens ausstellen.

  python3 tools/pmon_license.py keygen
      → erzeugt Ed25519-Schlüsselpaar; den öffentlichen in app/license.py eintragen,
        den privaten geheim halten (nur Entwickler / Prüfdienst).

  PMON_LICENSE_PRIVKEY=<base64> python3 tools/pmon_license.py issue --sub octocat \
      --tier pro --features greenbone,exploit,ai-compliance --days 90
      → gibt einen signierten Token aus (für Tests oder manuelle Ausgabe).

Der private Schlüssel kommt aus PMON_LICENSE_PRIVKEY oder --privkey-file.
"""
import argparse
import base64
import json
import os
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

FEATURES = ("greenbone", "exploit", "ai-compliance")


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def sign_token(priv: Ed25519PrivateKey, sub: str, tier: str, features: list[str], days: int) -> str:
    now = int(time.time())
    payload = {"v": 1, "sub": sub, "tier": tier, "features": features, "iat": now,
               "exp": now + days * 86400}
    pb = b64u(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    sig = priv.sign(pb.encode())
    return f"{pb}.{b64u(sig)}"


def load_priv(args) -> Ed25519PrivateKey:
    raw = os.environ.get("PMON_LICENSE_PRIVKEY", "")
    if getattr(args, "privkey_file", None):
        raw = open(args.privkey_file).read().strip()
    if not raw:
        sys.exit("Privater Schlüssel fehlt (PMON_LICENSE_PRIVKEY oder --privkey-file).")
    return Ed25519PrivateKey.from_private_bytes(base64.b64decode(raw))


def main() -> int:
    ap = argparse.ArgumentParser(prog="pmon-license")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen", help="neues Schlüsselpaar erzeugen")
    i = sub.add_parser("issue", help="Token signieren")
    i.add_argument("--sub", required=True, help="Sponsor (z. B. GitHub-Login)")
    i.add_argument("--tier", default="pro")
    i.add_argument("--features", default="greenbone,exploit,ai-compliance")
    i.add_argument("--days", type=int, default=90)
    i.add_argument("--privkey-file")
    args = ap.parse_args()

    if args.cmd == "keygen":
        priv = Ed25519PrivateKey.generate()
        prv = base64.b64encode(priv.private_bytes_raw()).decode()
        pub = base64.b64encode(priv.public_key().public_bytes_raw()).decode()
        print("Privater Schlüssel (GEHEIM, nur Entwickler/Prüfdienst):")
        print(f"  PMON_LICENSE_PRIVKEY={prv}\n")
        print("Öffentlicher Schlüssel – in app/license.py bei PUBLIC_KEY_B64 eintragen:")
        print(f'  PUBLIC_KEY_B64 = "{pub}"')
        return 0

    feats = [f.strip() for f in args.features.split(",") if f.strip() in FEATURES] or list(FEATURES)
    print(sign_token(load_priv(args), args.sub, args.tier, feats, args.days))
    return 0


if __name__ == "__main__":
    sys.exit(main())
