#!/usr/bin/env bash
# pmon-relay installieren (Debian, Ubuntu, Raspberry Pi OS, Debian-LXC) – als root:
#
#   curl -fsSL https://raw.githubusercontent.com/yodaeichen/pmon/main/relay/install.sh \
#     | PMON_URL=https://relay.mbit.solutions CODE=ABCD-EFGH-JKLM bash
#
# Den Einmalcode erzeugst du in pmon unter „Relays → Neues Relay“.
# Erneut ausführen (ohne CODE) aktualisiert das Programm; die Anmeldung bleibt erhalten.
set -euo pipefail
export LANG=C.UTF-8 LC_ALL=C.UTF-8 DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none

REPO="${REPO:-yodaeichen/pmon}"
BRANCH="${BRANCH:-main}"
RAW="https://raw.githubusercontent.com/${REPO}/${BRANCH}"
PMON_URL="${PMON_URL:-}"
CODE="${CODE:-}"
APP_DIR=/opt/pmon-relay
STATE_DIR=/var/lib/pmon-relay
SVC_USER=pmon-relay

say() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mFehler:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Bitte als root ausführen."
[ -d /run/systemd/system ] || die "systemd wird benötigt (für Docker gibt es eine eigene Anleitung)."

if ! command -v python3 >/dev/null || ! command -v curl >/dev/null; then
  say "Pakete installieren"
  command -v apt-get >/dev/null || die "python3 und curl fehlen und apt-get ist nicht vorhanden."
  apt-get update -qq && apt-get install -y -qq python3 curl ca-certificates >/dev/null
fi
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' || die "Python 3.9 oder neuer wird benötigt."

if ! id "$SVC_USER" >/dev/null 2>&1; then
  say "Dienstbenutzer ${SVC_USER} anlegen"
  useradd --system --home-dir "$STATE_DIR" --shell /usr/sbin/nologin "$SVC_USER"
fi
install -d -m 755 "$APP_DIR"
install -d -m 700 -o "$SVC_USER" -g "$SVC_USER" "$STATE_DIR"

say "Programm laden (${REPO}, ${BRANCH})"
tmp="$(mktemp)"
curl -fsSL "${RAW}/relay/pmon-relay.py" -o "$tmp" || die "Download fehlgeschlagen."
python3 -m py_compile "$tmp" || die "Heruntergeladene Datei ist fehlerhaft."
install -m 755 "$tmp" "${APP_DIR}/pmon-relay.py"
rm -f "$tmp"
ln -sf "${APP_DIR}/pmon-relay.py" /usr/local/bin/pmon-relay
ln -sf "${APP_DIR}/pmon-relay.py" /usr/bin/pmon-relay

if [ ! -s "${STATE_DIR}/relay.json" ]; then
  [ -n "$PMON_URL" ] && [ -n "$CODE" ] || die "PMON_URL und CODE fehlen (Einmalcode aus pmon → Relays)."
  say "Bei pmon anmelden"
  runuser -u "$SVC_USER" -- python3 "${APP_DIR}/pmon-relay.py" --state "$STATE_DIR" enroll --url "$PMON_URL" --code "$CODE"
else
  say "Relay ist bereits angemeldet – nur Aktualisierung"
fi

say "Dienst einrichten"
cat > /etc/systemd/system/pmon-relay.service <<EOF
[Unit]
Description=pmon-relay – Wake-on-LAN im Auftrag von pmon
After=network-online.target
Wants=network-online.target

[Service]
User=${SVC_USER}
Group=${SVC_USER}
ExecStart=/usr/bin/python3 ${APP_DIR}/pmon-relay.py --state ${STATE_DIR} run
Restart=always
RestartSec=10
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=${STATE_DIR}
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK

[Install]
WantedBy=multi-user.target
EOF

cat > /usr/local/bin/pmon-relay-update <<EOF
#!/usr/bin/env bash
# pmon-relay auf den neuesten Stand bringen (Anmeldung bleibt erhalten)
set -euo pipefail
curl -fsSL "${RAW}/relay/install.sh" | REPO="${REPO}" BRANCH="${BRANCH}" bash
EOF
chmod 755 /usr/local/bin/pmon-relay-update
ln -sf /usr/local/bin/pmon-relay-update /usr/bin/pmon-relay-update

systemctl daemon-reload
systemctl enable -q pmon-relay
systemctl restart pmon-relay
sleep 2
systemctl is-active -q pmon-relay || { journalctl -u pmon-relay -n 20 --no-pager >&2; die "pmon-relay startet nicht."; }

echo
python3 "${APP_DIR}/pmon-relay.py" --state "$STATE_DIR" status
echo
say "Fertig. Protokoll: journalctl -u pmon-relay -f   ·   Aktualisieren: pmon-relay-update"
