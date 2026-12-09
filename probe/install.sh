#!/usr/bin/env bash
# pmon-probe installieren (Debian, Ubuntu, Raspberry Pi OS, Debian-LXC) – als root:
#
#   curl -fsSL https://raw.githubusercontent.com/yodaeichen/pmon/main/probe/install.sh \
#     | PMON_URL=https://relay.mbit.solutions CODE=ABCD-EFGH-JKLM bash
#
# Installiert die schonenden Scanner (Geräte, Ports, TLS, Web). Greenbone/Exploit kommen
# über den Proxmox-Installer oder werden auf der Probe separat nachgerüstet.
set -euo pipefail
export LANG=C.UTF-8 LC_ALL=C.UTF-8 DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none

REPO="${REPO:-yodaeichen/pmon}"; BRANCH="${BRANCH:-main}"
RAW="https://raw.githubusercontent.com/${REPO}/${BRANCH}"
PMON_URL="${PMON_URL:-}"; CODE="${CODE:-}"
WITH_NUCLEI="${WITH_NUCLEI:-1}"            # Web-Scanner mitinstallieren (apt)
INSTALL_METHOD="${INSTALL_METHOD:-linux}"
APP_DIR=/opt/pmon-probe; STATE_DIR=/var/lib/pmon-probe; SVC_USER=pmon-probe

say() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mFehler:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Bitte als root ausführen."
[ -d /run/systemd/system ] || die "systemd wird benötigt."

say "Pakete installieren (nmap, Python, Zertifikatsbibliothek)"
command -v apt-get >/dev/null || die "Nur Debian/Ubuntu/Raspberry Pi OS werden unterstützt."
apt-get update -qq
apt-get install -y -qq python3 python3-cryptography curl ca-certificates nmap >/dev/null
if [ "$WITH_NUCLEI" = "1" ]; then
  apt-get install -y -qq nuclei >/dev/null 2>&1 || say "Hinweis: nuclei nicht im Paketquell-Angebot – Web-Scan bleibt vorerst aus."
fi
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' || die "Python 3.9+ nötig."

id "$SVC_USER" >/dev/null 2>&1 || { say "Dienstbenutzer ${SVC_USER} anlegen"; useradd --system --home-dir "$STATE_DIR" --shell /usr/sbin/nologin "$SVC_USER"; }
install -d -m 755 "$APP_DIR"
install -d -m 700 -o "$SVC_USER" -g "$SVC_USER" "$STATE_DIR"

say "Programm laden"
tmp="$(mktemp)"
curl -fsSL "${RAW}/probe/pmon-probe.py" -o "$tmp" || die "Download fehlgeschlagen."
python3 -m py_compile "$tmp" || die "Heruntergeladene Datei ist fehlerhaft."
install -m 755 "$tmp" "${APP_DIR}/pmon-probe.py"; rm -f "$tmp"
ln -sf "${APP_DIR}/pmon-probe.py" /usr/local/bin/pmon-probe
ln -sf "${APP_DIR}/pmon-probe.py" /usr/bin/pmon-probe

if [ ! -s "${STATE_DIR}/probe.json" ]; then
  [ -n "$PMON_URL" ] && [ -n "$CODE" ] || die "PMON_URL und CODE fehlen (Einmalcode aus pmon → Scanner)."
  say "Bei pmon anmelden"
  runuser -u "$SVC_USER" -- python3 "${APP_DIR}/pmon-probe.py" --state "$STATE_DIR" enroll --url "$PMON_URL" --code "$CODE"
else
  say "Probe ist bereits angemeldet – nur Aktualisierung"
fi

say "Dienst einrichten"
# CAP_NET_RAW: nmap darf als Nicht-root Ping-/SYN-Scans machen. Keine weiteren Rechte.
cat > /etc/systemd/system/pmon-probe.service <<EOF
[Unit]
Description=pmon-probe – interner Schwachstellen-Scanner für pmon
After=network-online.target
Wants=network-online.target

[Service]
User=${SVC_USER}
Group=${SVC_USER}
ExecStart=/usr/bin/python3 ${APP_DIR}/pmon-probe.py --state ${STATE_DIR} run
Restart=always
RestartSec=10
NoNewPrivileges=true
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=${STATE_DIR}

[Install]
WantedBy=multi-user.target
EOF

cat > /usr/local/bin/pmon-probe-update <<EOF
#!/usr/bin/env bash
set -euo pipefail
curl -fsSL "${RAW}/probe/install.sh" | REPO="${REPO}" BRANCH="${BRANCH}" bash
EOF
chmod 755 /usr/local/bin/pmon-probe-update
ln -sf /usr/local/bin/pmon-probe-update /usr/bin/pmon-probe-update

systemctl daemon-reload
systemctl enable -q pmon-probe
systemctl restart pmon-probe
sleep 2
systemctl is-active -q pmon-probe || { journalctl -u pmon-probe -n 20 --no-pager >&2; die "pmon-probe startet nicht."; }

echo
runuser -u "$SVC_USER" -- python3 "${APP_DIR}/pmon-probe.py" --state "$STATE_DIR" caps
echo
say "Fertig. Protokoll: journalctl -u pmon-probe -f   ·   Aktualisieren: pmon-probe-update"
say "Scans startest du in pmon unter „Scanner“. Aktive Scans erst nach Scan-Freigabe des Kunden."
