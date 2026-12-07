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
INSTALL_METHOD="${INSTALL_METHOD:-linux}"     # linux | proxmox-lxc (vom Proxmox-Installer gesetzt)
VLANS="${VLANS:-}"                             # nur Pi/Linux: VLAN-Schnittstellen anlegen, z. B. "20,30=10.0.30.5/24"
PARENT_IF="${PARENT_IF:-}"                     # Schnittstelle für die VLANs (Standard: die mit Standardroute)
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

# ---------- optionale VLAN-Schnittstellen (NetworkManager, z. B. Raspberry Pi OS)
NM_CONS=()
if [ -n "$VLANS" ] && [ "$INSTALL_METHOD" = "linux" ]; then
  command -v nmcli >/dev/null || die "VLANS gesetzt, aber NetworkManager (nmcli) fehlt – VLAN-Schnittstellen bitte selbst anlegen."
  [ -n "$PARENT_IF" ] || PARENT_IF="$(ip route show default 2>/dev/null | awk '{for(n=1;n<=NF;n++) if($n=="dev"){print $(n+1); exit}}')"
  [ -n "$PARENT_IF" ] || die "Schnittstelle für die VLANs nicht gefunden – PARENT_IF=eth0 setzen."
  IFS=',' read -ra items <<< "${VLANS// /}"
  for item in "${items[@]}"; do
    [ -n "$item" ] || continue
    tag="${item%%=*}"; addr="dhcp"; [[ "$item" == *=* ]] && addr="${item#*=}"
    [[ "$tag" =~ ^[0-9]+$ ]] && [ "$tag" -ge 1 ] && [ "$tag" -le 4094 ] || die "VLAN „$tag“ ungültig."
    con="pmon-vlan${tag}"
    ifn="${PARENT_IF:0:9}.${tag}"
    if nmcli -t -f NAME con show | grep -qx "$con"; then
      say "VLAN ${tag}: Verbindung ${con} besteht bereits"
    else
      say "VLAN ${tag} auf ${PARENT_IF} anlegen (${addr})"
      if [ "$addr" = "dhcp" ]; then
        nmcli con add type vlan con-name "$con" ifname "$ifn" dev "$PARENT_IF" id "$tag" \
          ipv4.method auto ipv4.never-default yes ipv6.method disabled >/dev/null
      else
        nmcli con add type vlan con-name "$con" ifname "$ifn" dev "$PARENT_IF" id "$tag" \
          ipv4.method manual ipv4.addresses "$addr" ipv4.never-default yes ipv6.method disabled >/dev/null
      fi
      nmcli con up "$con" >/dev/null || say "Hinweis: ${con} noch ohne Verbindung – ist der Switch-Port getaggt?"
    fi
    NM_CONS+=("$con")
  done
fi

# ---------- Installationsart merken (für den Deinstallationsbefehl in pmon)
python3 - "$STATE_DIR/install.json" "$INSTALL_METHOD" "${INSTALL_CTID:-}" "${INSTALL_PVE_HOST:-}" \
  "${INSTALL_VLANS:-${VLANS// /}}" "${NM_CONS[*]:-}" <<'PY'
import json, os, sys
path, method, ctid, host, vlans, cons = sys.argv[1:7]
old = {}
if os.path.exists(path):
    try:
        old = json.load(open(path))
    except ValueError:
        old = {}
new = {"method": method}
if ctid: new["ctid"] = int(ctid)
if host: new["pve_host"] = host
if vlans: new["vlans"] = vlans
if cons: new["nm_connections"] = sorted(set(cons.split()) | set(old.get("nm_connections", [])))
if method == "linux" and old.get("method") == "proxmox-lxc":
    new = {**old, **{k: v for k, v in new.items() if k != "method"}}   # Update im LXC: Art beibehalten
else:
    new = {**old, **new}
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(new, f, indent=1)
PY
chown "$SVC_USER:$SVC_USER" "$STATE_DIR/install.json"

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
say "Deinstallieren: pmon → Relays → Deinstallieren zeigt den passenden Befehl."
