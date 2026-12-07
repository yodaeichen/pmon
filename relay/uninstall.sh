#!/usr/bin/env bash
# pmon-relay deinstallieren – den passenden Befehl zeigt pmon unter „Relays → Deinstallieren“.
#
# Auf dem Relay-Gerät (Linux, Raspberry Pi, im LXC) als root:
#   curl -fsSL https://raw.githubusercontent.com/yodaeichen/pmon/main/relay/uninstall.sh | bash
#   → entfernt Dienst, Programm, Zugangsdaten, Dienstbenutzer und die vom Installer
#     angelegten VLAN-Verbindungen (KEEP_VLANS=1 behält sie).
#
# Auf dem Proxmox-Host als root (Relay als eigener LXC):
#   CTID=151 bash -c "$(curl -fsSL https://raw.githubusercontent.com/yodaeichen/pmon/main/relay/uninstall.sh)"
#   → löscht den Container – aber nur, wenn er als pmon-relay gekennzeichnet ist.
set -euo pipefail
export LANG=C.UTF-8 LC_ALL=C.UTF-8

CTID="${CTID:-}"
KEEP_VLANS="${KEEP_VLANS:-0}"
APP_DIR=/opt/pmon-relay
STATE_DIR=/var/lib/pmon-relay
SVC_USER=pmon-relay

say() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mFehler:\033[0m %s\n' "$*" >&2; exit 1; }
confirm() {
  local a=""
  if [ "${YES:-}" = "1" ]; then return 0; fi
  if [ -r /dev/tty ]; then read -r -p "$1 [j/N] " a </dev/tty || true; fi
  case "${a,,}" in j|ja|y|yes) return 0 ;; *) die "Abgebrochen – nichts verändert." ;; esac
}

[ "$(id -u)" -eq 0 ] || die "Bitte als root ausführen."

# ---------------------------------------------------------------- Proxmox-Host: Container löschen
if [ -n "$CTID" ]; then
  command -v pct >/dev/null || die "CTID gesetzt, aber das ist kein Proxmox-Host."
  conf="$(pct config "$CTID" 2>/dev/null)" || die "Container ${CTID} gibt es nicht."
  tags="$(printf '%s\n' "$conf" | awk -F': ' '$1=="tags"{print $2}')"
  [[ ";${tags};" == *";pmon-relay;"* ]] || die "Container ${CTID} ist nicht als pmon-relay gekennzeichnet (Tags: ${tags:-keine}) – nichts gelöscht."
  name="$(printf '%s\n' "$conf" | awk -F': ' '$1=="hostname"{print $2}')"
  confirm "Container ${CTID} (${name}) mit pmon-relay endgültig löschen?"
  say "Container ${CTID} stoppen und löschen"
  pct stop "$CTID" >/dev/null 2>&1 || true
  pct destroy "$CTID" --purge >/dev/null
  say "Fertig. Das Relay in pmon unter „Relays“ ebenfalls löschen, falls noch nicht geschehen."
  exit 0
fi

# ---------------------------------------------------------------- Relay-Gerät selbst
[ -e "${APP_DIR}" ] || [ -e /etc/systemd/system/pmon-relay.service ] || [ -d "$STATE_DIR" ] \
  || die "Auf diesem Gerät ist kein pmon-relay installiert."
method="linux"; cons=""
if [ -f "${STATE_DIR}/install.json" ]; then
  read -r method cons < <(python3 - "${STATE_DIR}/install.json" <<'PY' 2>/dev/null || echo "linux"
import json, sys
d = json.load(open(sys.argv[1]))
print(d.get("method", "linux"), ",".join(d.get("nm_connections", [])))
PY
)
fi
if [ "$method" = "proxmox-lxc" ]; then
  say "Hinweis: Dieses Relay läuft als eigener Proxmox-Container. Am saubersten ist es, den Container"
  say "auf dem Proxmox-Host zu löschen (CTID=<ID> … uninstall.sh). Hier wird nur das Programm entfernt."
fi
confirm "pmon-relay von diesem Gerät entfernen?"

say "Dienst stoppen und entfernen"
systemctl disable --now pmon-relay >/dev/null 2>&1 || true
rm -f /etc/systemd/system/pmon-relay.service
systemctl daemon-reload 2>/dev/null || true

if [ -n "$cons" ] && [ "$KEEP_VLANS" != "1" ] && command -v nmcli >/dev/null; then
  IFS=',' read -ra list <<< "$cons"
  for con in "${list[@]}"; do
    [[ "$con" == pmon-vlan* ]] || continue        # nur selbst angelegte Verbindungen
    if nmcli -t -f NAME con show | grep -qx "$con"; then
      say "VLAN-Verbindung ${con} entfernen"
      nmcli con delete "$con" >/dev/null || true
    fi
  done
fi

say "Programm, Zugangsdaten und Befehle entfernen"
rm -rf "$APP_DIR" "$STATE_DIR"
rm -f /usr/local/bin/pmon-relay /usr/bin/pmon-relay /usr/local/bin/pmon-relay-update /usr/bin/pmon-relay-update
if id "$SVC_USER" >/dev/null 2>&1; then
  userdel "$SVC_USER" >/dev/null 2>&1 || true
fi
say "Fertig. Das Relay in pmon unter „Relays“ ebenfalls löschen, damit sein Schlüssel ungültig wird."
