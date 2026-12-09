#!/usr/bin/env bash
# pmon-probe als eigener LXC auf Proxmox VE – interner Scanner, mit beliebig vielen VLANs (als root):
#
#   PMON_URL=https://relay.mbit.solutions CODE=ABCD-EFGH-JKLM \
#     bash -c "$(curl -fsSL https://raw.githubusercontent.com/yodaeichen/pmon/main/probe/proxmox-install.sh)"
#
# Den Einmalcode erzeugt pmon unter „Relays → Neues Relay“ und zeigt diese Zeile fertig an.
# Ohne Dialoge: MODE=auto und Werte als Variablen, z. B.
#   MODE=auto VLANS="20,30" PMON_URL=… CODE=… bash -c "$(curl -fsSL …/relay/proxmox-install.sh)"
#   VLANS: kommagetrennt, je VLAN DHCP oder feste Adresse: "20,30=10.0.30.5/24"
set -euo pipefail
shopt -s inherit_errexit

APP="pmon-probe"
REPO="${REPO:-yodaeichen/pmon}"
BRANCH="${BRANCH:-main}"
MODE="${MODE:-}"
PMON_URL="${PMON_URL:-}"
CODE="${CODE:-}"
CT_HOSTNAME="${CT_HOSTNAME:-pmon-probe}"
DEBIAN_VERSION="${DEBIAN_VERSION:-13}"
CORES="${CORES:-2}"
RAM="${RAM:-4096}"
SWAP="${SWAP:-512}"
DISK="${DISK:-20}"
BRIDGE="${BRIDGE:-}"
VLAN="${VLAN:-}"          # VLAN-Tag des Hauptnetzes (leer = ungetaggt)
IP="${IP:-dhcp}"
GW="${GW:-}"
DNS="${DNS:-}"
VLANS="${VLANS:-}"        # zusätzliche VLANs zum Wecken
ONBOOT="${ONBOOT:-1}"
STORAGE="${STORAGE:-}"
TEMPLATE_STORAGE="${TEMPLATE_STORAGE:-}"
RAW="https://raw.githubusercontent.com/${REPO}/${BRANCH}"
BACKTITLE="pmon-probe · interner Scanner für pmon · MB-IT Solutions"

# ------------------------------------------------------------- Ausgabe
BL=$'\033[36m'; GN=$'\033[1;92m'; RD=$'\033[01;31m'; YW=$'\033[33m'; BD=$'\033[1m'; CL=$'\033[m'
msg_info()  { printf '  %s⏳%s %s\n' "$YW" "$CL" "$*"; }
msg_ok()    { printf '  %s✔%s  %s\n' "$GN" "$CL" "$*"; }
msg_warn()  { printf '  %s!%s  %s\n' "$YW" "$CL" "$*"; }
msg_error() { printf '  %s✖%s  %s\n' "$RD" "$CL" "$*" >&2; }
die()       { msg_error "$*"; exit 1; }
cancelled() { clear >&2 2>/dev/null || true; msg_warn "Abgebrochen – es wurde nichts verändert." >&2; exit 130; }


# ------------------------------------------------------------- Dialoge
# whiptail schreibt die Auswahl auf stderr → Kanäle tauschen
wt() { whiptail --backtitle "$BACKTITLE" "$@" 3>&1 1>&2 2>&3; }

input() {  # Titel Text Vorgabe
  wt --title "$1" --inputbox "$2" 11 68 "$3" || cancelled
}

input_num() {  # Titel Text Vorgabe Min Max
  local v
  while true; do
    v="$(input "$1" "$2" "$3")"
    if [[ "$v" =~ ^[0-9]+$ ]] && [ "$v" -ge "$4" ] && [ "$v" -le "$5" ]; then printf '%s' "$v"; return; fi
    wt --title "Ungültige Eingabe" --msgbox "Bitte eine Zahl zwischen $4 und $5 eingeben." 8 60 || true
  done
}

yesno() {  # Titel Text [defaultno]
  if [ "${3:-}" = "no" ]; then whiptail --backtitle "$BACKTITLE" --title "$1" --defaultno --yesno "$2" 11 68
  else whiptail --backtitle "$BACKTITLE" --title "$1" --yesno "$2" 11 68; fi
}

valid_cidr() { [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]|[12][0-9]|3[0-2])$ ]]; }
valid_ip()   { [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; }

# ------------------------------------------------------------- Erkennung
storage_list() {  # Inhaltstyp → Zeilen „Name Typ FreiGB"
  pvesm status -content "$1" 2>/dev/null | awk 'NR>1 && $3=="active" {printf "%s %s %.1f\n", $1, $2, $6/1024/1024}'
}

detect_defaults() {
  CTID="${CTID:-$(pvesh get /cluster/nextid)}"
  if [ -z "$STORAGE" ]; then
    if storage_list rootdir | awk '{print $1}' | grep -qx local-lvm; then STORAGE=local-lvm
    else STORAGE="$(storage_list rootdir | awk 'NR==1{print $1}')"; fi
  fi
  [ -n "$TEMPLATE_STORAGE" ] || TEMPLATE_STORAGE="$(storage_list vztmpl | awk 'NR==1{print $1}')"
  if [ -z "$BRIDGE" ]; then
    if ip -o link show vmbr0 >/dev/null 2>&1; then BRIDGE=vmbr0
    else BRIDGE="$(ip -o link show type bridge 2>/dev/null | awk -F': ' 'NR==1{print $2}')"; fi
  fi
  [ -n "$STORAGE" ] || die "Kein aktiver Speicher für Container gefunden."
  [ -n "$TEMPLATE_STORAGE" ] || die "Kein aktiver Speicher für Vorlagen (vztmpl) gefunden."
  [ -n "$BRIDGE" ] || die "Keine Netzwerk-Bridge gefunden."
}

pick_storage() {  # Inhaltstyp Titel Vorgabe
  local items=() name type free n=0
  while read -r name type free; do
    items+=("$name" "${type}, ${free} GB frei" "$([ "$name" = "$3" ] && echo ON || echo OFF)")
    n=$((n + 1))
  done < <(storage_list "$1")
  [ "$n" -gt 0 ] || die "Kein Speicher für $1 gefunden."
  if [ "$n" -eq 1 ]; then printf '%s' "${items[0]}"; return; fi
  wt --title "$2" --radiolist "Mit Leertaste wählen, mit Enter bestätigen:" 16 68 "$n" "${items[@]}" || cancelled
}

pick_bridge() {
  local items=() b n=0
  while read -r b; do
    [ -n "$b" ] || continue
    items+=("$b" "$(ip -4 -o addr show "$b" 2>/dev/null | awk '{print $4}' | head -1)" "$([ "$b" = "$BRIDGE" ] && echo ON || echo OFF)")
    n=$((n + 1))
  done < <(ip -o link show type bridge 2>/dev/null | awk -F': ' '{print $2}' | cut -d@ -f1)
  if [ "$n" -le 1 ]; then printf '%s' "$BRIDGE"; return; fi
  wt --title "Netzwerk-Bridge" --radiolist "Über welche Bridge soll der Container angebunden werden?" 16 68 "$n" "${items[@]}" || cancelled
}

header() {
  clear 2>/dev/null || true
  printf '\n%s  ┌──────────────────────────────────────────────┐\n' "$BL$BD"
  printf '  │   PMON-PROBE  ·  interner Schwachstellen-Scan │\n'
  printf '  └──────────────────────────────────────────────┘%s\n' "$CL"
  printf '  MB-IT Solutions · powered by yodaeichen\n\n'
}

# ------------------------------------------------------------- VLANs
# Liste „20,30=10.0.30.5/24“ → Zeilen „Tag Adresse“
vlan_lines() {
  local item tag addr
  IFS=',' read -ra items <<< "${VLANS// /}"
  for item in "${items[@]}"; do
    [ -n "$item" ] || continue
    tag="${item%%=*}"; addr="dhcp"
    [[ "$item" == *=* ]] && addr="${item#*=}"
    printf '%s %s\n' "$tag" "$addr"
  done
}

check_vlans() {
  local tag addr seen=" "
  while read -r tag addr; do
    [[ "$tag" =~ ^[0-9]+$ ]] && [ "$tag" -ge 1 ] && [ "$tag" -le 4094 ] || { echo "VLAN „$tag“ ist ungültig (1–4094)."; return 1; }
    [[ "$seen" == *" $tag "* ]] && { echo "VLAN $tag ist doppelt."; return 1; }
    [ -n "$VLAN" ] && [ "$tag" = "$VLAN" ] && { echo "VLAN $tag ist bereits das Hauptnetz."; return 1; }
    seen+="$tag "
    [ "$addr" = "dhcp" ] || valid_cidr "$addr" || { echo "Adresse „$addr“ für VLAN $tag ungültig (dhcp oder z. B. 10.0.20.5/24)."; return 1; }
  done < <(vlan_lines)
  [ "$(vlan_lines | wc -l)" -le 9 ] || { echo "Höchstens 9 zusätzliche VLANs."; return 1; }
}

ask_vlans() {
  local v err
  while true; do
    v="$(input "VLANs zum Wecken" "In welchen weiteren VLANs soll das Relay Rechner wecken?\n\nKommagetrennt, z. B.  20,30,40\nFeste Adresse statt DHCP:  20,30=10.0.30.5/24\nLeer = nur das Hauptnetz." "$VLANS")"
    VLANS="$v"
    if err="$(check_vlans)"; then break; fi
    wt --title "Ungültig" --msgbox "$err" 9 64 || true
  done
}

SYSFS_NET="${SYSFS_NET:-/sys/class/net}"
bridge_vlan_aware() { [ "$(cat "${SYSFS_NET}/${BRIDGE}/bridge/vlan_filtering" 2>/dev/null)" = "1" ]; }

advanced_settings() {
  local v mode
  while true; do
    v="$(input_num "Container-ID" "ID des neuen Containers:" "$CTID" 100 999999999)"
    if pct status "$v" >/dev/null 2>&1 || qm status "$v" >/dev/null 2>&1; then
      wt --title "Belegt" --msgbox "ID $v ist bereits vergeben." 8 50 || true
    else CTID="$v"; break; fi
  done
  while true; do
    v="$(input "Hostname" "Hostname des Containers:" "$CT_HOSTNAME")"
    [[ "$v" =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$ ]] && { CT_HOSTNAME="$v"; break; }
    wt --title "Ungültig" --msgbox "Nur Buchstaben, Ziffern und Bindestrich." 8 50 || true
  done
  RAM="$(input_num "Arbeitsspeicher" "RAM in MB (für Greenbone 4096–8192 empfohlen):" "$RAM" 512 32768)"
  DISK="$(input_num "Festplatte" "Größe in GB (für Greenbone ab 20):" "$DISK" 4 512)"
  STORAGE="$(pick_storage rootdir "Speicher für den Container" "$STORAGE")"
  TEMPLATE_STORAGE="$(pick_storage vztmpl "Speicher für die Debian-Vorlage" "$TEMPLATE_STORAGE")"
  BRIDGE="$(pick_bridge)"
  while true; do
    v="$(input "Hauptnetz – VLAN" "VLAN-Tag des Hauptnetzes, über das das Relay ins Internet geht\n(leer = ungetaggt):" "$VLAN")"
    if [ -z "$v" ] || { [[ "$v" =~ ^[0-9]+$ ]] && [ "$v" -ge 1 ] && [ "$v" -le 4094 ]; }; then VLAN="$v"; break; fi
    wt --title "Ungültig" --msgbox "VLAN 1–4094 oder leer." 8 50 || true
  done
  mode="$(wt --title "Hauptnetz – Adresse" --radiolist "Adresse im Hauptnetz:" 12 68 2 \
    "dhcp" "DHCP" "$([ "$IP" = dhcp ] && echo ON || echo OFF)" \
    "static" "Feste IP-Adresse" "$([ "$IP" != dhcp ] && echo ON || echo OFF)")" || cancelled
  if [ "$mode" = "dhcp" ]; then IP=dhcp; GW=""
  else
    while true; do
      v="$(input "Feste IP" "IP-Adresse mit Präfix (z. B. 172.15.15.80/24):" "$([ "$IP" = dhcp ] && echo "" || echo "$IP")")"
      valid_cidr "$v" && { IP="$v"; break; }
      wt --title "Ungültig" --msgbox "Format: 172.15.15.80/24" 8 50 || true
    done
    while true; do
      v="$(input "Gateway" "Gateway des Hauptnetzes:" "${GW:-${IP%.*}.1}")"
      valid_ip "$v" && { GW="$v"; break; }
      wt --title "Ungültig" --msgbox "Bitte eine IPv4-Adresse." 8 50 || true
    done
  fi
  while true; do
    v="$(input "DNS-Server" "DNS-Server (leer = wie Proxmox-Host):" "$DNS")"
    if [ -z "$v" ] || valid_ip "$v"; then DNS="$v"; break; fi
    wt --title "Ungültig" --msgbox "IPv4-Adresse oder leer." 8 50 || true
  done
  ask_vlans
  if yesno "Autostart" "Container beim Start des Proxmox-Hosts automatisch starten?"; then ONBOOT=1; else ONBOOT=0; fi
}

ask_connection() {
  local v
  while [ -z "$PMON_URL" ] || [[ "$PMON_URL" != https://* ]]; do
    PMON_URL="$(input "pmon-Adresse" "Öffentliche Adresse für Relays (pmon → Einstellungen):" "${PMON_URL:-https://relay.mbit.solutions}")"
  done
  while [ "$(printf '%s' "$CODE" | tr -cd 'A-Za-z0-9' | wc -c)" -lt 12 ]; do
    CODE="$(input "Einmalcode" "Einmalcode aus pmon → Scanner → Neue Probe:" "$CODE")"
  done
}

summary_text() {
  local tag addr extra=""
  while read -r tag addr; do extra+="VLAN ${tag} (${addr}), "; done < <(vlan_lines)
  cat <<EOF
Container-ID:   ${CTID}   Hostname: ${CT_HOSTNAME}
Ressourcen:     ${CORES} Kern, ${RAM} MB RAM, ${DISK} GB auf ${STORAGE}
Hauptnetz:      ${BRIDGE}${VLAN:+, VLAN ${VLAN}}, IP ${IP}${GW:+, GW ${GW}}${DNS:+, DNS ${DNS}}
Weckt in:       Hauptnetz${extra:+, ${extra%, }}
pmon:           ${PMON_URL}
Einmalcode:     ${CODE}
EOF
}

ct_exec() {
  pct exec "$CTID" -- env LANG=C.UTF-8 LC_ALL=C.UTF-8 LANGUAGE= \
    DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none "$@" </dev/null
}

# ------------------------------------------------------------- Start
header
[ "$(id -u)" -eq 0 ] || die "Bitte als root auf dem Proxmox-Host ausführen."
command -v pct >/dev/null && command -v pveam >/dev/null || die "Das ist kein Proxmox-VE-Host (pct/pveam fehlen)."
ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
detect_defaults

INTERACTIVE=0
if [ "$MODE" != "auto" ] && [ -t 0 ] && [ -t 1 ] && command -v whiptail >/dev/null; then INTERACTIVE=1; fi
if [ "$INTERACTIVE" = 1 ]; then
  ask_connection
  if [ -z "$MODE" ]; then
    MODE="$(wt --title "pmon-probe – Installation" --menu "Einstellungen für den neuen Container:" 14 72 3 \
      "default"  "Standard  (ID ${CTID}, 1 Kern, ${RAM} MB, DHCP, VLANs wählen)" \
      "advanced" "Erweitert (alle Werte selbst festlegen)" \
      "exit"     "Abbrechen")" || cancelled
  fi
  [ "$MODE" = "exit" ] && cancelled
  if [ "$MODE" = "advanced" ]; then advanced_settings; else ask_vlans; fi
  yesno "pmon-probe – Zusammenfassung" "$(summary_text)\n\nJetzt installieren?" || cancelled
  header
else
  [ -n "$PMON_URL" ] && [ -n "$CODE" ] || die "PMON_URL und CODE fehlen."
  err="$(check_vlans)" || die "$err"
  printf '%s\n\n' "$(summary_text)"
fi
pct status "$CTID" >/dev/null 2>&1 && die "Container $CTID existiert bereits."
if { [ -n "$VLAN" ] || [ -n "$(vlan_lines)" ]; } && ! bridge_vlan_aware; then
  die "Bridge ${BRIDGE} ist nicht VLAN-fähig. In Proxmox: System → Netzwerk → ${BRIDGE} → „VLAN aware“ aktivieren, übernehmen und erneut starten."
fi

msg_info "Suche Debian-${DEBIAN_VERSION}-Vorlage (${ARCH})"
pveam update >/dev/null 2>&1 || msg_warn "pveam update fehlgeschlagen – nutze vorhandene Liste"
TEMPLATE="$(pveam available --section system 2>/dev/null \
  | awk -v p="debian-${DEBIAN_VERSION}-standard_" -v a="_${ARCH}.tar" 'index($2, p) == 1 && index($2, a) > 0 {print $2}' \
  | sort -V | tail -1)"
[ -n "$TEMPLATE" ] || die "Keine Vorlage für Debian ${DEBIAN_VERSION} (${ARCH}) gefunden."
if ! pveam list "$TEMPLATE_STORAGE" 2>/dev/null | grep -qF "vztmpl/${TEMPLATE}"; then
  msg_info "Lade ${TEMPLATE}"
  pveam download "$TEMPLATE_STORAGE" "$TEMPLATE" >/dev/null || die "Download der Vorlage fehlgeschlagen."
fi
msg_ok "Vorlage ${TEMPLATE}"

NET0="name=eth0,bridge=${BRIDGE},ip=${IP}"
[ -n "$GW" ] && NET0="${NET0},gw=${GW}"
[ -n "$VLAN" ] && NET0="${NET0},tag=${VLAN}"
OPTS=(--hostname "$CT_HOSTNAME" --cores "$CORES" --memory "$RAM" --swap "$SWAP"
      --rootfs "${STORAGE}:${DISK}" --net0 "$NET0" --unprivileged 1 --features nesting=1
      --onboot "$ONBOOT" --ostype debian --tags "pmon-probe"
      --description "pmon-probe – interner Scanner für pmon (https://github.com/${REPO})")
[ -n "$DNS" ] && OPTS+=(--nameserver "$DNS")
n=1
while read -r tag addr; do
  # Zusätzliche VLANs: eigene Schnittstelle, bewusst ohne Gateway (kein Routing)
  OPTS+=("--net${n}" "name=eth${n},bridge=${BRIDGE},tag=${tag},ip=${addr}")
  n=$((n + 1))
done < <(vlan_lines)

msg_info "Lege Container ${CTID} an"
pct create "$CTID" "${TEMPLATE_STORAGE}:vztmpl/${TEMPLATE}" "${OPTS[@]}" >/dev/null || die "pct create fehlgeschlagen."
msg_ok "Container ${CTID} angelegt ($((n - 1)) zusätzliche VLANs)"
if ! pct start "$CTID"; then
  msg_error "Container ${CTID} startet nicht – er wird wieder entfernt."
  pct destroy "$CTID" --purge >/dev/null 2>&1 || true
  die "Start fehlgeschlagen."
fi
msg_ok "Container gestartet"

msg_info "Warte auf Netzwerk"
for i in $(seq 1 40); do
  if ct_exec getent hosts raw.githubusercontent.com >/dev/null 2>&1; then break; fi
  [ "$i" -eq 40 ] && die "Container ${CTID} hat kein Internet/DNS – Hauptnetz (Bridge, VLAN, Gateway) prüfen."
  sleep 2
done
msg_ok "Netzwerk bereit"

msg_info "Installiere pmon-probe (nmap, Scanner)"
ct_exec bash -c "apt-get update -qq && apt-get install -y -qq curl ca-certificates python3 >/dev/null"
ct_exec env REPO="$REPO" BRANCH="$BRANCH" PMON_URL="$PMON_URL" CODE="$CODE" \
  INSTALL_METHOD=proxmox-lxc INSTALL_CTID="$CTID" INSTALL_PVE_HOST="$(hostname)" INSTALL_VLANS="${VLANS// /}" \
  bash -c "curl -fsSL '${RAW}/probe/install.sh' | bash" || die "Installation im Container fehlgeschlagen."
msg_ok "pmon-probe installiert und angemeldet"

echo
ct_exec pmon-probe caps | sed 's/^/    /'
cat <<EOF

  ${BD}Fertig.${CL} Die Probe erscheint in pmon unter „Scanner“ mit ihren Netzen und Fähigkeiten.
  Weitere VLANs später:  pct set ${CTID} -net${n} name=eth${n},bridge=${BRIDGE},tag=<VLAN>,ip=dhcp
  Protokoll:             pct exec ${CTID} -- journalctl -u pmon-probe -f
  Scans starten:         pmon → Scanner (erst nach Scan-Freigabe des Kunden)
  Greenbone/Exploit:     folgen als nächstes Modul (Container ist dafür groß genug)

EOF
