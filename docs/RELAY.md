# Fernstart mit pmon-relay

Mit pmon kannst du Rechner bei dir und bei deinen Kunden per Wake-on-LAN einschalten, immer auf demselben Weg. An jedem Standort läuft ein **pmon-relay**, und in pmon steht auf der Geräteseite der Knopf **„Einschalten“**.

## So funktioniert es

```
 pmon (intern)                      Internet                    Standort (dein Netz / Kunde)
 ┌───────────────┐   HTTPS   ┌────────────────────┐   HTTPS (ausgehend)   ┌──────────────┐  Magic Packet  ┌─────────┐
 │ „Einschalten“ │──────────▶│ NPM                │◀──────────────────────│ pmon-relay   │───────────────▶│ Rechner │
 │ signierter    │           │ relay.mbit.solutions│  Auftrag abholen      │ (Pi/LXC/     │  Broadcast im  └─────────┘
 │ Auftrag       │           │ nur /relay/api/…   │                       │  Docker)     │  eigenen Netz
 └───────────────┘           └────────────────────┘                       └──────────────┘
```

1. In pmon auf **Einschalten** klicken. pmon legt einen Auftrag für das Relay des Kunden an und signiert ihn. Das Netz wählt pmon automatisch über die IP-Adresse des Rechners.
2. Das Relay hält eine Verbindung zu pmon offen („lange Abfrage“) und bekommt den Auftrag innerhalb einer Sekunde.
3. Das Relay prüft den Auftrag und sendet das Magic Packet in sein lokales Netz.
4. pmon zeigt „gesendet“ bzw. den Fehler an. Alle Aufträge stehen im Weckprotokoll.

## Sicherheit

| Maßnahme | Wirkung |
|---|---|
| Nur ausgehende Verbindungen | Am Standort ist **keine Portfreigabe** nötig. |
| Funktionsumfang | Das Relay kann **ausschließlich Magic Packets senden**: keine Befehle, keine Shell, kein Fernzugriff. |
| Signierte Aufträge (HMAC-SHA256) | Jedes Relay hat einen **eigenen Schlüssel**. Aufträge ohne gültige Signatur werden verworfen. |
| Einmal-Kennung und Ablaufzeit | Ein Auftrag gilt 10 Minuten und genau einmal. Abgefangene Aufträge lassen sich nicht wiederholen. |
| Ziel-Prüfung | Das Relay sendet nur an Broadcast-Adressen **seiner eigenen Netze**. |
| Kundentrennung | Ein Relay weckt nur Geräte **seines** Kunden. |
| Einmalcode | Die Anmeldung erfolgt mit einem Code (24 h gültig, einmal nutzbar). Danach erhält das Relay seinen Schlüssel. |
| Sperren und Löschen | Ein Relay lässt sich in pmon sofort sperren oder löschen. Sein Schlüssel ist dann wertlos. |
| Öffentliche Adresse | Über `relay.mbit.solutions` ist **nur** die Relay-Schnittstelle erreichbar, die Oberfläche bleibt intern. |
| Rechte | Nur Administratoren und Techniker dürfen wecken. Jeder Auftrag wird mit Benutzer protokolliert. |
| Dienst | läuft als eigener Benutzer ohne Rechte (keine Capabilities, schreibgeschütztes System) |

## Einmal einrichten: öffentliche Relay-Adresse

Relays bei Kunden müssen pmon über das Internet erreichen. Dafür bekommt pmon eine zweite Adresse, die nur die Relay-Schnittstelle zeigt.

1. **DNS:**
   - **Öffentlich:** `relay.mbit.solutions` als CNAME auf deinen DynDNS-Namen.
   - **Pi-hole:** `relay.mbit.solutions` → IP des NPM, damit eigene Relays intern ankommen.
2. **NPM-Proxy-Host** `relay.mbit.solutions` → `http://<pmon-IP>:<Port>`:
   - Wildcard-Zertifikat, *Force SSL* und *Block Common Exploits* einschalten
   - **keine** Zugriffsliste, die Relays kommen von überall
   - Mit dem Skript, auf einem Rechner, der den NPM erreicht:
     ```bash
     DOMAIN=relay.mbit.solutions TARGET_HOST=172.15.15.38 TARGET_PORT=8100 ACCESS_LIST= \
       bash -c "$(curl -fsSL https://raw.githubusercontent.com/yodaeichen/pmon/main/scripts/npm-proxy.sh)"
     ```
3. **pmon → Einstellungen → „Öffentliche Adresse für Relays“:** `https://relay.mbit.solutions` eintragen. Ab dann liefert pmon unter diesem Namen nur noch `/relay/api/…` aus. Alles andere beantwortet es mit 404.

Port 443 ist für den NPM bereits freigegeben, weitere Portfreigaben braucht es nicht.

## Relay installieren

In pmon unter **Relays → Neues Relay** Name und Kunde angeben. pmon zeigt einen **Einmalcode** und die fertigen Befehle für jede Variante.

### Proxmox: eigener Container inkl. VLANs (empfohlen)
Auf dem Proxmox-Host als root:
```bash
PMON_URL=https://relay.mbit.solutions CODE=ABCD-EFGH-JKLM \
  bash -c "$(curl -fsSL https://raw.githubusercontent.com/yodaeichen/pmon/main/relay/proxmox-install.sh)"
```
Der Installer arbeitet mit Dialogen wie die Proxmox Helper Scripts:

- **Standard:** 1 Kern, 256 MB RAM, 2 GB, DHCP. Danach fragt er nur, **in welchen VLANs** das Relay wecken soll.
- **Erweitert:** zusätzlich Container-ID, Hostname, Speicher, Bridge, VLAN und Adresse des Hauptnetzes, DNS und Autostart.
- **VLAN-Eingabe:** `20,30,40` für DHCP in allen drei, `20,30=10.0.30.5/24` für eine feste Adresse in VLAN 30.

Für jedes VLAN bekommt der Container eine eigene Netzwerkkarte, bewusst **ohne Gateway**, das Relay routet also nicht zwischen den Netzen. Der Container ist als `pmon-relay` gekennzeichnet. Ist die Bridge nicht VLAN-fähig, bricht der Installer vorher mit einem Hinweis ab (*System → Netzwerk → vmbr0 → „VLAN aware“*).

Ohne Dialoge, z. B. für eine Kundenvorlage:
```bash
MODE=auto VLANS="20,30" PMON_URL=… CODE=… bash -c "$(curl -fsSL …/relay/proxmox-install.sh)"
```
Weitere VLANs später: `pct set <CTID> -net3 name=eth3,bridge=vmbr0,tag=40,ip=dhcp`. Das Relay meldet sie von selbst an pmon.

### Raspberry Pi, Mini-PC oder vorhandenes Linux
Als root auf dem Gerät:
```bash
curl -fsSL https://raw.githubusercontent.com/yodaeichen/pmon/main/relay/install.sh \
  | PMON_URL=https://relay.mbit.solutions CODE=ABCD-EFGH-JKLM VLANS=20,30 bash
```
Mit `VLANS` legt der Installer die VLAN-Schnittstellen per NetworkManager an (Raspberry Pi OS Bookworm, Debian/Ubuntu mit NetworkManager):

- Namen `pmon-vlan20`, `pmon-vlan30` …
- DHCP oder feste Adresse wie oben
- ohne Standardroute

Der Switch-Port muss diese VLANs **getaggt** liefern (UniFi: *Port Manager → Tagged VLANs*). Ohne `VLANS` richtet er nur das Relay ein.

### Docker (z. B. Synology Container Manager, QNAP Container Station)
```bash
docker run -d --name pmon-relay --restart unless-stopped --network host \
  -v pmon-relay:/var/lib/pmon-relay -e PMON_RELAY_METHOD=docker \
  -e PMON_URL=https://relay.mbit.solutions -e CODE=ABCD-EFGH-JKLM \
  python:3.13-alpine sh -c "wget -qO /usr/local/bin/pmon-relay https://raw.githubusercontent.com/yodaeichen/pmon/main/relay/pmon-relay.py && exec python3 /usr/local/bin/pmon-relay run"
```
`--network host` ist nötig, sonst erreicht das Magic Packet das lokale Netz nicht. VLANs muss hier der Docker-Host selbst haben.

**Nicht auf der UniFi Dream Machine oder anderen Firewalls/Gateways installieren:** Firmware-Updates entfernen eigene Software, und auf dem Gateway sollte so wenig Zusatzsoftware wie möglich laufen.

## Deinstallieren

In pmon unter **Relays → Bearbeiten → Deinstallieren …** steht der passende Befehl. pmon kennt die Installationsart, weil das Relay sie meldet.

| Installiert als | Befehl | Was passiert |
|---|---|---|
| Proxmox-Container | auf dem Proxmox-Host: `CTID=151 bash -c "$(curl -fsSL …/relay/uninstall.sh)"` | Der Container wird gestoppt und gelöscht, mit ihm alle VLAN-Schnittstellen. Container ohne Kennzeichnung `pmon-relay` werden **nicht** angefasst. |
| Linux / Raspberry Pi | auf dem Gerät: `curl -fsSL …/relay/uninstall.sh \| bash` | Entfernt werden Dienst, Programm, Zugangsdaten, Dienstbenutzer und die vom Installer angelegten VLAN-Verbindungen `pmon-vlan…`. Mit `KEEP_VLANS=1` bleiben die VLANs. |
| Docker | `docker rm -f pmon-relay && docker volume rm pmon-relay` | Container und Zugangsdaten werden gelöscht. |

Danach das Relay **in pmon löschen**. Dafür gibt es auf derselben Seite einen Knopf. Sein Schlüssel ist dann sofort ungültig, auch wenn das Gerät verloren ging. Die Skripte fragen vor dem Löschen nach, mit `YES=1` laufen sie ohne Rückfrage.

## Bedienung

- **Geräteseite → Fernstart:**
  - Die MAC-Adresse kommt automatisch aus Action1 bzw. per SSH. Fehlt sie, kannst du sie eintragen. Von Hand gepflegte Werte überschreiben Scans nicht.
  - **Einschalten:** wählt automatisch Relay und Netz passend zur IP. Bei Bedarf wählst du selbst aus.
- **Relays:** Status, gemeldete Netze, letzte Verbindung, Sperren und Löschen. Dazu das **Weckprotokoll** mit den letzten 50 Aufträgen.
- **Auf dem Relay:**
  - `pmon-relay status`: Anmeldung und erkannte Netze
  - `pmon-relay test --mac AA:BB:CC:DD:EE:FF`: Paket direkt senden, zum Testen ohne pmon
  - `journalctl -u pmon-relay -f`: Protokoll
  - `pmon-relay-update`: aktualisieren

## Voraussetzungen am Rechner

- Wake-on-LAN im **BIOS/UEFI** aktivieren. Bei Dell z. B. zusätzlich „Deep Sleep Control“ ausschalten.
- **Windows:** Geräte-Manager → Netzwerkadapter → Energieverwaltung → „Gerät kann den Computer aus dem Ruhezustand aktivieren“ und „Nur Magic Packet“. Zusätzlich den **Schnellstart** abschalten (Energieoptionen), sonst reagiert die Netzwerkkarte nach dem Herunterfahren oft nicht.
- **Netzwerkkabel:** WLAN-Wake funktioniert praktisch nie.
- **Für Server:** iDRAC, iLO oder IPMI sind zuverlässiger und sollten bevorzugt werden.

## Fehlersuche

| Meldung | Ursache |
|---|---|
| „wartet auf Relay“ → „abgelaufen“ | Das Relay war 10 Minuten nicht verbunden. Gerät, Netz und `journalctl -u pmon-relay` prüfen. |
| „Ziel-Broadcast gehört nicht zu den Netzen dieses Relays“ | Das Netz des Rechners hat das Relay nicht (mehr). VLAN-Schnittstelle fehlt. |
| „gesendet“, der Rechner startet aber nicht | Wake-on-LAN im BIOS oder am Adapter aus, Windows-Schnellstart aktiv oder MAC-Adresse falsch. Test vor Ort: `pmon-relay test --mac …`. |
| Relay meldet „pmon lehnt dieses Relay ab“ | Das Relay ist in pmon gesperrt oder gelöscht. Neu anmelden: `/var/lib/pmon-relay/relay.json` löschen und den Installer mit neuem Code ausführen. |
