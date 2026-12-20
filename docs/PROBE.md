# Interner Scanner (pmon-probe)

pmon-probe ist der interne Schwachstellen-Scanner, vergleichbar mit einer „Security-Box“: ein Gerät pro Standort, gesteuert aus pmon, Ergebnisse direkt bei den Geräten und Schwachstellen des Kunden. Wie beim Relay verbindet sich die Probe **nur nach außen** – beim Kunden ist keine Portfreigabe nötig.

> **Stand (Increment 1):** fertig und getestet sind die schonenden Scanner (Geräte finden, Ports & Dienste, TLS/Zertifikate, Web), die Freigabe-Pflicht, die Exploit-Stufen als Einstellung. **Greenbone (Tiefenscan), das Ausnutzen über Metasploit und die KI-Compliance-Bewertung sind vorbereitet, aber noch nicht aktiv** – sie kommen als nächstes Modul auf diesen Unterbau. Der Proxmox-Installer legt den Container schon groß genug für Greenbone an.

## Was die Probe prüft
| Scan | Werkzeug | Findet |
|---|---|---|
| Geräte finden | nmap | unbekannte Geräte im Netz |
| Ports & Dienste | nmap | offene Ports, Dienstversionen; riskante Dienste (Telnet, SMB, RDP, VNC, SNMP …) markiert |
| TLS/Zertifikate | reines Python | abgelaufene/bald fällige Zertifikate, veraltete TLS-Versionen |
| Web | nuclei | bekannte Web-Schwachstellen und Fehlkonfigurationen |
| **Greenbone** | Greenbone CE | *(folgt)* authentifizierter Tiefenscan mit großer CVE-Datenbank |
| **Ausnutzen** | Metasploit | *(folgt)* bestätigt Lücken durch tatsächliches Ausnutzen – gesteuert, nie eigene Exploits |

Die Probe meldet selbst, welche Scanner sie kann; pmon bietet nur diese an.

## Sicherheitsnetz (fest, an einer Stelle erzwungen)
- **Scan-Freigabe Pflicht:** Jeder aktive Scan braucht die hinterlegte Freigabe des Kunden (unter *Kunden* → „Scan-Freigabe erteilt“, mit Datum und Benutzer). Ohne sie lehnt pmon jeden Scan ab. Wird sie entzogen, stoppen auch schon geplante Scans. Pentests ohne Erlaubnis sind strafbar (Stichwort §202c StGB) – kein Rechtsrat, aber die Freigabe ist Pflicht.
- **Fragile/kritische Geräte außen vor:** Geräte, die am Gerät als „fragil“ markiert sind (OT, Drucker, TK, **Feuerwehr-Alarmierung** …), werden aus allen Scans ausgeschlossen, auch aus der Gerätesuche (ab pmon-probe 1.1.0, ältere Probes bekommen solche Aufträge nicht mehr); ein Exploit direkt gegen sie wird hart abgelehnt.
- **Exploit-Stufe je Kunde:**
  - **safe** – nie ausnutzen (Standard)
  - **manual** – ausnutzen nur auf Knopfdruck, nie zeitgesteuert
  - **auto** – ausnutzen auch nach Zeitplan
  Stufe setzen unter *Kunden*. pmon schreibt keine Exploits; das Ausnutzen erledigt auf der Probe das vorhandene Framework (Metasploit).
- **Zeitfenster** je Kunde (z. B. nur nachts, in Ortszeit), **getrennt vom Relay** (die Probe kann nicht wecken), eigener Dienstbenutzer mit nur `CAP_NET_RAW`, jede Ausnutzung wird protokolliert (Audit).

## Installation
In pmon unter **Scanner → Neue Probe** Name und Kunde wählen. pmon zeigt einen Einmalcode (24 h, einmal nutzbar) und die Befehle. Die Probe nutzt dieselbe öffentliche Adresse wie das Relay (`relay.mbit.solutions`); dort ist nur die Scanner-/Relay-Schnittstelle erreichbar.

**Proxmox (empfohlen, für Greenbone vorbereitet):**
```bash
PMON_URL=https://relay.mbit.solutions CODE=ABCD-EFGH-JKLM \
  bash -c "$(curl -fsSL https://raw.githubusercontent.com/yodaeichen/pmon/main/probe/proxmox-install.sh)"
```
Dialoge wie beim Relay (Standard/Erweitert), inkl. mehrerer VLANs. Standard: 2 Kerne, 4 GB RAM, 20 GB – groß genug für Greenbone.

**Raspberry Pi / vorhandenes Linux (schonende Scanner):**
```bash
curl -fsSL https://raw.githubusercontent.com/yodaeichen/pmon/main/probe/install.sh \
  | PMON_URL=https://relay.mbit.solutions CODE=ABCD-EFGH-JKLM bash
```

## Bedienung
- **Scanner:** Probe-Status und Netze, Scan starten (Art, Ziel-CIDR, optional Zeitpunkt), Funde nach Schwere, letzte Scans.
- **Gerät → Interner Scanner:** „fragil“ setzen, Netzwerk-Funde des Geräts.
- **Auf der Probe:** `pmon-probe caps` (Fähigkeiten/Netze), `journalctl -u pmon-probe -f`, `pmon-probe-update`.

## Nächstes Modul
1. **Greenbone CE** als Container auf der Probe, gesteuert über GMP, Ergebnisse als Funde/CVEs in pmon.
2. **Metasploit-Steuerung** hinter den Exploit-Stufen (Validierung bzw. Ausnutzen), voll auditiert.
3. **KI-Compliance** (lokales Modell per Ollama): bewertet die gesammelten Nachweise gegen ISO-27001-/NIS2-Checklisten – als Entscheidungshilfe, nicht als Audit-Siegel.
