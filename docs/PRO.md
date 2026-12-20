# pmon Pro (Entwurf)

> **Nicht verfügbar.** Die Pro-Module sind nicht fertig und werden zurzeit weder verkauft noch über Sponsoring
> freigeschaltet. Bitte dafür nichts bezahlen. Der folgende Text beschreibt nur das geplante Verfahren.

pmon ist quelloffen. Die **leichten, ungefährlichen Prüfungen** sind frei und für alle da:

| Modul | frei | Pro |
|---|:--:|:--:|
| Erkennung (Ping-Sweep) | ✅ | |
| Offene Ports (nmap) | ✅ | |
| TLS-/Zertifikatsprüfung | ✅ | |
| Web-Schwachstellen (nuclei) | ✅ | |
| **Greenbone-Tiefenscan** | | ⭐ |
| **Ausnutzen bekannter Schwachstellen** (Metasploit-Steuerung) | | ⭐ |
| **KI-Compliance** (ISO 27001 / NIS2, lokales Ollama) | | ⭐ |

Die drei schweren Module sind rechenintensiv bzw. heikel und stecken im **privaten
Zusatzpaket `pmon-pro`**. Sie werden über einen **Sponsor-Token** freigeschaltet.

## So funktioniert die Freischaltung

```
GitHub Sponsors  ──►  Prüfdienst (pro.mbit.solutions)  ──►  signierter Token  ──►  pmon
     (Sponsor)          prüft Sponsoring, signiert           einfügen in            prüft offline
                        mit Ed25519-Privatschlüssel          Einstellungen → Pro    mit öff. Schlüssel
```

* Der Token ist ein **Ed25519-signiertes** kleines JSON (`sub`, `tier`, `features`, `exp`).
* pmon prüft die Signatur **offline** mit dem eingebauten öffentlichen Schlüssel – zur Laufzeit
  ist **kein Server** nötig und es werden keine Daten nach außen gegeben.
* Der private Schlüssel liegt **nur beim Entwickler und im Prüfdienst**. Ein kopierter Token
  nützt niemandem ohne aktives Sponsoring, weil er nach `exp` (Standard 60 Tage) abläuft.

## Für Sponsoren

1. Auf <https://github.com/sponsors/yodaeichen> ein Sponsoring abschließen.
2. `https://pro.mbit.solutions` öffnen, mit GitHub anmelden.
3. Angezeigten Token kopieren und in pmon unter **Einstellungen → Pro** einfügen, speichern.
4. Fertig – die Pro-Module erscheinen im Scanner. Vor Ablauf einfach erneut aktivieren.

## Für den Entwickler

**Schlüsselpaar erzeugen** (einmalig):

```bash
python3 tools/pmon_license.py keygen
```

* gibt eine Zeile `PUBLIC_KEY_B64 = "…"` aus → in `app/license.py` eintragen (oder per
  `PMON_LICENSE_PUBKEY` setzen),
* und `PMON_LICENSE_PRIVKEY=…` → **geheim** halten, nur im Prüfdienst setzen.

**Token von Hand ausstellen** (z. B. für sich selbst oder Testzwecke):

```bash
PMON_LICENSE_PRIVKEY=… python3 tools/pmon_license.py issue \
    --sub ich --tier dev --features greenbone,exploit,ai-compliance --days 365
```

**Entwicklermodus** (alles frei, ohne Token – nur lokal):

```bash
PMON_DEV=1
```

**Prüfdienst** aufsetzen: siehe `license-server/README.md`.

## Grenze beim Ausnutzen

pmon **steuert** Metasploit; es werden **keine eigenen Exploits geschrieben**. Das Modul setzt
pro Kunde eine hinterlegte **Scan-Freigabe** voraus, respektiert die **Exploit-Stufe**
(nur sicher / auf Knopfdruck / auch zeitgesteuert) und schließt als **fragil** markierte Geräte
(z. B. Alarmierungstechnik) grundsätzlich aus. Audit-Protokoll inklusive. Rechtlicher Rahmen
(u. a. § 202c StGB) liegt beim Betreiber – dies ist keine Rechtsberatung.
