# pmon Pro – Prüfdienst (GitHub Sponsors)

Kleiner Dienst, der GitHub-Sponsoren einen signierten Freischalt-Token für pmon Pro ausstellt.
Läuft z. B. als eigener LXC/Container unter `pro.mbit.solutions` hinter dem Nginx Proxy Manager.

## Einrichten
1. **OAuth-App** bei GitHub anlegen (Settings → Developer settings → OAuth Apps):
   - Homepage: `https://pro.mbit.solutions`
   - Callback: `https://pro.mbit.solutions/callback`
2. **Signierschlüssel:** `python3 ../tools/pmon_license.py keygen` – den privaten hier als
   `PMON_LICENSE_PRIVKEY` setzen, den öffentlichen in `app/license.py` von pmon eintragen.
3. Dienst starten:
   ```bash
   pip install -r requirements.txt
   GITHUB_CLIENT_ID=… GITHUB_CLIENT_SECRET=… MAINTAINER=yodaeichen \
     BASE_URL=https://pro.mbit.solutions PMON_LICENSE_PRIVKEY=… \
     uvicorn app:app --host 0.0.0.0 --port 8070
   ```
4. In pmon unter *Einstellungen → Pro* die Adresse `https://pro.mbit.solutions` als
   Aktivierungs-Adresse eintragen.

## Stufen
`TIERS_JSON` ordnet den monatlichen Sponsor-Betrag den Features zu, z. B.:
```
{"1":["greenbone"],"15":["greenbone","exploit","ai-compliance"]}
```
Mit `PMON_RETURN_URL=https://pmon.mbit.solutions` springt die Aktivierung direkt nach pmon zurück.

Der private Schlüssel liegt **nur** hier und beim Entwickler. pmon prüft den Token offline
mit dem öffentlichen Schlüssel – dieser Dienst muss zur Laufzeit von pmon nicht erreichbar sein.
