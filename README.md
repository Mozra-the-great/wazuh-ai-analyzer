# 🛡️ Wazuh AI Analyzer

> ⚠️ **Sicherheitshinweis:** Das Dashboard zeigt eine priorisierte Liste deiner Sicherheitsschwachstellen inklusive betroffener Systeme. Exponiere es **niemals direkt ins Internet** ohne Authentifizierung.
> Betreibe es hinter einem SSH-Tunnel, VPN oder einem Reverse Proxy mit HTTPS.
> Das integrierte Login (Benutzername + Passwort) schützt den Zugriff – stelle trotzdem sicher, dass der Port nicht öffentlich erreichbar ist.

Analysiert Wazuh SIEM-Alerts automatisch mit **Google Gemini AI** und stellt sie in einem Web-Dashboard dar – mit KI-Erklärung, Schweregrad-Einstufung und konkreten Handlungsempfehlungen auf Deutsch.

Kostenlos nutzbar mit dem Google AI Studio Free Tier (Tageskontingent je Modell, aktuell 500 Anfragen/Tag für `gemini-3.1-flash-lite`; siehe [Anfragen sparen](#anfragen-sparen-gemini-free-tier)).
Du brauchst einen eigenen API-Key; prüfe die Nutzungsbedingungen deines Anbieters.

---

## Features

- 🔐 **Login-Schutz** – Benutzername + Passwort (Werkzeug-Hash), serverseitige Sessions, CSRF-Schutz, Brute-Force-Sperre, strikte CSP
- 🧠 **Zwei Analyse-Modi** – `llm` (Gemini-Sprachmodell, frei formulierte Erklärung und Empfehlung) oder `decision` (Gemini Decision 1: kalibrierte Ja/Nein-, Auswahl- und Rubrik-Entscheidungen je Alert-Gruppe, Texte aus festen Vorlagen); Wahl per `ANALYSIS_MODE`
- 📂 **Historische Analyse** – scannt beim ersten Start die vorhandenen Alert-Logs und holt nach einem Neustart oder Ausfall alles nach, was in der Zwischenzeit geschrieben wurde
- 🔄 **Log-Rotation-Support** – erkennt Wazuh-Log-Rotation (`alerts.json` → `YYYY/Mon/ossec-alerts-DD.json.gz`), liest die alte Datei zu Ende und macht mit der neuen bei Byte 0 weiter, ohne doppelte oder fehlende Alerts
- ⏳ **Batching** – sammelt Alerts und gruppiert sie nach Regel, um Anfragen zu sparen
- 🔁 **Persistente Retry-Queue** – bei Quota-Erschöpfung (429), HTTP 5xx, Timeouts und Verbindungsfehlern bleiben Batches in der Datenbank und werden mit Backoff erneut gesendet; ein Neustart verliert nichts
- 🌐 **Web-Dashboard** – gebaut mit [kern](https://github.com/Mozra-the-great/kern) (Svelte 5), hell und dunkel, Desktop und Mobil
- 🛡️ **Gehärtet** – unprivilegierter Service-User, systemd-Sandbox (`systemd-analyze security` 1.2), API-Key als systemd-Credential, reproduzierbares und attestiertes Release-Tarball

---

## Wie es funktioniert

```
Wazuh alerts.json
      ↓  (Live-Tail + Nachholen, Lesestelle = Datei-Identität + Byte-Offset, siehe unten)
  Bereinigung (ingest/sanitize: einziges Tor für Alert-Felder)
      ↓  (nach BATCH_MAX Alerts ODER BATCH_TIMEOUT Sekunden)
  Gruppierung nach Rule-ID
      ↓
  Analyse-Backend: llm (Gemini generateContent) oder decision (Gemini Decision 1)
      ↓  (Antwort strikt geprüft, Enums per Whitelist)
  SQLite (WAL)  →  JSON-API  →  Web-Dashboard
```

Fehler beim Anbieter landen in einer persistenten Retry-Queue:

| Fehler | Verhalten |
|---|---|
| 429 (Quota/Rate-Limit) | Wartezeit aus `Retry-After`, sonst aus den Fehlerdetails (Tages- oder Minutenlimit), sonst aus dem Text; der Batch bleibt erhalten (höchstens `QUEUE_MAX_AGE_HOURS`) |
| HTTP 5xx / 408 / 425, Timeout, Verbindungsfehler | Backoff 1 min → 1 h; nach `RETRY_MAX_AGE_HOURS` ohne Erfolg → `error` |
| HTTP 401 / 403 / 404, 400 mit Key- oder Regionsfehler | Konfigurationsfehler: Batches bleiben geparkt, bis der Key korrigiert ist |
| Unlesbare Antwort | höchstens `RETRY_BAD_RESPONSE_MAX` Versuche, dann `error` |
| anderer 4xx | sofort `error` (ab dem 3. Batch in Folge wie ein Konfigurationsfehler geparkt) |

Details: [docs/decision-api.md](docs/decision-api.md) (Decision-Modus, Fehlermodell),
[docs/configuration.md](docs/configuration.md) (Retry- und Quota-Einstellungen).

---

## Voraussetzungen

- Linux mit systemd (getestet: Debian 12), Python 3.11 oder neuer mit `venv`
- Wazuh Manager installiert und aktiv
- Internetzugang für die Gemini API und für PyPI (die Pakete sind per sha256 gepinnt)
- Gemini API Key (Google AI Studio): [aistudio.google.com/app/apikey](https://aistudio.google.com/app/apikey)

---

## Installation und Update

Jede Version ist ein Release-Tarball (`wazuh-ai-analyzer-<version>.tar.gz` mit `SHA256SUMS` und
Build-Attestierung) auf der [Release-Seite](https://github.com/Mozra-the-great/wazuh-ai-analyzer/releases).
Kurzfassung:

```bash
sha256sum --check --strict SHA256SUMS
gh attestation verify wazuh-ai-analyzer-<version>.tar.gz --repo Mozra-the-great/wazuh-ai-analyzer
tar -xzf wazuh-ai-analyzer-<version>.tar.gz && cd wazuh-ai-analyzer-<version>
sudo ./deploy/install.sh --gemini-key-file /root/gemini-key
```

Ein Update ist derselbe Ablauf mit dem neuen Tarball; Datenbank, Lesestelle und Session-Key bleiben
erhalten, die vorherige Version bleibt unter `releases/` für den Weg zurück. Vollständige Anleitung
(Zugriff auf die Alerts, Container, Shadow-Betrieb, Rollback): [docs/install.md](docs/install.md),
im Tarball als `INSTALL.md`.

**Umstieg vom alten Einzeldatei-Dienst (`analyzer.py`):** Der alte Dienst und sein Installer
(`install.sh` im Repo-Wurzelverzeichnis, `checksums.sha256`) sind seit der Version nach 2.2.0 nicht
mehr Teil des Repos; zuletzt enthalten im Tag `v2.2.0`. Installationen, die noch auf einen älteren
Commit oder Tag gepinnt sind, laufen unverändert weiter, bekommen aber keine Korrekturen mehr. Sie
steigen mit dem Release-Tarball um, die bestehende `/etc/wazuh-ai-analyzer.env` funktioniert weiter
(siehe „Upgrade“ und „Roll back“ in [docs/install.md](docs/install.md)).

---

## Konfiguration

Alle Einstellungen liegen in `/etc/wazuh-ai-analyzer.env` (der API-Key liegt getrennt in
`/etc/wazuh-ai-analyzer/gemini` und wird per `LoadCredential=` gelesen):

```bash
sudo nano /etc/wazuh-ai-analyzer.env
sudo systemctl restart wazuh-ai-analyzer
```

Jede Variable mit Default und gültigem Wertebereich steht in
[docs/configuration.md](docs/configuration.md); `python -m wazuh_ai_analyzer check-config` prüft die
Datei und zeigt die wirksamen Werte (Secrets maskiert). Die wichtigsten:

| Variable | Default | Beschreibung |
|---|---|---|
| `ANALYSIS_MODE` | `llm` | `llm` oder `decision` |
| `GEMINI_MODEL` / `DECISION_MODEL` | `gemini-flash-lite-latest` / `gemini-decision-1` | Modell je Modus |
| `DECISION_THRESHOLDS` | `critical=0.3,high=0.5,medium=0.7,low=0.8,info=never` | ab welcher Relevanz ein Finding entsteht (Modus `decision`) |
| `MIN_LEVEL` | `5` | Wazuh-Levels darunter werden ignoriert |
| `BATCH_MAX` / `BATCH_TIMEOUT` | `25` / `300` | Alerts pro Anfrage / Sekunden bis zum Senden eines nicht vollen Batches |
| `BATCH_TIMEOUT_QUIET` | `0` (= `BATCH_TIMEOUT`) | längere Wartezeit für Batches ohne dringende Alerts, siehe [Anfragen sparen](#anfragen-sparen-gemini-free-tier) |
| `INFRA_CONTEXT` | generisch | kurze Beschreibung deiner Infrastruktur für passendere Einstufungen |
| `RETENTION_DAYS` | `0` | ältere `done`-/`error`-Batches löschen (`0` = alles behalten) |
| `LISTEN_HOST` / `PORT` | `127.0.0.1` / `8765` | Bind-Adresse des Dashboards |
| `DASHBOARD_USER` / `DASHBOARD_PASSWORD_HASH` | `admin` / – | Login |
| `TRUSTED_PROXY_HOPS` / `TRUSTED_PROXY_ADDRESSES` | `0` / – | Reverse Proxy, siehe unten |
| `GEMINI_PROXY` | – | ausgehender Proxy für die Anfragen an Google (Prozess-Proxyvariablen werden ignoriert) |

Passwort-Hash erzeugen (im venv der installierten Version):

```bash
/opt/wazuh-ai-analyzer/current/venv/bin/python -c "from werkzeug.security import generate_password_hash; print(generate_password_hash('neues_passwort'))"
```

---

## Lesestelle (Watermark)

`data/watermark.json` (Format v2) merkt sich, wie weit die Alerts gelesen sind:

- **`live`** – die Datei, die der Live-Watcher gerade liest: Device/Inode, Byte-Offset (im
  unkomprimierten Strom) und ein Hash der ersten Zeile. Der Hash erkennt dieselbe Datei auch
  nach Umbenennen, Hardlink und `gzip` (neuer Inode). Der Offset wird erst fortgeschrieben,
  **nachdem** der Batch mit den gelesenen Alerts in der Datenbank steht – ein Absturz liest
  höchstens ein paar Zeilen erneut, verliert aber keine.
- **`backlog`** – Abschnitte, die noch nachgeholt werden (gedrosselt mit `HISTORY_BATCH` /
  `HISTORY_PAUSE`, Quota-bewusst).

Beim Start wird das mit dem Dateisystem abgeglichen:

| Befund | Verhalten |
|---|---|
| gleiche Datei, Offset kleiner als Dateiende | der Rest kommt als Nachhol-Abschnitt, Live startet am Ende |
| Datei rotiert | die Vortagsdatei (`ossec-alerts-DD.json(.gz)`, per Hash gefunden) ab Offset zu Ende lesen, danach alle neueren Tagesarchive, danach die neue `alerts.json` ab Byte 0 |
| Datei gekürzt | von vorn lesen |
| Vorgängerdatei nicht mehr auffindbar | Warnung im Log; nur neuere Archive und die aktuelle Datei |
| kein Watermark (Erstinstallation) | vorhandene Alert-Logs neben `alerts.json` und die aktuelle Datei historisch analysieren; Tagesarchive älterer Tage werden **nicht** automatisch aufgerollt (Quota) |
| altes Format (`{pfad: zeilennummer}`) | Migration ohne erneutes Analysieren: Live startet am aktuellen Dateiende, Kopie als `watermark.json.v1.bak` |
| unlesbare Datei | wie altes Format, Kopie als `watermark.json.corrupt` |

---

## Anfragen sparen (Gemini-Free-Tier)

Das Free-Tier begrenzt die Anfragen pro Tag (Stand 2026-10: 500 für `gemini-3.1-flash-lite`, 15/min;
Reset 00:00 Pacific). Jeder Batch ist genau eine Anfrage, also zählt die **Anzahl der Batches**, nicht
die der Alerts. Gemessen an einer echten Installation: ruhige Tage hatten ~200–270 Batches mit
durchschnittlich 6–10 Alerts, nach dem Herunterstufen von Rauschquellen sogar nur 2,4 Alerts pro Batch,
weil der 5-Minuten-Timeout immer wieder fast leere Batches sendet. Ein Rauschbursts (hier eine Regel
mit 26 000 Alerts/Tag) füllt dagegen Batches zu 25 Alerts und verbraucht das Kontingent in Stunden;
das löst man an der Quelle (Wazuh-Regel herunterstufen) bzw. mit `MIN_LEVEL`, nicht im Analyzer.

Stellschraube im Analyzer: `BATCH_TIMEOUT_QUIET` (siehe oben). Replay der Batches vom 24.09.–07.10.
(Level-≥10-Alerts weiter nach 300 s): `900` halbiert die Batches ruhiger Tage (242 → 116/Tag, −52 %),
`1800` → 87/Tag (−64 %); die Zahl der Alert-Gruppen sinkt dabei mit (−31 % / −38 %), weil gleiche
Regeln in einem größeren Batch zu einer Gruppe zusammenfallen. Der Preis ist Latenz: Alerts unter
`URGENT_LEVEL` können bis zu `BATCH_TIMEOUT_QUIET` warten.

---

## Abhängigkeiten (Hash-Pinning)

`requirements.txt` ist mit `pip-compile --generate-hashes` aus `requirements.in` erzeugt und
enthält für jedes Paket (auch transitive) einen SHA256. Der Installer (`deploy/install.sh`) und die CI installieren mit
`pip install --require-hashes -r requirements.txt`; ein manipuliertes PyPI-Release wird abgelehnt.
Version anheben (mit Python 3.12, den Datei-Header unverändert lassen – Dependabot liest Python-Version
und Optionen daraus): Pin in `requirements.in` ändern, dann

```bash
pip install pip-tools
pip-compile --generate-hashes --strip-extras --output-file=requirements.txt requirements.in
```

Dependabot hält die Pins per Wochen-PR aktuell (siehe `.github/dependabot.yml`).

---

## Hinter einem Reverse Proxy

`LISTEN_HOST=127.0.0.1` und `TRUSTED_PROXY_HOPS=1`, wenn der Proxy auf demselben Host läuft; läuft er
auf einem anderen Host, zusätzlich `TRUSTED_PROXY_ADDRESSES=<Adresse des Proxys>`. Ohne diese Angaben
entfernt der Server `X-Forwarded-*` selbst, damit kein Client die IP für die Login-Sperre fälschen kann.
Details, Header und CSP: [docs/web.md](docs/web.md).

```nginx
server {
    listen 443 ssl;
    server_name wazuh-ai.example.org;

    location / {
        proxy_pass         http://127.0.0.1:8765;
        proxy_set_header   Host              $host;
        proxy_set_header   X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header   X-Forwarded-Proto $scheme;
    }
}
```

---

## Dateien auf dem Host

```
/opt/wazuh-ai-analyzer/
├── current -> releases/<version>   # was die Unit startet
├── releases/<version>/             # Code, gebautes Dashboard, venv (für den Dienst nur lesbar)
└── data/                           # nur der Service-User, 0700
    ├── analyses.db                 # SQLite (WAL) – Batches und Findings
    ├── watermark.json              # Lesestelle und offene Nachhol-Abschnitte
    └── session.key                 # Schlüssel für das Login-CSRF-Token (0600)

/etc/wazuh-ai-analyzer.env          # Konfiguration (0600, ohne Secrets)
/etc/wazuh-ai-analyzer/gemini       # API-Key (root, 0600, per LoadCredential= gelesen)
/etc/systemd/system/wazuh-ai-analyzer.service
```

Nützliche Befehle:

```bash
systemctl status wazuh-ai-analyzer
journalctl -u wazuh-ai-analyzer -f
sudo systemd-analyze security wazuh-ai-analyzer
```

---

## Sicherheit & Hardening

### Warum das Dashboard schützen?

Das Dashboard zeigt priorisierte Sicherheitsschwachstellen deiner Infrastruktur, betroffene Hostnamen und konkrete Angriffsvektoren. Für einen Angreifer wäre es ein fertiger Ziel-Katalog.

### Implementierte Schutzmaßnahmen

| Maßnahme | Details |
|---|---|
| Dedizierter Service-User | Läuft als unprivilegierter System-User `wazuh-ai-analyzer` (kein root), Lesezugriff auf die Alerts per ACL oder Gruppe |
| systemd-Sandbox | `ProtectSystem=strict`, keine Capabilities, Seccomp-Filter, `/var/ossec` bis auf das Alert-Verzeichnis ausgeblendet; Schreibzugriff nur auf `data/` (`systemd-analyze security` 1.2) |
| Login-Pflicht | Jede API-Route erfordert eine Session (Ausnahmen: Session-Abfrage und Login); Seiten leiten zum Login um |
| Passwort-Hashing | Werkzeug-Hash – Klartext wird nie gespeichert; auch ein unbekannter Benutzername kostet eine Hash-Prüfung |
| Brute-Force-Schutz | `LOGIN_MAX_ATTEMPTS` Fehlversuche je Client in 60 s, danach 429 |
| Sessions | Serverseitig (`web_sessions`), 256-Bit-IDs, neue ID bei jedem Login, Logout löscht die Session |
| Cookies | `__Host-`-Präfix, `HttpOnly`, `Secure`, `SameSite=Strict` |
| CSRF | Same-Origin-Prüfung und Token im Header für jeden schreibenden Request, auch für den Login |
| Header | Strikte CSP ohne `unsafe-inline`/`unsafe-eval`, `X-Frame-Options: DENY`, HSTS, `no-store` |
| Proxy-Header | `X-Forwarded-For` wird nur mit `TRUSTED_PROXY_HOPS` und nur von erlaubten Proxys ausgewertet |
| Antwort-Whitelist | `overall_risk` und `severity` werden gegen Enum geprüft – Prompt Injection landet nicht in der DB |
| Prompt-Isolation | Alert-Felder (`full_log`, Agent, Benutzer, IP …) sind angreiferbeeinflussbar: Steuer-/Formatzeichen und Zeilenumbrüche werden entfernt, alles ist längenbegrenzt und geht nur als JSON-Zeile in einen Datenblock mit zufälligen Markierungen pro Anfrage; System- und Prompt-Text erklären den Block zu unvertrauenswürdigen Daten |
| Antwort-Schema | Die Modellantwort (Modus `llm`) wird strikt geprüft (`validate_result`): nur `summary`/`overall_risk`/`findings`, Enums per Whitelist, Texte bereinigt und begrenzt, `affected_agents`/`rule_ids` nur aus dem Batch, max. 50 Findings. Falsche Form → wie unlesbare Antwort (begrenzte Wiederholung). Stuft das Modell eine Regel mit Level ≥ 12 als `info`/`low` ein, wird das nur geloggt und in `runtime.suspicious_downgrades` gezählt |
| noindex Meta-Tag | Suchmaschinen indexieren das Dashboard nicht |
| Generischer Titel | `Security Dashboard` statt produktspezifischer Name (erschwert Shodan-Fingerprinting) |
| WAL-Modus | SQLite Write-Ahead Logging – keine "database is locked" Fehler unter Last |
| Datei-Identität | Log-Rotation wird erkannt; die Lesestelle hängt an der Datei, nicht am Pfad – kein Alert-Verlust und keine Doppelanalyse nach Rotation oder Neustart |

### Option 1: SSH-Tunnel (empfohlen für Einzelnutzer)

Standard-Konfiguration: `LISTEN_HOST=127.0.0.1`. Zugriff von deinem PC:

```bash
ssh -L 8765:127.0.0.1:8765 user@wazuh-server
# Dann im Browser: http://localhost:8765
```

### Option 2: Reverse Proxy mit HTTPS

```bash
# Nginx mit Let's Encrypt (certbot)
apt-get install -y nginx certbot python3-certbot-nginx
certbot --nginx -d wazuh-ai.example.org
```

Nginx-Konfiguration wie im Abschnitt [Hinter einem Reverse Proxy](#hinter-einem-reverse-proxy) oben.

---

## Aufbau des Repos

| Pfad | Inhalt |
|---|---|
| `wazuh_ai_analyzer/` | der Dienst: `config`, `ingest/` (Tail, Nachholen, Lesestelle, Bereinigung), `analysis/` (Backends `llm` und `decision`), `pipeline/` (Retry-Queue, Quota-Gates, Worker), `storage/` (Schema mit additiven Migrationen, eingefrorene Lese-Schnittstelle), `web/` (waitress + Flask: Auth, Sessions, CSRF, CSP, API) |
| `ui/` | Dashboard: Vite + Svelte 5 + kern, Vitest und Playwright |
| `deploy/` | systemd-Unit, Drop-ins für Container, Beispiel-Konfiguration, Installer |
| `scripts/` | `build_release.py` (reproduzierbares Tarball), `evaluate.py` (Vergleich `decision` gegen `llm`) |
| `docs/` | Installation, Konfiguration, Web-Layer, Decision-API, Release, Auswertungen |
| `tests/v2/` | Unit-, Vertrags- (DB-Schema, Lesestelle, API-Schlüssel) und Pipeline-Tests |

| Komponente | Details |
|---|---|
| Backend | Python ≥ 3.11, Flask hinter waitress, `mypy --strict` |
| KI | Gemini über REST (`requests`), Modus `llm` oder `decision` |
| Datenbank | SQLite (WAL); das Schema ist eine öffentliche Lese-Schnittstelle und ändert sich nur additiv |
| Frontend | Svelte 5 + [kern](https://github.com/Mozra-the-great/kern), strikte CSP ohne Inline-Code |
| Service | systemd-Sandbox (u. a. `ProtectSystem=strict`, `CapabilityBoundingSet=`, `SystemCallFilter=@system-service`) |
| CI | pytest, mypy, ruff, ShellCheck, CodeQL, pip-audit, npm audit, gitleaks, reproduzierbarer Release-Build |

---

## Lizenz

GNU General Public License v3.0 — siehe [LICENSE](LICENSE).
