# ARD SEO-Toolbox auf Hetzner

Dieser erste Port verwendet den [EveryApp-Perimeter](../../packages/perimeter/src/gateway.ts) und das [SDK-Identitätsformat](../../packages/sdk/src/internal/identity.ts) unverändert. Ein Node-Prozess liefert den Launcher und bindet OIDC, PostgreSQL und private HTTP-Ziele an den Perimeter an. Die Cloudflare-Version bleibt parallel im Repository.

```text
Browser → bestehendes Traefik (TLS, exakte Hosts) → Loopback-Gateway
                                                    ├─ OIDC → authentik
                                                    ├─ PostgreSQL → Sessions & App-Freigaben
                                                    └─ pro App isoliertes Podman-Netz → App
```

## Umfang und Entscheidungen

| Cloudflare bzw. Upstream | Hetzner-Port |
| --- | --- |
| Worker Runtime, Vite/Cf-Build | Node, OCI-Image, Rootless Podman 4.9 und systemd-Benutzerdienste |
| Better Auth und Cloudflare Access | authentik als OIDC-Provider, Authorization Code mit PKCE S256, State, Nonce, Signaturprüfung und hostgebundenen Sitzungen |
| D1 und KV | Neues PostgreSQL-Schema für Portalmitglieder, Sitzungen und App-Freigaben. Kein Import von Upstream-D1/KV. |
| Service Bindings, Dispatch und Worker-DNS | EveryApp-Perimeter mit fest konfigurierten privaten HTTP-Upstreams und je App eigenem Host. Signierte, kurzlebige RS256-Identität für genau eine Audience. |
| TanStack-Verwaltung, Cloudflare-Installer, öffentliche App-Routen, generischer Provider- und WebSocket-Proxy, nativer MCP-Host, native Clients | Nur die unten beschriebenen Gateway-Bausteine sind portiert. Launcher und App-Gateway sind getrennt von diesen Upstream-Funktionen. Keine Annahme, dass bestehende EveryApp-Worker unverändert laufen. |

Die App-Registry ist eine private Betriebsdatei. Rollen/Freigaben gehören in PostgreSQL. Die Toolbox fragt sie auf jeder App-Anfrage ab, auch wenn bereits eine Sitzung besteht. Eine Gruppe ist hier eine **Portalgruppe**, keine automatisch synchronisierte authentik-Gruppe. Änderungen in authentik allein sperren keine bestehende Toolbox-Sitzung. Für sofortige Sperren zusätzlich das Portalmitglied deaktivieren oder die App-Freigabe in PostgreSQL entziehen. Die Sitzung läuft höchstens 30 Minuten. Toolbox-Logout widerruft alle Toolbox-Sitzungen dieses Kontos, aber nicht die Sitzung in authentik.

Für unabhängig veröffentlichte Apps sind separate Repositories und Betriebsverzeichnisse sinnvoll. Für OpenSEO ist der [Fork bereits vorhanden](https://github.com/jpigla/open-seo) und [Self-Hosting vom Projekt beschrieben](https://github.com/every-app/open-seo/blob/main/docs/SELF_HOSTING_DOCKER.md). Das OpenSEO-Profil koppelt den privaten HTTP-Dienst und die freigegebenen Provider an dieses Gateway. Keine offene Ersteinrichtung, kein öffentlicher Backend-Port und kein Identitäts-Header ohne Verifikation. Für Apps ohne EveryApp-SDK einen app-spezifischen Adapter vorsehen, der das JWT prüft und nur die vom Backend erwartete Identität weitergibt. Die App bleibt für Autorisierung *innerhalb* ihrer eigenen Daten zuständig.

Compose kann lokale Stacks abbilden, ist auf diesem Host für den Gateway-Betrieb aber nicht nötig. Coolify würde für die beauftragte Installation ein zweites Deployment-System und zusätzliche Docker-Rechte einführen. Hier nutzen wir den vorhandenen Traefik, Podman/systemd und GitHub Actions mit einem Pull vom Host. Keine CI-SSH-Zugangsdaten. Falls authentik neu aufgesetzt wird, getrennte PostgreSQL-Instanz und getrennte Backups vorsehen. Der Portal-User ist kein DB-Superuser.

## Erstinstallation und Betrieb

Unter `/srv/apps/ard-toolbox` als Mitglied von `app-deploy` zunächst `src/` mit einem geprüften Checkout befüllen. Den Checkout aus einem sauberen Git-Archiv oder direkt aus dem Fork übernehmen, niemals mit lokalen Geheimnissen oder Build-Artefakten. Danach `src/deploy/hetzner/ops/install.sh` ausführen. Pfade sind absichtlich fest für diese Installation. Runtime-Konfiguration, Daten und Backups liegen getrennt vom Quellbaum und sind nur für das Dienstkonto lesbar. Podman nutzt eine interne DB-Bridge für `10.89.0.10` und eine separate Egress-Bridge fürs Gateway. Den DB-Subnetzbereich bei einer Neuinstallation auf Kollisionen prüfen. Podman 4.9/CNI auf diesem Host bietet kein internes DNS, deshalb ist die DB-IP fest.

```sh
systemctl --user status ard-toolbox.service ard-toolbox-db.service
curl -fsS http://127.0.0.1:18442/health
curl -sS -o /dev/null -w '%{http_code}\n' -H 'Host: ard.jpigla.de' http://127.0.0.1:18442/
journalctl --user -u ard-toolbox.service -u ard-toolbox-db.service
```

Ohne OIDC liefert die Toolbox 503. `/health` prüft den Datenbankzugriff und meldet den Konfigurationszustand von OIDC, prüft aber keine IdP-Erreichbarkeit und keinen Login. OIDC-Callbacks und Query-Strings mit Autorisierungscodes nicht in Proxy-Logs übernehmen.

### Einmalig durch Administration einzurichten

1. **Traefik und DNS.** A-Record für `ard.jpigla.de` zeigt bereits auf den Server. Traefik läuft als root im System-Docker, `ki-agent` hat keinen Zugriff auf den Socket. Das Portal und der IdP sind im vorhandenen File-Provider eingerichtet. Der Gateway verwendet den vertraulichen authentik-Provider am öffentlichen HTTPS-Issuer. Im vorhandenen File-Provider (ggf. zuerst einen überwachten Konfigurationsordner in Traefik einbinden) einen exakten TLS-Router mit dem bestehenden Zertifikatsresolver auf das Gateway anlegen. Den originalen Host-Header durchreichen. Vorlage in `ops/traefik.example.yml`. Den Portal-Router mit niedriger Priorität belassen, `/etc` nicht übernehmen und die vorhandenen spezifischen Router unangetastet lassen. Kein Router auf eine App direkt. Login-Endpunkte am Proxy pro Quell-IP begrenzen und Authentik- sowie Gateway-Ausfälle überwachen.
2. **Verbindung von System-Docker zu Loopback.** Traefiks `127.0.0.1` ist im Docker-Netz nicht der Host. Bei Bridge-Betrieb einen Host-Relay im Administrator-Kontext bereitstellen, etwa `systemd-socket-proxyd`, mit `ListenStream=<Traefik-Docker-Bridge-Gateway>:18443` und Ziel `127.0.0.1:18442`. Firewall auf den Traefik-Container bzw. ein dediziertes Proxy-Netz beschränken, keinen öffentlichen Listener hinzufügen. Die Bridge-Adresse und den TLS-Resolver aus der laufenden Traefik-Konfiguration übernehmen. Auf dem Host lauscht `ard-relay-portal.socket` am Docker-Bridge-Gateway auf Port 18443 und leitet über `ard-relay-portal.service` auf Port 18442 weiter. Das zweite Relay `ard-relay-authentik.socket` verbindet 18445 mit 18444. UFW lässt beide Zielports nur auf der Bridge und nur von Traefiks Container-IP zu. Docker-Netz und Quell-IP nach einer Traefik-Neuerstellung kontrollieren. Für den Rückbau nur die ARD-Datei `ard-toolbox.yml` aus dem überwachten Ordner entfernen, die beiden Relay-Units deaktivieren und die beiden ARD-UFW-Regeln zurücknehmen. Kein Neustart von Traefik erforderlich. Aus dem Traefik-Netz den Relay testen. Wenn Traefik bereits im Host-Netz läuft, stattdessen `http://127.0.0.1:18442` direkt verwenden. Traefiks Docker-Netzmodus vor einer Änderung prüfen und bestehende Router unangetastet lassen.
3. **authentik.** Eine vorhandene Instanz nutzen oder den [separaten Rootless-Stack](authentik/README.md) mit eigener DB und eigener HTTPS-Adresse bereitstellen. Einen vertraulichen OAuth2/OIDC-Provider mit anwendungsspezifischem Issuer, RS256-Signaturschlüssel, MFA-Policy und Scopes `openid profile email` konfigurieren. Nur Identitätsquellen zulassen, für die die Instanz `email_verified=true` zuverlässig bestätigen kann. Die exakten HTTPS-Callbacks `https://ard.jpigla.de/_ard/callback` und später `https://<app>.ard.jpigla.de/_ard/callback` pro App hinzufügen. Keine Wildcard für Redirect-URIs. Den exakten `issuer` aus Discovery (inklusive eines etwaigen abschließenden Slashs) und die Client-ID in `config/gateway.env` ergänzen. Das Client-Secret ausschließlich in `config/gateway/oidc-secret` mit Modus 0600 hinterlegen. Gateway neu starten.
4. **Zugang einrichten.** Die unveränderliche `sub` aus der vertrauenswürdigen authentik-Konfiguration entnehmen. Einen unveränderlichen Subject-Modus wählen und nicht nach Start wechseln. E-Mail ist kein Berechtigungsschlüssel. Enrollment per kontrollierter lokaler SQL-Verbindung. Keine öffentliche Selbstregistrierung. Tests mit berechtigtem und unberechtigtem Konto durchführen. Wenn keine Instanz existiert, sind deren Setup, MFA und echter Login eigene ausstehende Betriebsschritte.

```sh
podman exec -it ard-toolbox-db psql -U postgres -d portal -v ON_ERROR_STOP=1
```

```sql
-- Werte vor Ort aus der vertrauenswürdigen Provider-Konfiguration übernehmen.
\set iss 'https://id.example.invalid/application/o/ard/'
\set sub 'stable-oidc-subject'
INSERT INTO members (issuer, subject) VALUES (:'iss', :'sub');
INSERT INTO app_grants VALUES ('probe', :'iss', :'sub');
-- Alternativ: group_members (issuer, subject, group_name) und
-- group_grants (app_id, group_name) befüllen.
DELETE FROM app_grants WHERE app_id='probe' AND issuer=:'iss' AND subject=:'sub';
-- Bei vollständiger Sperre auch Sitzungen löschen, damit eine
-- versehentliche spätere Reaktivierung sie nicht wieder gültig macht.
BEGIN;
UPDATE members SET enabled=false WHERE issuer=:'iss' AND subject=:'sub';
DELETE FROM sessions WHERE issuer=:'iss' AND subject=:'sub';
COMMIT;
```

### Eine App anschließen

Die App unter `/srv/apps/<app-name>` mit eigener Persistenz und eigenem systemd-Benutzerdienst bereitstellen. Für den Gateway-Verkehr ein neues internes Netz `ard-app-<id>` mit kollisionsfreiem Subnetz anlegen und dort eine feste private IPv4-Adresse (RFC 1918) vergeben. Container ohne zusätzliche Privilegien betreiben, für einfache Dienste alle Linux-Capabilities abwerfen. Das Backend nicht veröffentlichen und nicht an das Portal-DB-Netz oder Netze anderer Apps hängen. Lokale App-DB und Egress getrennt planen. `config/app-networks` um den Netznamen ergänzen und in `config/gateway/apps.json` einen Eintrag der Form `[{"id":"probe","name":"Identitätstest","target":"http://10.89.20.2:8080"}]` anlegen. Pro App-Host DNS, exakten HTTPS-Router mit demselben Gateway-Ziel und exakten OIDC-Callback registrieren. Die App prüft `x-everyapp-identity` gegen den öffentlichen Schlüssel, Issuer `https://ard.jpigla.de` und Audience `every-ard-<id>`. Nur die Verifikationsschlüssel an die App geben.

Das Beispiel `dist/probe.mjs` im OCI-Image macht diese Prüfung und braucht nur `PORTAL_HOST` sowie den öffentlichen Schlüssel in `/run/probe/identity-public.pem`. Es veröffentlicht selbst keinen Port. Eine unverifizierte direkte HTTP-Anfrage muss 401 liefern. Gateway-Tokens, Benutzer-Cookies und fremde Trust-Header werden nicht weitergegeben. Der Proxy entfernt App-Cookies und CORS-Antworten. WebSockets, App-Tool-Katalog und private KI-Bindung benötigen eine ausdrückliche Freigabe im Registry-Eintrag, siehe [Funktionen und Betriebsgrenzen](CAPABILITIES.md). Apps mit eigenen Cookie-Sitzungen oder externen OAuth-Redirects benötigen eine gesonderte Integrationslösung. Sichere HTTP-Methoden dürfen keine Schreiboperation auslösen. Rechteentzug greift beim nächsten zugelassenen Request, nicht rückwirkend bei bereits laufenden Anfragen.

### OpenSEO mit Portal-Anmeldung und gemeinsamen Providern

Voraussetzung ist das ergänzende EveryApp-Profil aus
[OpenSEO PR #1](https://github.com/jpigla/open-seo/pull/1). Registrierung und
Secrets bleiben außerhalb der Repositories. Eine App-Freigabe
für `openseo` und ein aktives Portalmitglied sind für den Zugriff
erforderlich. Die lokale Portalgruppe `openseo-admin` gibt den Mitgliedern
mit App-Freigabe die OpenSEO-Rolle `admin`. Schreibzugriff auf
`group_members` bleibt beim Gateway-Betreiber. Der App-Host bekommt einen
exakten Callback im **selben** authentik-Client und einen TLS-Router mit
dem **Gateway** als Ziel. Die beiden Gateway-Cookies werden nicht über
Subdomains geteilt. authentik verwendet bei Navigation zur App seine Sitzung
erneut und der Gateway legt eine hostgebundene App-Host-Sitzung an. Der
OpenSEO-Server bekommt nur die signierte Benutzeridentität und prüft
Projekt- und SAM-Rechte selbst.

Gemeinsame Provider werden in `config/gateway/openseo-providers.json`
(Modus 0600, nur Gateway) definiert. Das Feld `token` enthält dieselben
64 zufälligen Hex-Zeichen, die ausschließlich die OpenSEO-Instanz als
Transport-Credential erhält. Dazu nach Bedarf `DATAFORSEO_API_KEY` oder
`TREG_API_TOKEN`, `OPENROUTER_API_KEY` und `CONTEXT_API_KEY` als
Strings setzen. An den App-Server gelangen keine Provider-Keys. Ohne
Datei bleibt der Provider-Proxy geschlossen. OpenSEO nutzt den
Portal-HTTPS-Origin und die Route `/_ard/providers/openseo/…`.
Nur das App-Token authentifiziert diesen Rückkanal. Cookies, Browser-Origin,
fremde Provider-Pfade, Konto-Verwaltungsrouten und Redirects werden verworfen.
Bei Benutzeraufrufen prüft der Gateway zusätzlich JWT-Audience, Organisation
und aktuelle App-Freigabe. App-Hintergrundarbeit verwendet keinen
benutzerbezogenen Providerzugriff.

Autorisierungsheader am vorhandenen TLS-Proxy nicht protokollieren.
Providerbudgets und auf die Aufgabe beschränkte Konten/Keys vor Freigabe
einrichten. Gleichzeitige Aufrufe sind begrenzt, es gibt hier aber keine
persistente Kostenabrechnung oder Tagesquote. Bei Token-Rotation Gateway- und
App-Datei koordinieren und beide Dienste neu laden. Für Google Workspace zusätzlich `GOOGLE_WORKSPACE_CLIENT_ID`,
`GOOGLE_WORKSPACE_CLIENT_SECRET` und einen separaten 32-Byte-Hex-Schlüssel
`GOOGLE_OAUTH_STORAGE_KEY` setzen. Letzteren gemeinsam mit der Datenbank,
aber nur in der verschlüsselten Betriebssicherung aufbewahren. Austausch
ohne Migration macht bestehende Grants unlesbar. Google verlangt den
exakten Callback am Portal `/connect/google-workspace/callback`.
Google Maps benötigt `GOOGLE_MAPS_API_KEY` mit Map-Tiles-API-Beschränkung.
OAuth-Code, State, MCP-Token, Maps-Grants und Transfer-Codes nicht in Logs
speichern, insbesondere Pfad/Query-Logging dieser Routen am TLS-Proxy prüfen.

Der Link **OpenSEO MCP** erstellt ein persönliches, 30 Tage gültiges Token
für den Bearer-fähigen Client am Portalpfad `/mcp`. Neue Ausgabe oder
Widerruf invalidiert das alte Token. Ein nicht mehr zugelassenes Konto
kann sein Token auch vor Fristablauf nicht verwenden. Toolnamen sind wie im
nativen Gateway mit `openseo_` präfixiert. Ein persönliches Token bleibt auf
OpenSEO beschränkt.

In `config/gateway.env` werden erlaubte Client-Rücksprünge als JSON-Array
konfiguriert, etwa `OPENSEO_MCP_REDIRECT_URIS=["https://client.example.org/oauth/callback","http://127.0.0.1/oauth","http://[::1]/oauth"]`.
HTTPS braucht immer exakte Übereinstimmung. Ein Loopback-Eintrag **ohne Port**
erlaubt wechselnde nichtprivilegierte Ports bei exakt derselben IP und
demselben Pfad. Ein Eintrag mit Port ist exakt. Keine Wildcards, Querys,
`localhost` oder Rücksprünge zum Portal. Ohne Liste bleibt nur manueller
Bearer-Zugang. PKCE S256 ist obligatorisch. Der Client muss für einen
Refresh ausdrücklich `offline_access` anfordern und im Browser bestätigen
lassen. Zugriffstokens halten eine Stunde, die rotierende Refresh-Familie
maximal 30 Tage. Refresh nicht parallel versuchen. Ein zweiter Gebrauch
eines alten Refresh-Tokens widerruft die betreffende Familie. Alle eigenen
OAuth-Verbindungen lassen sich am Portal auch bei deaktiviertem Callback
widerrufen. Kein Access-Log darf Callback-Querys oder Authorization enthalten.

Die appgebundene ARD-42-Registrierung bleibt getrennt. Sind beide Modi
konfiguriert, veröffentlicht die geschützte Ressource den zusätzlichen
Workspace-Issuer `https://<portal>/mcp-auth` und den bisherigen Issuer.
Der bisherige appgebundene Issuer behält seine eigenen Endpunkte und
bestehenden Client-Zulassungen. OpenSEO-Tokens für direkten MCP-Zugang
werden weiterhin über **OpenSEO MCP** ausgegeben, nicht über die allgemeine
App-PAT-Verwaltung.

`EVERYAPP_WORKSPACE_MCP=1` aktiviert zusätzlich das OAuth-Scope
`mcp:workspace`. In der App-Registry aktiviert `"mcpTools":true` eine weitere,
bereits registrierte und SDK-fähige App. Optional ordnet `"adminGroup":"probe-admin"`
eine vorhandene Gruppe ausschließlich dieser App zu. Der Gateway spricht nur ihren
signierten Tool-Vertrag am privaten Ziel. Er prüft ihre Freigabe bei Liste
und Aufruf, erbt keine Adminrechte von einer anderen App und hält
Kataloge höchstens 60 Sekunden im Speicher. Pro Gateway höchstens 16
ToolBus-Apps. Clients mit MCP-Apps-Aushandlung können über das Workspace-
Token auch OpenSEO-Widgets öffnen. Geschützt sind die fest registrierte
Widget-Ressource und die dazugehörigen Tools, nicht beliebige App-Pfade.

Die explizite Gruppe `workspace-admin` ist vom App-Admin getrennt. Sie
kann Workspace-Metadaten, App-Freigaben, Sign-in-Status, Audit und Activity
lesen. Mit einem Schreib-Token kann sie direkte App-Freigaben, neu über MCP
angelegte Gruppen und nicht privilegierte Mitgliedschaften verwalten. Die
über `ops/workspace-admin.sh` eingerichteten Gruppen bleiben dem Betreiber
vorbehalten. Eine Deaktivierung trennt Portal-Credentials vor einer
möglichen Reaktivierung. Löschung entfernt Portalmitgliedschaft und
Zugangsdaten, nicht OpenSEO-Projekte. Gruppen und direkte Freigaben können
unabhängig voneinander Zugang erteilen.

Provider-Einstellungen werden nur in der Betriebsumgebung geändert.
`provider_list` liefert keine Secret-Werte. Die Google-Verbindung kann
der Inhaber oder ein Workspace-Admin lokal entfernen. Bei Google selbst
widerruft der Inhaber die Freigabe in seinen Kontoverbindungen. Audit-Daten
der Migration 009 bleiben 90 Tage, einschließlich pseudonymer Mitglieds-IDs,
ohne Tool-Argumente, Inhalte oder Zugangsdaten. Sie liegen im
verschlüsselten Portal-Backup. Bei Restore seit der Sicherung erfolgte
Sperren, Grant-Änderungen und Google-Trennungen vor Netzfreigabe nachziehen.
Andere administrative Cloud-Werkzeuge wie E-Mail-Einladungsversand, dynamische Providerregistrierung
und Budgets für andere Apps sind hier nicht verdrahtet.

Für Einladungen und Rollentransfers setzt der authentifizierte Betreiber
einmalig `ops/workspace-admin.sh owner-bootstrap <issuer> <subject>`
für ein vorhandenes, aktives Mitglied ein. Workspace-Admins können
Mitglieder einladen, nur Owner auch Admins. `everyapp_workspace_invite`
liefert eine Einladungs-ID und keine Zugangsdaten. Im Portal unter
**Einladungen** die ID auswählen bzw. eingeben und den erzeugten Einmalcode
privat übergeben. Der Eingeladene gibt den Code dort ein und meldet sich
mit der verifizierten eingeladenen E-Mail bei authentik an. Ein Code ist
nach Neuausgabe, Widerruf, Ablauf oder erfolgreicher Annahme ungültig.
Optional versendet der Gateway direkt beim Anlegen die Einladung
über Resend. Der Betreiber hinterlegt dafür in der bereits schreibgeschützt
gemounteten Gateway-Konfiguration `invitation-mail.json` mit
`{"from":"sender@example.invalid","apiKey":"re_…"}`. Er braucht eine bei
Resend verifizierte Absenderadresse und einen Versand-API-Key. Die Datei
gehört nur in den geschützten Config-Mount, nicht in Git. Ist sie nicht
vorhanden oder quittiert Resend die Anfrage nicht mit Erfolg, meldet MCP
`mailed: false`; die Einladung bleibt manuell nutzbar. Es gibt keinen
automatischen Neuversand. Es gelten fünf Versandversuche pro Adresse
und 2.000 pro Gateway und UTC-Tag, einschließlich Fehlversuchen. Eine
nicht verfügbare Budgetprüfung unterbindet den Versand. `mailed: true` bedeutet Providerannahme, nicht
bestätigte Zustellung. Ein neuer Code im Portal widerruft auch den
gegebenenfalls bereits versandten Code. Einladungen gewähren keine implizite
App-Freigabe. Der Owner kann mit `everyapp_workspace_role` einen zweiten
Owner ernennen. Die eigene Rolle lässt sich nicht ändern. Direkte
Operator-Eingriffe müssen weiterhin mindestens einen aktiven Owner erhalten.

Für OpenSEO setzen `everyapp_workspace_cap_default` und
`everyapp_workspace_app_cap` die UTC-Monatsgrenze in USD, ablesbar in
`everyapp_workspace_usage`. Beobachtet werden die gemeldeten Preise von
DataForSEO, OpenRouter und treg. Die Sperre gilt auch für Context und
Google Search Console/GA4. Diese Verträge liefern keine Preise für das
Ledger. Maps hat einen separat beschränkten API-Key und wird hier nicht
budgetiert. Bei aktivem Cap hat die App höchstens einen
neuen bepreisten Aufruf gleichzeitig. Der letzte begonnene Aufruf kann
die Grenze überschreiten. Fehlt ein Kostenbeleg, setzt der Gateway bei aktivem Cap weitere Aufrufe
aus. Abgelaufene Reservierungen lösen dieselbe Sperre aus.
`ops/workspace-admin.sh usage-reconcile <issuer> openseo <YYYY-MM> <verified-extra-USD-micros> <receipt-uuid>`
bucht nur den anhand der Anbieterabrechnung bestätigten, noch nicht
erfassten Differenzbetrag, auch 0 wenn nichts fehlt. Vor dem Aufruf
`everyapp_workspace_usage` mit der Abrechnung abgleichen. Der Befehl
löscht keine erfassten Kosten und erzeugt einen Audit-Eintrag. Pro Abgleich
eine mit `uuidgen` erzeugte Beleg-ID aufbewahren. Bei einer Wiederholung
dieselbe ID und denselben Betrag verwenden, sonst gilt der Aufruf als
weitere Korrekturbuchung.
Für feste Obergrenzen zusätzlich Providerlimits setzen.
Wiederherstellung behält Cap und Verbrauch, löscht Einladungen und markiert
offene Reservierungen zur Abklärung. Kosten und Rechte seit dem Backup
vor Wiederöffnung mit Anbieter und aktuellem Zustand abgleichen.

`OPENSEO_PUBLIC_REPORTS=1` nur zusammen mit derselben Freigabe im OpenSEO-Dienst
einschalten. Öffentliche Routen sind auf OpenSEO und auf Report-/Embed-
Capabilities beschränkt. Keine Browser-Cookies oder fremden Trust-Header
gehen mit. Nur die Embed-Seite kann ausdrücklich auf einer fremden Origin
geframed werden. Anonyme Embed-RPCs sind auf 16 KiB, 30 Aufrufe je Token pro
Minute sowie einen Gateway-weiten Schutz begrenzt. Keine Pfade mit Report-,
Embed- oder Map-Token protokollieren. Die Traefik-Vorlage deaktiviert
Zugriffslogs und Traces für beide betroffenen Router. Beim Restore entfernt
`ops/restore-db.sh` wiederhergestellte MCP-Zugangsdaten. Die App-Publikations-
Generation muss vor Reaktivierung öffentlicher Routen unabhängig rotiert
werden, damit Links aus einem älteren Backup nicht wieder funktionieren.

`OPENSEO_ENABLE_TRANSFER=1` in der Gateway-Env gibt den exakten POST-Pfad
für die Übernahme eines passenden Standalone-Datenstands frei. Vorher
Quell-/Zielschema und Zuordnung im Test prüfen. Die zuletzt durch eine
authentik-Anmeldung bestätigte Portal-E-Mail wird auch nach Logout für
den Abgleich gespeichert. Nicht bestätigte oder mehrdeutige Adressen
werden nicht automatisch zugeordnet. Flag nach Übernahme entfernen.
Die anonymen, signierten Report-Map-Grants öffnen ausschließlich Karten-
Kacheln oder deren Copyright, nicht den Report selbst.

SAM-WebSockets sind nur am OpenSEO-App-Host auf `/agents/` erlaubt. Die
Origin muss exakt der HTTPS-App-Origin entsprechen. Der Gateway prüft Cookie
und App-Freigabe wie bei normalen Requests, reicht weder Cookies noch
eingesandte Trust-Header durch und kappt offene Sockets spätestens nach
110 Sekunden. Rechteentzug wirkt damit auf neue Sockets sofort, nicht auf
bereits gesendete Nachrichten. Beim Abnahmelauf echte WebSockets über
Traefik, parallele Sitzungen mit getrennten SAM-Sitzungen und erneute
Verbindungen nach Rechteentzug prüfen.

### Deployment und Rückweg

Die [Workflow-Datei](../../.github/workflows/hetzner.yml) baut und testet den Port und veröffentlicht ausschließlich nach grüner Prüfung einen `main`-Stand im Fork als GHCR-Image (`main` und Commit-SHA). GitHub Actions für den Fork aktivieren und das Paket mit dem Fork verbinden. Bei der ersten Veröffentlichung die Paketsichtbarkeit gesondert setzen. Ein öffentliches Repository macht das Paket nicht automatisch öffentlich. Entweder anonymen Pull für das öffentliche Paket verifizieren oder einen Classic-PAT mit `read:packages` und Leserecht auf genau das benötigte Paket am Server hinterlegen. Als Dienstkonto `podman login --authfile /srv/apps/ard-toolbox/config/registry-auth.json ghcr.io` ausführen und die Datei auf Modus 0600 beschränken. Die Unit benutzt diese persistente Auth-Datei, wenn sie existiert. Mit denselben Optionen den Pull auf dem Host vorab testen. [GitHub Container Registry](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry). Geschützten `main` mit benötigten Checks verwenden. Auf dem Host den Pull und den Rollback einmal manuell verifizieren, erst dann `config/enable-auto-deploy` mit nichtleerem Inhalt anlegen und `systemctl --user enable --now ard-toolbox-refresh.timer` ausführen. Für einen manuell ausgelösten Durchlauf vor Aktivierung des Timers `src/deploy/hetzner/ops/refresh-image.sh --once` als Dienstkonto ausführen. Ein Rollout verlangt ein verschlüsseltes Vorab-Backup. Bei fehlerhaftem HTTP-Smokecheck taggt das Script das alte Image zurück, startet es und prüft dessen Health erneut. Der automatische Timer überspringt das zuletzt abgewiesene Image, damit dieselbe Version nicht alle 15 Minuten einen Neustart auslöst. Nur ein bewusstes `--once` versucht denselben Stand erneut. Änderungen an Units, Ops-Skripten oder PG-Image separat aus geprüftem Checkout übernehmen und `daemon-reload` durchführen.

Beim ersten freigegebenen Rollout den unveränderlichen GHCR-Digest des geprüften Builds statt des beweglichen Tags verwenden. `ARD_EXPECTED_REVISION` prüft zusätzlich den OCI-Commit-Label vor Backup, Tag-Wechsel oder Restart.

```bash
ARD_TOOLBOX_IMAGE=ghcr.io/jpigla/every-app-hetzner@sha256:<manifest-digest> \
  ARD_EXPECTED_REVISION=<vollstaendiger-commit-sha> \
  src/deploy/hetzner/ops/refresh-image.sh --once
```

Wenn die Abnahme nach erfolgreichem Smokecheck scheitert, `src/deploy/hetzner/ops/refresh-image.sh --rollback` verwenden. Der Befehl verlangt ein Vorab-Backup, pausiert automatische Rollouts, startet das lokale Rückfall-Image und prüft Health. Wenn dieses nicht startet, versucht der Befehl den zuvor aktiven Stand wiederherzustellen. Die Pause wird nicht selbständig aufgehoben. Vor Wiederaufnahme einen freigegebenen Stand prüfen und den Aktivierungsmarker bewusst wiederherstellen.

Migrationen sind additiv, transaktional und mit Prüfsummen erfasst. Alte und neue Images müssen während des Rollback-Fensters beide mit der migrierten DB arbeiten können. Destruktive Änderungen benötigen ein separates Verfahren. Die automatische Rückkehr zum alten Image setzt die DB nicht zurück.

### Backups und Wiederherstellung

Portal und authentik sichern täglich über die systemd-Benutzertimer `ard-toolbox-backup.timer` und `ard-authentik-backup.timer`. Die Dienste schreiben Datenbank und Betriebsdateien direkt als age-Streams und veröffentlichen den Satz erst nach vollständiger Erstellung. Jede Sicherung enthält ein SHA-256-Manifest und eine Image-Referenz. Nach einem erfolgreichen Lauf werden vollständige Sätze nach 14 Tagen gelöscht. Der neue Satz und der jüngste intakte Vorgänger bleiben unabhängig vom Alter erhalten. Abgebrochene Sicherungen zählen nicht als vollständiger Satz.

Die Timer `ard-toolbox-backup-check.timer` und `ard-authentik-backup-check.timer` prüfen alle sechs Stunden die Dateien und melden einen fehlenden, beschädigten oder über 30 Stunden alten Satz als fehlgeschlagene systemd-Unit. `systemctl --user --failed` und `journalctl --user -u 'ard-*-backup*.service'` zeigen die Fehler. Das ist eine lokale Fehlererkennung, kein externer Alarm. Die Prüfung per SHA-256 erkennt versehentliche Änderungen, ersetzt aber weder age-Authentifizierung noch einen Restore-Test.

Die Administration hinterlegt kompatible öffentliche age-Empfänger (X25519 unter age 1.1) in beiden `config/age-recipients`-Dateien. In der Hetzner-Installation besitzt das Dienstkonto nur den öffentlichen Empfänger. Die private Identität liegt in einem ausschließlich von root lesbaren Verzeichnis (`0700`, Schlüssel `0600`) außerhalb der App-Pfade. Nach der Einrichtung beide Sicherungsdienste und Prüfungen einmal starten und danach die vier Timer aktivieren. Sicherung und Schlüssel befinden sich derzeit auf demselben Hetzner-Host. Dessen Verlust kann **beides** vernichten. Ein künftiger getrennter Standort braucht Kopien der verschlüsselten Archive und gesicherten Zugang zur privaten Identität.

Für die Probe auf einem isolierten Wiederherstellungssystem mit angelegter Portalrolle `ops/restore-db.sh <portal.dump.age> <age-identity> portal_restore_drill` aufrufen. Das Script erstellt ausschließlich eine neue DB und löscht daraus wiederhergestellte Browser-Sitzungen, alte Login-Transaktionen, persönliche Zugriffstoken und MCP-OAuth-Codes und -Tokens. Konfiguration mit `age -d -i <age-identity> config.tar.age | tar -xf - -C <geschütztes Testverzeichnis>` wiederherstellen, Dateirechte prüfen und Version, ACLs und Anmeldung in einer isolierten Installation validieren. Erst nach fachlicher Freigabe und gesichertem Vorzustand die geprüfte DB kontrolliert auf die Produktivrolle umschalten. Den produktiven Schlüssel nicht an das Dienstkonto geben. Für einen isolierten Probelauf kann root den entschlüsselten Datenstrom direkt an `pg_restore` oder `tar` übergeben, ohne eine unverschlüsselte Zwischenkopie anzulegen. Alte Backups können bereits entzogene Rechte enthalten. Bei einem Produktiv-Restore seit dem Backup vorgenommene Sperren und Freigabeänderungen vor Wiederöffnung nachziehen.

## Prüfen

- Lokal mit Node 22 und einer Wegwerf-PostgreSQL-Instanz `ARD_TEST_DATABASE_URL` setzen und in `deploy/hetzner` `npm ci && npm test` ausführen. Für den Browsertest zusätzlich `npx playwright install chromium && npx playwright test` ausführen. Der Test-IdP stellt signierte Fixture-Tokens aus. Die Tests ersetzen keinen Abnahmelauf mit echtem authentik.
- Vor öffentlicher Freigabe den echten Anmeldungsvorgang über HTTPS, ein Konto ohne Freigabe, aktiven Rechteentzug und einen direkten Backend-Aufruf prüfen. Danach den ersten GHCR-Rollout und einen Restore aus einem tatsächlich erzeugten Sicherungssatz testen. Die öffentliche OpenSEO-Abnahme folgt der Portierung und Installation der App in ihren eigenen Issues.

Primärquellen zur Implementierung und zum Betrieb: [EveryApp-Sicherheitsgrenzen](../../docs/security.md), [authentik OAuth2/OIDC](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/), [Traefik HTTP-Dienste](https://doc.traefik.io/traefik/reference/routing-configuration/http/load-balancing/service/).

Der PostgreSQL-basierte Verify-Test legt pro Fixture eine separate Datenbank
an. Mit dem früheren `DROP DATABASE … WITH (FORCE)` trat beim isolierten
Google-Workspace-Test derselbe PostgreSQL-Abbruch wie in CI auf (Lauf 21).
Der Fixture-Abbau wartet jetzt auf den Pool und nutzt reguläres
`DROP DATABASE` ohne Sitzungsabbruch. Offengebliebene Sessions werden als
Fehler sichtbar, statt vom Test zwangsweise beendet zu werden.
