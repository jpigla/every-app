# authentik für die ARD SEO-Toolbox

Das separate Setup installiert authentik unter `/srv/apps/ard-authentik` als Rootless-Podman-Stack mit eigener PostgreSQL-Instanz. Server, Worker und DB laufen als systemd-Benutzerdienste. Nur `127.0.0.1:18444` ist für HTTP gebunden. Die DB ist nicht veröffentlicht. Der Stack verwendet keine System-Docker-Rechte und mountet keinen Docker-/Podman-Socket. Die OIDC-Integration benötigt keinen automatisch verwalteten Outpost.

## Installieren und prüfen

Das Verzeichnis `authentik/` als `/srv/apps/ard-authentik/ops/` kopieren. Das App-Verzeichnis muss dem Dienstkonto gehören. `config/base-url` mit der vorgesehenen HTTPS-Origin ohne Pfad anlegen. Für diese Installation ist `https://auth.ard.jpigla.de` vorgesehen. Der Eintrag setzt weder DNS noch Routing. Bei späterer Namensänderung die Base URL in authentik ändern und den exakten Issuer in der Toolbox neu prüfen.

```sh
/srv/apps/ard-authentik/ops/install.sh
systemctl --user status ard-authentik-server.service ard-authentik-worker.service ard-authentik-db.service
curl -fsS http://127.0.0.1:18444/-/health/ready/
```

Der erste Start migriert PostgreSQL und lädt die Standard-Blueprints. Die HTTP-Bereitschaft kann daher hinter dem systemd-Start zurückliegen. `config/image` pinnt den geprüften Image-Digest. Der Installationslauf überschreibt vorhandene Schlüssel oder Passwörter nicht. In `config/bootstrap-password` liegt die bei der Erstinstallation lokal generierte Zugangsinformation für `akadmin`. Vor Aufnahme des Betriebs sicher übernehmen bzw. rotieren und die Klartextdatei entfernen. Nach abgeschlossenem Bootstrap `config/bootstrap.env` entfernen und den Worker neu starten. Niemals diese Dateien, Credential-Dumps oder Konfigurationsarchive unverschlüsselt veröffentlichen.

## Vor öffentlichem Betrieb

- Der ALL-INKL-A-Record für `auth.ard.jpigla.de` und der [separate HTTPS-Router](../ops/traefik.authentik.example.yml) sind eingerichtet. Das Relay bleibt auf Traefiks IP beschränkt. Der öffentliche OIDC-Discovery-Endpunkt ist über gültiges TLS erreichbar und meldet den erwarteten HTTPS-Issuer. Die öffentlichen Ports bleiben bei Traefik. Bei Terminierung am Proxy den tatsächlichen Proxy-Pfad und die kleinstmögliche Liste vertrauenswürdiger Proxy-Adressen konfigurieren und Host sowie Weiterleitungs-Header prüfen.
- Den vertraulichen OIDC-Provider mit exakt `https://ard.jpigla.de/_ard/callback`, RS256 und `openid profile email` konfigurieren bzw. kontrollieren. Richtlinien für Portalzugang und MFA setzen. Das Standard-Mapping wurde für diesen Provider durch die unten beschriebene administrierte Freigabe ersetzt. Ohne einzeln hinterlegten Nachweis bleibt `email_verified=false`, und das Portal lehnt die Anmeldung ab. Keine Änderung der Portal-Laufzeit vor funktionierender Discovery über gültiges TLS.
- Issuer und Client-ID sind in der privaten Toolbox-Konfiguration eingetragen. Das Client-Secret liegt ausschließlich in den privaten Konfigurationsdateien auf dem Server. Positive und negative Anmeldung, Freigabe und Rechteentzug wurden mit wegwerfbaren Konten über öffentliches HTTPS geprüft. Reale Konten müssen noch einzeln freigegeben werden.
- Den IdP mit `/srv/apps/ard-authentik/ops/backup.sh` separat von der Portal-Datenbank sichern. Das Skript liest `config/age-recipients` (oder `ARD_AGE_RECIPIENTS`) und speichert nur verschlüsselte Datenbank- und Datei-Archive unter `backups/`. Bei Änderungen an IdP-Dateien ein Wartungsfenster wählen, wenn DB und Dateien gemeinsam einen konsistenten Stand darstellen müssen. Benötigt werden ein authentik-DB-Dump, persistente Daten und die private Konfiguration inklusive `AUTHENTIK_SECRET_KEY`. Den gemeinsamen Backup-Zeitplan, Aufbewahrung, Fehlerprüfung und Schlüsselzugriff beschreibt der [Hetzner-Betriebsleitfaden](../README.md#backups-und-wiederherstellung).

Quellen: [authentik-Installation](https://docs.goauthentik.io/install-config/install/docker-compose/), [Bootstrap](https://docs.goauthentik.io/install-config/automated-install/), [Reverse Proxy](https://docs.goauthentik.io/install-config/reverse-proxy/).


## Portal-Freigaben verwalten

Für den gepinnten authentik-Stand aktualisiert `portal-policy.py` ausschließlich den Provider `ard-toolbox`. Als Dienstkonto anwenden:

```sh
podman exec -i ard-authentik-worker ak shell -c 'import sys; exec(sys.stdin.read())' < portal-policy.py
```

Der dedizierte Autorisierungsflow verlangt einen bereits eingerichteten TOTP-Authenticator auch bei bestehender authentik-Sitzung. Er verändert die Standard-Anmeldung nicht. Nutzer richten TOTP vor der Portal-Freigabe in authentik ein.

- Ein Administrator nimmt die berechtigte Person in **ARD Toolbox Access** auf.
- Erst nach einem unabhängigen Nachweis der E-Mail-Adresse trägt der Administrator in den Gruppenattributen unter `ard_verified_emails` die exakte Adresse je authentik-User-UUID ein. Die Mapping-Regel vergleicht den hinterlegten Wert mit der aktuellen Konto-Adresse. Fehlende Einträge und nachträgliche Adressänderungen ergeben `email_verified=false`. Keine pauschale Domänen- oder Selbstbestätigung.
- Zusätzlich muss der Issuer mit dem exakten OIDC-`sub` als Mitglied im Gateway registriert werden. Der Provider verwendet weiterhin authentiks `hashed_user_id` (`user.uid`), nicht die E-Mail-Adresse und nicht die UUID des E-Mail-Verzeichnisses.
- Für sofortigen Entzug im Gateway App-Freigabe entziehen oder das Gateway-Mitglied deaktivieren und Sitzungen löschen. Auch die authentik-Gruppenfreigabe und gegebenenfalls den hinterlegten E-Mail-Nachweis entfernen. Ein IdP-Gruppenentzug allein beendet bestehende Gateway-Sitzungen nicht sofort.


### Erstzugang für ein vorhandenes Konto

Ein Administrator legt das Konto als internen Benutzer ohne Passwort und ohne Adminrechte an. Er nimmt es nur mit belegter Adresse in die Portalgruppe und in die Portal-Mitgliedertabelle auf. Für die Ersteinrichtung erhält der Benutzer einen kurzlebigen Einmal-Link von authentik ausschließlich über einen privaten, authentifizierten Kanal. Den Link nicht in Tickets oder in Terminalprotokollen ausgeben. Die Administration stellt keinen TOTP-Schlüssel im Namen des Benutzers aus.

Nach dem Öffnen des Links setzt der Benutzer unter `/if/flow/default-password-change/` sein eigenes Passwort. Anschließend registriert er unter `/if/flow/default-authenticator-totp-setup/` seinen eigenen Authenticator und bestätigt die Einrichtung mit dessen Code. Danach authentik abmelden und das Portal in einem frischen Browserfenster mit Passwort und TOTP öffnen. Ohne registriertes TOTP lässt der Portal-Provider den Zugang nicht zu.

Der CLI-Wiederherstellungslink ist ein Bearer-Geheimnis und wird nach Benutzung ungültig. Wenn er abläuft, muss der Administrator einen neuen ausstellen. Eine bestehende MFA-Einrichtung bei einem späteren Kontowiederherstellungsfall nicht umgehen. [authentik-Anleitung zur Konto-Wiederherstellung](https://docs.goauthentik.io/troubleshooting/login/).
