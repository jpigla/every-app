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

- Im ALL-INKL-DNS einen A-Record für `auth.ard.jpigla.de` auf `167.233.136.229` setzen. Das auf Traefiks IP beschränkte Relay ist bereits eingerichtet. Sobald DNS und die Zugangsregeln bereit sind, den [separaten HTTPS-Router](../ops/traefik.authentik.example.yml) einrichten. Ein Test über das Relay aus Traefiks Netz mit dem vorgesehenen Host und HTTPS-Forwarded-Header ergab bereits den erwarteten HTTPS-Issuer. Die öffentlichen Ports bleiben bei Traefik. Bei Terminierung am Proxy den tatsächlichen Proxy-Pfad und die kleinstmögliche Liste vertrauenswürdiger Proxy-Adressen konfigurieren und Host sowie Weiterleitungs-Header prüfen.
- Den vertraulichen OIDC-Provider mit exakt `https://ard.jpigla.de/_ard/callback`, RS256 und `openid profile email` konfigurieren bzw. kontrollieren. Richtlinien für Portalzugang und MFA setzen. Das mitgelieferte email-Mapping setzt `email_verified=false`. Nur für verlässlich verifizierte Identitätsquellen ein eigenes Mapping mit `email_verified=true` verwenden. Das Portal akzeptiert sonst keinen Login. Keine Änderung der Portal-Laufzeit vor funktionierender Discovery über gültiges TLS.
- Den Issuer und die Client-ID in der privaten Toolbox-Konfiguration hinterlegen. Das Client-Secret ausschließlich in `/srv/apps/ard-toolbox/config/gateway/oidc-secret` ablegen. Positive und negative Anmeldung, Freigabe und Rechteentzug über HTTPS prüfen.
- Den IdP mit `/srv/apps/ard-authentik/ops/backup.sh` separat von der Portal-Datenbank sichern. Das Skript liest `config/age-recipients` (oder `ARD_AGE_RECIPIENTS`) und speichert nur verschlüsselte Datenbank- und Datei-Archive unter `backups/`. Bei Änderungen an IdP-Dateien ein Wartungsfenster wählen, wenn DB und Dateien gemeinsam einen konsistenten Stand darstellen müssen. Benötigt werden ein authentik-DB-Dump, persistente Daten und die private Konfiguration inklusive `AUTHENTIK_SECRET_KEY`. Produktiven age-Empfänger und externes Sicherungsziel festlegen und Restore üben.

Quellen: [authentik-Installation](https://docs.goauthentik.io/install-config/install/docker-compose/), [Bootstrap](https://docs.goauthentik.io/install-config/automated-install/), [Reverse Proxy](https://docs.goauthentik.io/install-config/reverse-proxy/).
