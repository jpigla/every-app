# ARD-42 – Funktionsprüfung und Freigabe

Stand 10. Dezember 2026. **Der Port ist nicht für den Produktivbetrieb freigegeben.** Ein Test-IdP prüft das Verhalten des Gateways, aber nicht die Konfiguration eines echten authentik-Providers.

| Funktion | Geprüft | Noch offen |
| --- | --- | --- |
| Öffentlicher HTTPS-Einstieg | Der bestehende Traefik antwortet für `ard.jpigla.de` mit 404. Gateway und DB laufen lokal, Gateway-Health 200 und Portal ohne OIDC 503. Gateway nur auf `127.0.0.1:18442`. | Vorhandenen Traefik administrativ einsehen. Exakten TLS-Router und ggf. Relay aus dem [Runbook](README.md) einrichten. |
| Anmeldung | Chromium → HTTPS-Testproxy → OIDC-Test-IdP → Callback → PostgreSQL → Launcher. Der Test-IdP gibt signierte Tokens aus. Die Integrationstests prüfen PKCE, State, Nonce, Token-Signatur, E-Mail-Verifikation, Replay und getrennte Host-Sitzungen. | Echter authentik-Provider, MFA und echter Browser-Login über Traefik. |
| Zugriff, App-Liste, Logout und Rechteentzug | Personen- und Gruppenfreigabe, fehlende Freigabe, Deaktivierung und Entzug während gültiger Sitzung. Nach Entzug verschwindet die App auch aus dem Launcher. Der Logout-Button löscht Portal- und App-Sitzungen, ohne die IdP-Sitzung zu widerrufen. | Wiederholen mit berechtigtem und unberechtigtem authentik-Konto. Keine Synchronisation von authentik-Gruppen. |
| Routing und direkter Backend-Aufruf | Bekannte App-Hosts erreichen den privaten Probe-Dienst mit SDK-verifizierter Identität. Unbekannte Hosts, fremde Sitzungen, falsche Audience und fremder Request-Origin bleiben gesperrt. Direkter Probe-Aufruf ohne gültige Identität liefert 401. Auf Hetzner hatte die Probe keinen veröffentlichten Port und keinen Zugriff auf die Portal-DB. | Nach Traefik-Freigabe dieselben Zugänge von außerhalb über echte DNS-Namen und TLS prüfen. |
| Neustart und Datenhaltung | Nach Gateway-Neustart bleiben PostgreSQL-Sitzung und ACL wirksam. Auf Hetzner bleiben Portal-Schema und Daten beim Austausch des DB-Containers erhalten. | Nach dem ersten Registry-Deployment mit echten, freigegebenen Konten wiederholen. |
| Deployment | Rootless Build, manueller Image-Wechsel und Healthcheck auf Hetzner. Lokaler Skripttest mit simuliertem GHCR, systemd und HTTP prüft deaktivierten Rollout, fehlgeschlagenes Vorab-Backup, erfolgreichen Wechsel und Rückkehr zum alten Image nach fehlerhaftem Healthcheck. | GHCR-Image von `main` verfügbar machen, Pull und Rollback auf Hetzner testen, dann erst Timer aktivieren. |
| Backup und Restore | DB-Dump und Betriebsdateien auf Hetzner mit temporärem age-Empfänger verschlüsselt, Dump in separate DB restauriert, Betriebsdateien verglichen. | Produktiver age-Empfänger, externes Ziel, Aufbewahrung, Alarm und Wiederherstellung vom externen Ziel. |

## Audit des gemeinsamen Lockfiles

Der kritische Windows-Befund und zwei weitere hohe Befunde in `cross-spawn` sind durch das Upgrade von 7.0.6 auf 7.1.2 behoben. Die neuen Mindestversionen für `ws@8` und `seroval` entfernen einen weiteren hohen und zwei mittlere Befunde. Der CI-Schwellwert bleibt unverändert. [Kritisches Advisory](https://github.com/advisories/GHSA-ghv9-86vm-4v8m), [weiteres cross-spawn-Advisory](https://github.com/advisories/GHSA-w3gc-668g-rf8f).

Das vollständige Workspace-Audit meldet danach **0 kritisch, 24 hoch, 35 mittel und 2 niedrig**. Die hohen Befunde betreffen 22 `tar`-Advisories aus der Desktop-Build-Kette sowie `systeminformation` und Zod 3 in `shadcn` des Desktop-UI-Abhängigkeitsbaums. Der Desktop-Teil ist im Hetzner-Image nicht enthalten. Die nächste Desktop-Aktualisierung sollte den Wechsel auf die gepatchte `tar`-Hauptversion mit dem Electron-Build prüfen, `systeminformation` aktualisieren und die von `shadcn` verwendete Zod-Version mit dem Tool testen. Weitere Befunde bleiben unter anderem in Hono (Cloudflare-Gateway), Vitest/Mocker, Build-Werkzeugen und Glob-Abhängigkeiten. `pnpm audit --prod` trennt nicht nach bereitgestelltem Artefakt und meldet im gemeinsamen Lockfile noch 2 hohe und 9 mittlere Befunde.

Der Hetzner-Port hat ein eigenes npm-Lockfile. Dessen `npm audit` meldete bei der Prüfung keine Befunde. Das ist kein Audit des Betriebssystems, des Basisimages oder einer produktiven authentik-Instanz.

## Nicht portierter Funktionsumfang

Der Port verwendet EveryApps Routing-Perimeter und SDK-Identität. Er liefert keinen Ersatz für die Cloudflare-Adminoberfläche, Worker-Installer oder Cloudflare Access. Öffentlich markierte App-Routen, AI-Provider, MCP/ToolBus, Rückkanal, PAT, WebSockets und native Clients fehlen im Port. OpenSEO wurde nicht installiert. Diese Funktionen sind weder als geprüft noch als Produktivbestand zu behandeln.
