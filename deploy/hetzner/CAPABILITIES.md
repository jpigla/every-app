# Funktionen des Hetzner-Ports

Dieser Port nutzt EveryApps Perimeter, Identitätsformat und ToolBus. Der Betrieb ist auf einen ARD-Workspace mit authentik, PostgreSQL, Rootless Podman und Traefik ausgelegt. Die Cloudflare-Gateway-Runtime wird nicht unverändert ausgeführt.

| Bereich | Auf Hetzner implementiert | Noch offen oder bewusst anders |
| --- | --- | --- |
| Identität und Zugriff | authentik/OIDC mit PKCE, bestätigter Adresse und MFA, Host-Sitzungen, Einzel- und Gruppenfreigaben, laufender Rechteentzug über PostgreSQL | Kein Better-Auth-Account- und Organisationsmodell, kein Cloudflare Access. Benutzerimport, Rollenwechsel, Mehrmandantenbetrieb und IdP-Gruppensynchronisation fehlen. IdP-Sperren allein ersetzen nicht den Mitgliedsentzug im Gateway. |
| App-HTTP | Privater App-Host, signierte SDK-Identität, Header- und Origin-Grenzen, Launcher | Keine manifestgesteuerten öffentlichen bzw. PAT-only-Routen, App-Cookies, Browser-Installer, native OAuth-/App-Clients oder Assets-/App-Settings-Parität. |
| WebSockets | Explizit je App aktiviert. Gateway prüft Konto, App-Freigabe, Origin und gegebenenfalls PAT beim Upgrade. Nur die vom Gateway signierte Identität erreicht den Backend-Handshake. | Keine durchgereichten Cookies, beliebigen Header oder Kompression. Das Gateway unterstützt vollständige Nachrichten bis 1 MiB, bis zu 128 gleichzeitige Verbindungen pro Prozess sowie ausgehandelte Subprotokolle. Bestehende Verbindungen werden spätestens nach der nächsten 5-Sekunden-Prüfung geschlossen, wenn die Berechtigung erloschen ist. |
| Persönliche Token | Erstellung aus einer OIDC-Sitzung, beim Erstellen genau einmal sichtbar, nur SHA-256-Digest in PostgreSQL, auf eine App begrenzt, 30 Tage Gültigkeit. Vollzugriff oder nur lesende Tools. Ablauf, Widerruf, Mitgliedssperre und App-Freigabe werden serverseitig geprüft. | Kein organisationsweiter PAT, kein Wahl-Ablauf oder Deploy-Key. Browserverwaltung für eigene Token. Keine PAT- oder OAuth-Verbindung darf ein neues PAT ausstellen. CLI/MCP-Verwaltung der Token bleibt offen. |
| MCP und ToolBus | Bearer-geschützter Hub unter `/mcp`, App-Katalog und SDK-Toolaufrufe mit signierter, app-spezifischer Identität. Gemeinsamer ToolBus prüft Schemas und Scopes. Prüfjournal ohne Rohargumente und Secrets. | Kein MCP OAuth/Consent/Discovery, entfernte MCP-Provider-Apps, organisationsweite Verwaltungswerkzeuge, persistentes Audit oder Live-Abonnements für Katalogänderungen. Kataloge werden pro App bis zu 30 Sekunden gecacht. |
| KI | Privater SDK-Binding-Endpunkt für Text-Chat und einfache Embeddings. OpenAI-kompatible Schnittstellen von OpenAI, OpenRouter, Groq und Mistral. App- und Modellfreigabe, aktuelles ACL, Host- und JWT-Audience-Bindung, tägliches App-Anfragelimit in PostgreSQL. | Keine Cloudflare AI Gateway- oder Workers-AI-Anbindung, keine native Anthropic-, Gemini- oder Cohere-Schnittstelle, keine multimodalen Nachrichten, Tool-Calls, Responses API, Kosten-/Tokenabrechnung oder Dollarbudgets. Anbieter und Modelle müssen separat verifiziert werden. |
| Verwaltung | SSH-Betriebswerkzeug für Mitglied, Einzel- und Gruppenfreigaben. OIDC-Verwaltung über authentik. Registrierung, Geheimnisse, Providerfreigaben und OCI-Deployment durch den Betrieb. | Keine vollständige Workspace-Adminoberfläche, CLI/MCP-Admin-Parität, Apps-/Provider-Setup-Assistenten, Fremd-OAuth-Verbindungen, Workspace-Events, E-Mail, Telemetrie, Linked Dev oder app-interne Cloudflare-Ressourcen wie D1/R2/DO. |

## Betrieb und App-Einrichtung

Erst einen geprüften Image-Stand ausrollen. Vor Änderungen an Netzwerk, App-Registrierung oder Freigaben einen Rückweg sichern.

- **Mitglieder und Rollen.** `ops/workspace-admin.sh status` zeigt die Gateway-Einträge. `member-add <issuer> <subject>` registriert den bereits in authentik geprüften OIDC-Subject. `app-grant <issuer> <subject> <app-id>` und `app-revoke` steuern direkte Freigaben. Für eine vollständige Sperre `member-disable <issuer> <subject>` ausführen und gegebenenfalls zusätzlich in authentik sperren. `member-enable` stellt keine alten Sitzungen oder Token wieder her. Gruppenbefehle lassen sich mit `workspace-admin.sh` ohne Argumente anzeigen. SSH-Zugang und Datenbankrolle sind die Verwaltungsgrenze. Nicht dieselben App-IDs für nicht verwandte Apps wiederverwenden.
- **PATs und Tools.** Im Portal unter „Persönliche Zugriffstoken“ eine App wählen. Ein Token nur einer Person oder einem MCP-Client vertraulich übergeben. Clients öffnen `https://<portal>/mcp` mit `Authorization: Bearer …`. Eine Tools-App benötigt `"tools": true` im App-Registry-Eintrag und die signierten SDK-Routen `/__everyapp/tools/list` und `/__everyapp/tools/call` im privaten Backend. Diese Routen werden nicht über den App-Host veröffentlicht.
- **WebSockets.** Nur geeignete Apps mit `"websocket": true` freigeben. Die App muss die signierte Handshake-Identität selbst verifizieren und ihre eigenen Ressourcen nach Nutzer scopen. Ein Browser verbindet sich von genau dem eigenen App-Origin über `wss://`. Nichtbrowser können einen Vollzugriffs-PAT für dieselbe App verwenden. Bei Neustart oder Rechteentzug muss der Client eine neue autorisierte Verbindung aufbauen.
- **KI.** In einem App-Eintrag beispielsweise `"ai":{"providers":{"openai":["configured-chat-model","configured-embedding-model"]},"default":true,"dailyRequests":100}` ergänzen. Unter dem Gateway-Volume `config/gateway/` je Anbieter `ai-<provider>-key` als nur für den Betrieb lesbare Datei ablegen. Optional `ai-default.json` mit `{"provider":"openai","model":"configured-chat-model","embeddings":"configured-embedding-model"}`. Keine Datei in Git übernehmen. Der private Listener auf Container-Port `8081` wird nicht an den Host oder Traefik veröffentlicht. Er startet nur, wenn mindestens eine App eine KI-Policy hat. Ein Anbieter-Fehler gibt keinen Upstream-Fehlerkörper oder Provider-Header aus. Die Upstream-API-Schlüssel liegen ausschließlich im Gateway. Beim Anbieter zusätzlich Budgetlimits konfigurieren, da das lokale Limit Anfragen statt Euro zählt.

Das App-seitige SDK-Binding basiert auf einem Netzwerkziel, das der Betrieb im privaten Podman-Netz vorgibt. Im App-Code nur den Pfad und die Query aus dem SDK-Aufruf übernehmen, den internen Zielhost nie aus Benutzereingaben beziehen. Den registrierten App-Host fest in `X-ARD-App-Host` setzen, nicht den Podman-Hostnamen. Er wählt die zur Prüfung der signierten JWT-Audience erforderliche App. Beispiel für Node (Gateway über das private App-Netz unter `ard-toolbox` aufgelöst, App-ID `probe`). Wenn das Podman-Netz keine Namensauflösung bietet, die dort vergebene private Gateway-Adresse verwenden:

```js
const EVERY_APP_GATEWAY = {
  fetch(request) {
    const source = new URL(request.url);
    const target = new URL("http://ard-toolbox:8081");
    target.pathname = source.pathname;
    target.search = source.search;
    const headers = new Headers(request.headers);
    headers.set("x-ard-app-host", "probe.ard.jpigla.de");
    return fetch(target, {
      method: request.method, headers, body: request.body, redirect: "error",
      ...(request.body ? { duplex: "half" } : {}),
    });
  },
};
```

Die App ruft `createGatewayFetch({ env: { EVERY_APP_GATEWAY }, for: incomingRequest })` auf. `incomingRequest` muss der bereits vom Gateway signierte und in der App verifizierte Request sein. Ohne signierten Nutzerkontext (zum Beispiel Scheduler) ist dieses Binding absichtlich nicht nutzbar. Es nimmt keine vom App-Client oder URL-Parametern gesetzte App-Identität an.
