# Funktionen des Hetzner-Ports

Dieser Port nutzt EveryApps Perimeter, Identitätsformat und ToolBus. Der Betrieb ist auf einen ARD-Workspace mit authentik, PostgreSQL, Rootless Podman und Traefik ausgelegt. Die Cloudflare-Gateway-Runtime wird nicht unverändert ausgeführt.

| Bereich | Auf Hetzner implementiert | Noch offen oder bewusst anders |
| --- | --- | --- |
| Identität und Zugriff | authentik/OIDC mit PKCE, bestätigter Adresse und MFA, Host-Sitzungen, Einzel- und Gruppenfreigaben, laufender Rechteentzug über PostgreSQL | Kein Better-Auth-Account- und Organisationsmodell, kein Cloudflare Access. Benutzerimport, Rollenwechsel, Mehrmandantenbetrieb und IdP-Gruppensynchronisation fehlen. IdP-Sperren allein ersetzen nicht den Mitgliedsentzug im Gateway. |
| App-HTTP | Privater App-Host, signierte SDK-Identität, Header- und Origin-Grenzen, Launcher | Keine manifestgesteuerten öffentlichen bzw. PAT-only-Routen, App-Cookies, Browser-Installer, native OAuth-/App-Clients oder Assets-/App-Settings-Parität. |
| WebSockets | Explizit je App aktiviert. Gateway prüft Konto, App-Freigabe, Origin und gegebenenfalls PAT beim Upgrade. Nur die vom Gateway signierte Identität erreicht den Backend-Handshake. | Keine durchgereichten Cookies, beliebigen Header oder Kompression. Das Gateway unterstützt vollständige Nachrichten bis 1 MiB, bis zu 128 gleichzeitige Verbindungen pro Prozess sowie ausgehandelte Subprotokolle. Bei der nächsten 5-Sekunden-Prüfung sperrt das Gateway die weitere Übertragung, trennt das Backend und sendet dem Client einen WebSocket-Schließframe (1008). |
| Persönliche Token | Erstellung aus einer OIDC-Sitzung, beim Erstellen genau einmal sichtbar, nur SHA-256-Digest in PostgreSQL, auf eine App begrenzt, 30 Tage Gültigkeit. Vollzugriff oder nur lesende Tools. Ablauf, Widerruf, Mitgliedssperre und App-Freigabe werden serverseitig geprüft. | Kein organisationsweiter PAT, kein Wahl-Ablauf oder Deploy-Key. Browserverwaltung für eigene Token. Keine PAT- oder OAuth-Verbindung darf ein neues PAT ausstellen. CLI/MCP-Verwaltung der Token bleibt offen. |
| MCP und ToolBus | Bearer-geschützter Hub unter `/mcp`, App-Katalog und SDK-Toolaufrufe mit signierter, app-spezifischer Identität. Gemeinsamer ToolBus prüft Schemas und Scopes. Prüfjournal ohne Rohargumente und Secrets. Optional OAuth mit Discovery, PKCE, Zustimmung und Widerruf für vorregistrierte Clients. Externe MCP-Lesewerkzeuge mit fester Zieladresse und Freigabeliste. | Keine dynamische Client-Registrierung, Refresh-Tokens, externen Schreibwerkzeuge, nutzergebundene Provider-OAuth-Verbindungen, organisationsweiten Verwaltungswerkzeuge, persistentes Audit oder Live-Abonnements für Katalogänderungen. Kataloge werden pro App bis zu 30 Sekunden gecacht. |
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


## MCP OAuth für vorregistrierte Clients

Ohne `config/gateway/mcp-oauth-clients.json` bleibt OAuth deaktiviert. PATs funktionieren unabhängig davon. Der Gateway ist der OAuth-Autorisierungsserver für seinen eigenen MCP-Endpunkt und delegiert nur die Browser-Anmeldung an authentik. Für MCP gelten die eigene Zustimmung und die lokale App-Freigabe. Tokens von authentik, anderen OAuth-Diensten oder einer anderen Resource werden nicht als MCP-Bearer akzeptiert.

Die Betriebsdatei enthält nur öffentliche Client-Metadaten. Pro Client eine ToolBus-fähige App und exakte Redirect-URIs registrieren. HTTP ist nur für `127.0.0.1` oder `[::1]` mit festem Port erlaubt. Keine Wildcards oder Fremd-URLs aus Client-Requests übernehmen.

```json
[
  {
    "id": "ard-tool-client",
    "app": "probe",
    "name": "ARD Tool-Client",
    "redirects": ["http://127.0.0.1:8123/callback"],
    "write": false
  }
]
```

Der Client entdeckt den Autorisierungsserver über `/.well-known/oauth-protected-resource/mcp` und `/.well-known/oauth-authorization-server`. Er verwendet Authorization Code mit PKCE S256 (kein Client-Secret), `resource=https://<portal>/mcp`, `state` und `scope=mcp:read`. Wenn der Betrieb den Client ausdrücklich zum Schreiben freigibt, kann er `mcp:read mcp:write` zur Zustimmung vorlegen. Dieselbe Resource und dieselbe Redirect-URI sind beim Code-Tausch Pflicht. Browser-Anmeldung alleine erteilt keine Zustimmung.

Der Code ist einmalig und zwei Minuten gültig. Ein Access-Token gilt eine Stunde und nur für MCP und die registrierte App. Nutzer können unter „MCP-Verbindungen“ eigene Tokens widerrufen, Clients über den Discovery-Endpunkt `revocation_endpoint`. Widerruf und Mitgliedssperre wirken auf die nächste Prüfung. App-Freigaben werden bei jedem Zugriff neu geprüft. App-gebundene MCP-Zugangsdaten erhalten bewusst keine Workspace- oder Kontoverwaltung. Clients, die dynamische Registrierung, wechselnde Loopback-Ports oder Refresh-Tokens voraussetzen, benötigen einen anderen Anmeldeweg (etwa PAT, falls unterstützt). Vor produktiver Aktivierung Redirect-URIs mit dem tatsächlichen Client prüfen und Timeouts sowie Limits am Edge auch für `/oauth/mcp/*` überwachen.

[MCP-Referenz zur Resource-Bindung und Discovery](https://ts.sdk.modelcontextprotocol.io/v2/serving/authorization)


## Externe MCP-Lesewerkzeuge

Optional `config/gateway/mcp-providers.json` hinterlegen. Ohne diese Datei verbindet sich der Gateway mit keinem externen MCP-Provider. Ein Eintrag gehört zu genau einer vorhandenen App mit `"tools": true`. Deren bestehende Freigaben gelten damit auch für die ausdrücklich eingetragenen externen Lesewerkzeuge. Die Provider-ID darf nicht mit einer App-ID oder einem anderen Provider kollidieren. Beispiel mit Platzhaltern:

```json
[
  {
    "id": "metrics",
    "app": "reporting",
    "name": "Metrics",
    "url": "https://metrics.example.org/mcp",
    "ipv4": "<geprüfte öffentliche Provider-IPv4>",
    "tools": ["read_metrics"],
    "bearerFile": "mcp-provider-metrics-token"
  }
]
```

Der Betrieb prüft den Provider, seine Datenverarbeitung und die gewünschten Tools vor der Freigabe. Tool-Argumente werden an diesen Dienst übermittelt. Nur ausdrücklich gelistete Tools mit einem nicht destruktiven Read-only-Hinweis und gültigem Eingabeschema werden veröffentlicht. Der Hinweis des Providers ersetzt keine Prüfung des tatsächlichen Verhaltens. Ergebnisinhalte sind auf Text und strukturierte Daten beschränkt.

Der HTTPS-Hostname bleibt für TLS-Zertifikatsprüfung und SNI maßgeblich. Der Gateway wählt direkt die konfigurierte öffentliche IPv4, folgt keinen Weiterleitungen und sendet weder die App-Identität noch Cookies oder Nutzer-Tokens mit. Bei Adresswechsel oder IPv6-only ist eine neue, kompatible Zielkonfiguration nötig. Provider mit wechselnden Adressen sind für diese Betriebsweise nicht geeignet. Optional `bearerFile` weglassen, wenn der Dienst keine Anmeldung braucht. Sonst die gleichnamige Datei im privaten Gateway-Volume anlegen, Modus 0600, und ein nur für die freigegebenen Leseoperationen gültiges Anbieter-Token verwenden. Clientseitige, dynamische Provider-Adressen und nutzergebundene Zugangsdaten unterstützt dieser Port nicht.

Nach der Änderung den Gateway kontrolliert neu starten. Mit einem appgebundenen Lese-Token `tools/list` prüfen und einen unkritischen Leseaufruf durchführen. Dabei prüfen, dass ein Token einer anderen App das Tool nicht aufrufen kann. Entfernen des Eintrags und kontrollierter Neustart nehmen den Provider wieder heraus.
