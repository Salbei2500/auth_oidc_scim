# auth_oidc_scim – SCIM-2.0-Provisionierung für Odoo 19

OpenID Connect (`auth_oidc`) übernimmt den **Login**, dieses Modul die
**Synchronisation**: Der Identity Provider (IdP) schickt Benutzer und Gruppen per
SCIM 2.0 an Odoo. Odoo fragt selbst nichts beim IdP ab.

## Installation
1. `auth_oidc` (OCA/server-auth, Branch 19.0) und diesen Ordner in den `addons_path` legen.
2. `pip install python-jose`
3. Apps-Liste aktualisieren und *SCIM 2.0 Provisioning for OpenID Connect* installieren.

Voraussetzungen: HTTPS, korrekte `web.base.url`, hinter einem Proxy `proxy_mode = True`.
Bei mehreren Datenbanken muss `dbfilter` die Datenbank eindeutig aus dem Hostnamen
bestimmen, weil SCIM-Aufrufe keine Session haben.

## Einrichtung
1. OIDC-Provider unter *Einstellungen → OAuth Providers* einrichten und den Login testen.
2. *Einstellungen → Benutzer & Firmen → SCIM Endpoints*: Endpoint anlegen, Provider
   wählen, **Generate new token** klicken.
3. Im IdP eintragen: Base-URL `https://<odoo>/scim/v2`, Authentifizierung „Bearer Token“.
4. In den Odoo-Einstellungen die Registrierung auf „auf Einladung“ stellen, damit der
   OIDC-Login keine nicht provisionierten Benutzer anlegt.

## Wichtig: Verknüpfung von SCIM und OIDC
Der Login findet den Benutzer nur, wenn das per SCIM gelieferte Attribut
(*OIDC subject is taken from*) **exakt** dem `sub`-Claim entspricht.

- **Microsoft Entra ID:** `sub` ist pro Anwendung verschieden und steht im
  Provisioning nicht zur Verfügung. Deshalb im OIDC-Provider *Token Map* = `oid:user_id`
  setzen, im Entra-Attributmapping `objectId` → `externalId` mappen und hier
  `externalId` wählen.
- **Andere IdPs** (Okta, authentik, …): einen ID-Token dekodieren und `sub` mit dem
  gesendeten `externalId` bzw. `userName` vergleichen, dann die passende Quelle wählen.
- Keycloak bringt je nach Version keinen ausgehenden SCIM-Client mit; dafür ist
  in der Regel eine Erweiterung nötig.

## Anbindung an SAM (simonknittel/sam)
Vertrag: [docs/architecture/scim.md](https://github.com/simonknittel/sam/blob/main/docs/architecture/scim.md),
Stand Commit `7e1b9e8`. Laut SAM ist der SCIM-Client dort noch **geplant**.

**An das SAM-Team:** Base-URL `https://<odoo>/scim/v2`, das Bearer-Token und die
Liste der Rollen, die Odoo braucht.

**In Odoo:**
- Endpoint mit *OIDC subject is taken from* = `externalId` (Standard). Keine Token Map.
- *Link existing users* aktivieren, falls es schon Odoo-Konten mit denselben
  E-Mail-Adressen gibt. Sonst antwortet Odoo bei jedem Lauf mit 409.
- Nach dem ersten Lauf unter *SCIM Groups* jeder Rolle Odoo-Gruppen zuordnen. Die
  Zuordnung bleibt bei Umbenennungen erhalten.
- SAM wartet 10 Sekunden auf eine Antwort. Beim erstmaligen Zuweisen sehr großer
  Rollen die Dauer prüfen; `limit_time_real` muss groß genug sein, damit Odoo die
  Anfrage trotzdem abschließt.
- Ein Wechsel der E-Mail-Adresse ändert den Login und beendet laufende Sitzungen.

**Login noch nicht möglich:** SAM ist derzeit kein OpenID-Provider für externe
Apps. Sein OAuth-Server signiert mit ES256 und akzeptiert nur Client ID Metadata
Documents; `auth_oidc` akzeptiert nur RS256. Für SCIM genügt vorerst ein
Provider-Eintrag mit Flow *OpenID Connect* und Platzhalterwerten (nicht aktiviert).

## Gruppen und Rechte
Rechte hängen in Odoo an Gruppen (Zugriffslisten, Record Rules, Menüs). Unter
*SCIM Groups* ordnest du jeder IdP-Gruppe eine oder mehrere Odoo-Gruppen zu.
Optional geschieht das automatisch bei identischem Namen (*Map groups by name*).

- Entzogen werden nur Rechte, die SCIM selbst vergeben hat. Manuell vergebene bleiben.
- Ein Portalbenutzer wird intern, sobald eine zugeordnete Gruppe „interner Benutzer“
  impliziert (im Zweifel zusätzlich *Role / User* zuordnen).
- Administratorrechte werden nur mit *Allow administrator rights* vergeben. Ohne die
  Option sind Administratorkonten auch gegen Änderungen durch den IdP gesperrt.
  Ausnahme: `active: false` wirkt auch bei
  manuell zum Administrator gemachten SCIM-Benutzern; reaktiviert werden sie von Hand.
  Der eingebaute Admin ist immer gesperrt.

## Verhalten
| SCIM | Odoo |
|---|---|
| `active: false` | Benutzer archiviert, Sitzungen beendet, OAuth-Token und API-Keys entfernt |
| `DELETE /Users` | wie oben, zusätzlich für SCIM unsichtbar; nie physisch gelöscht |
| `POST` eines vorhandenen Logins | 409, außer *Link existing users* ist aktiv |

## Grenzen
Keine Bulk-Operationen, Sortierung, ETags oder Passwort-Synchronisation. Filter:
`eq`, `co`, `sw`, `pr`, verknüpft mit `and`. Enterprise-Attribute (Abteilung,
Manager) werden ignoriert, es werden keine Mitarbeiterdatensätze (`hr`) angelegt.
Ein Endpoint arbeitet für genau eine Firma. Rate-Limiting und IP-Beschränkung
gehören in den Reverse Proxy.

## Tests
    odoo-bin -d testdb -i auth_oidc_scim --test-enable --test-tags=/auth_oidc_scim --stop-after-init
# auth_oidc_scim
Odoo SCIM Connect to SAM
