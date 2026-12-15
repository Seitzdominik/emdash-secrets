# emdash-secrets

Kleine Geheimnisse (SMTP-Passwort, API-Schlüssel) für EmDash-Plugins verschlüsselt im Plugin-Speicher ablegen.
TypeScript-Quelltext ohne Build, ohne Abhängigkeiten, läuft im Cloudflare-Worker und in Node ≥ 22.

```ts
import { createSecretBox, readEncryptionKey, SecretUnreadableError } from "emdash-secrets";

const key = await readEncryptionKey(); // EMDASH_ENCRYPTION_KEY, undefined wenn er fehlt
if (!key) throw new Error("EMDASH_ENCRYPTION_KEY fehlt");

const box = createSecretBox({ secret: key, salt: "emdash-smtp", purpose: "smtp:password" });
const stored = await box.seal(passwort, `smtp:password|${host}|${user}`); // "v1.<kennung>.<iv>.<daten>"
const klartext = await box.open(stored, `smtp:password|${host}|${user}`);  // wirft SecretUnreadableError
```

## Verfahren

- AES-256-GCM, zufälliger 12-Byte-IV je Verschlüsselung.
- AES-Schlüssel per HKDF-SHA-256 aus `EMDASH_ENCRYPTION_KEY`. **Salt und Zweck sind je Paket verschieden**,
  damit kein Paket die Werte eines anderen öffnen kann.
- Der Kontext (zweiter Parameter) wird als Zusatzdaten gebunden: Ein Wert öffnet sich nur mit genau diesem
  Kontext. So lässt sich z. B. ein Passwort nicht auf einen anderen Server umbiegen, wenn jemand nur den Host in
  der Datenbank ändert. Ohne Kontext gilt der Zweck.
- Gespeichert wird `v1.<kennung>.<iv>.<daten>` (base64url). Die Kennung (6 Bytes aus SHA-256 des abgeleiteten
  Schlüssels) zeigt, ob ein Wert mit dem aktuellen Schlüssel verschlüsselt wurde (`box.isOwn(stored)`).

`SecretUnreadableError.reason`: `format` (kein bekanntes Format), `key` (anderer Schlüssel, Salt oder Zweck,
meist ein gewechselter `EMDASH_ENCRYPTION_KEY`), `data` (Wert verändert oder anderer Kontext). Die Meldung
enthält nie den Wert.

## Wichtig

- `EMDASH_ENCRYPTION_KEY` nie wechseln und im Passwortmanager sichern. Ohne ihn sind alle gespeicherten
  Geheimnisse verloren und müssen neu eingetragen werden.
- Klartext nie loggen, nie an den Admin zurückgeben. Im Admin nur „gesetzt / nicht gesetzt / nicht lesbar“.

## Belegte Parameter

| Paket | Salt | Zweck | Kontext |
|---|---|---|---|
| emdash-commerce 0.4 (Mollie) | `emdash-commerce` | `commerce:mollie-keys` | `commerce:mollie-keys:test` / `:live` |
| emdash-smtp 0.1 | `emdash-smtp` | `smtp:password` | `smtp:password\|<host>\|<benutzer>` |

Das Format ist mit emdash-commerce 0.4 identisch; ein Test öffnet einen dort erzeugten Wert.

## Einbau

```json
"emdash-secrets": "github:Seitzdominik/emdash-secrets#v0.1.0"
```

Lizenz: GPL-2.0-or-later
