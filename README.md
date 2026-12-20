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
  Schlüssels) zeigt, ob ein Wert mit einem der Schlüssel lesbar ist (`box.isOwn(stored)`) bzw. mit dem aktuellen
  verschlüsselt wurde (`box.isPrimary(stored)`).

`SecretUnreadableError.reason`: `format` (kein bekanntes Format), `key` (anderer Schlüssel, Salt oder Zweck,
meist ein gewechselter `EMDASH_ENCRYPTION_KEY`), `data` (Wert verändert oder anderer Kontext). Die Meldung
enthält nie den Wert.

## Schlüsselwechsel (ab 0.2.0)

`EMDASH_ENCRYPTION_KEY` darf wie in EmDash eine Komma-Liste sein: **der erste Schlüssel verschlüsselt, alle
lesen**. Die Kennung im gespeicherten Wert wählt den passenden Schlüssel. Werte aus 0.1 bleiben lesbar, solange
ihr Schlüssel irgendwo in der Liste steht; es gibt keinen Formatwechsel und keine Migration.

1. Neuen Schlüssel erzeugen (`npx emdash secrets generate`) und **vorne** eintragen, den alten dahinter lassen:
   `EMDASH_ENCRYPTION_KEY=emdash_enc_v1_NEU…,emdash_enc_v1_ALT…`.
2. Gespeicherte Geheimnisse neu speichern (z. B. SMTP-Passwort, Mollie-Schlüssel). `box.isPrimary(stored)` zeigt,
   welche noch mit dem alten Schlüssel verschlüsselt sind. Beim Lesen wird nie automatisch neu verschlüsselt.
3. Den alten Schlüssel erst entfernen, wenn nichts mehr von ihm abhängt (auch signierte Links wie Abmeldelinks).

Regeln wie EmDash 1.7: Einträge getrimmt, leere und doppelte entfallen. Ein Einzelschlüssel ohne Komma gilt
unverändert wie in 0.1. In einer Liste mit mehreren Einträgen muss jeder mindestens 16 Zeichen haben, sonst
`InvalidEncryptionKeyError` (laut, nur mit Position). Fehlt der passende Schlüssel, wirft `open()`
`SecretUnreadableError("key")`; der gespeicherte Wert bleibt unverändert und ist wieder lesbar, sobald der Schlüssel
zurück in der Liste steht. War schon unter 0.1 eine Liste gesetzt, wird zusätzlich der ganze Text zum Lesen
probiert (so hat 0.1 abgeleitet), nie zum Verschlüsseln.

Weitere Helfer:
- `parseEncryptionKeys(raw)` / `readEncryptionKeys()` → `{ keys, legacy }` für eigene HMACs (mit `keys[0]`
  signieren, gegen alle Einträge und `legacy` prüfen).
- `encryptionKeyStatus(raw)` → `{ state, count, freeFormat, message }` für Status und Dashboard, ohne Werte.
  `freeFormat` = kein `emdash_enc_v1_`-Schlüssel (Hinweis, kein Fehler).

## Wichtig

- `EMDASH_ENCRYPTION_KEY` im Passwortmanager sichern. Ohne ihn sind alle gespeicherten Geheimnisse verloren und
  müssen neu eingetragen werden. Wechseln nur als Liste (siehe oben), nie durch Ersetzen.
- Empfohlen ist das EmDash-Format `emdash_enc_v1_…` (32 Byte Zufall). Freie Schlüssel ab 16 Zeichen funktionieren
  weiter, sind aber schwächer: HKDF ist kein Passwort-KDF.
- Klartext nie loggen, nie an den Admin zurückgeben. Im Admin nur „gesetzt / nicht gesetzt / nicht lesbar“.

## Belegte Parameter

| Paket | Salt | Zweck | Kontext |
|---|---|---|---|
| emdash-commerce 0.4 (Mollie) | `emdash-commerce` | `commerce:mollie-keys` | `commerce:mollie-keys:test` / `:live` |
| emdash-smtp 0.1 | `emdash-smtp` | `smtp:password` | `smtp:password\|<host>\|<benutzer>` |
| emdash-forms (Turnstile-Secret) | `emdash-forms` | `forms:turnstile` | – (ohne) |
| emdash-forms (HMACs, nur Signatur) | `emdash-forms` | `forms:token`, `forms:submit-call`, `forms:ticket`, `forms:ip`, `forms:email`, `forms:recipient` | – |

Das Format ist mit emdash-commerce 0.4 identisch; ein Test öffnet einen dort erzeugten Wert.

## Einbau

```json
"emdash-secrets": "github:Seitzdominik/emdash-secrets#v0.2.0"
```

Lizenz: GPL-2.0-or-later
