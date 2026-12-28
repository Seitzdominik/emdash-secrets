# Changelog

## Noch ohne Version

- In der LICENSE stand der Name eines anderen Pakets. Die Lizenz selbst (GPL-2.0-or-later) ist unverändert.

## 0.2.0 (2026-12-20)

Schlüsselwechsel wie in EmDash 1.7 (Sicherheitsprüfung SE-1). Nur Ergänzungen, Format `v1` unverändert.

- `EMDASH_ENCRYPTION_KEY` als Komma-Liste: der erste Eintrag verschlüsselt, die Kennung im Wert wählt beim Öffnen
  den passenden Eintrag. Jeder Eintrag wird abgeleitet wie in 0.1 der ganze Wert, Werte aus 0.1 bleiben also
  lesbar, solange ihr Schlüssel in der Liste steht. Nichts wird beim Lesen neu verschlüsselt.
- Einzelschlüssel ohne Komma: unverändert wie 0.1 (auch die Mindestlänge). In einer Liste mit mehreren Einträgen
  braucht jeder mindestens 16 Zeichen, sonst `InvalidEncryptionKeyError` (nur mit Position).
- War unter 0.1 schon eine Liste gesetzt, wird der ganze Text zusätzlich zum Lesen probiert (nie zum Verschlüsseln).
- `createSecretBox({ secret })` nimmt auch ein Array. Neu: `box.isPrimary()`, `parseEncryptionKeys()`,
  `readEncryptionKeys()`, `encryptionKeyStatus()`. `isOwn()` heißt jetzt „mit einem der Schlüssel lesbar“.
- Tests mit Werten, die mit 0.1 erzeugt wurden (Einzelschlüssel und Komma-Liste, nur Testschlüssel).

## 0.1.0 (2026-12-15)

Erste Fassung, ausgelagert aus der Mollie-Schlüssel-Verschlüsselung von `emdash-commerce` 0.4.

- `createSecretBox({ secret, salt, purpose })` mit `seal`, `open`, `keyId`, `isOwn`.
- AES-256-GCM, HKDF-SHA-256, zufälliger IV, Kontext als Zusatzdaten, Format `v1.<kennung>.<iv>.<daten>`.
- `readEncryptionKey()` und `readEnv()` für Worker (`cloudflare:workers`) und Node (`process.env`).
- Fehler `SecretUnreadableError` (`format`, `key`, `data`) und `MissingEncryptionKeyError`.
- Tests, darunter ein mit emdash-commerce v0.4.0 erzeugter Wert.
