# Changelog

## 0.1.0 (2026-12-15)

Erste Fassung, ausgelagert aus der Mollie-Schlüssel-Verschlüsselung von `emdash-commerce` 0.4.

- `createSecretBox({ secret, salt, purpose })` mit `seal`, `open`, `keyId`, `isOwn`.
- AES-256-GCM, HKDF-SHA-256, zufälliger IV, Kontext als Zusatzdaten, Format `v1.<kennung>.<iv>.<daten>`.
- `readEncryptionKey()` und `readEnv()` für Worker (`cloudflare:workers`) und Node (`process.env`).
- Fehler `SecretUnreadableError` (`format`, `key`, `data`) und `MissingEncryptionKeyError`.
- Tests, darunter ein mit emdash-commerce v0.4.0 erzeugter Wert.
