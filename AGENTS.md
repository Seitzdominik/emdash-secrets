# emdash-secrets · Regeln für Claude

Kleines Krypto-Paket für EmDash-Plugins von Seitz Dominik Visuals (öffentliches Repo: keine Kundendaten,
keine echten Schlüssel, auch nicht in Tests).

- TypeScript-Quelltext ohne Build, Verteilung per GitHub-Tag (`#vX.Y.Z`). Veröffentlichte Tags nie verschieben.
- Keine Abhängigkeiten. Nur Web Crypto (`crypto.subtle`), damit es im Worker und in Node läuft.
- Format `v1.<kennung>.<iv>.<daten>` nicht ändern. Ein neues Verfahren bekommt `v2`, `v1` bleibt lesbar.
- Der Kompatibilitätstest mit emdash-commerce (`src/__tests__/fixtures`) muss grün bleiben.
- Jedes Paket nutzt eigenes Salt und eigenen Zweck; neue Belegungen in die Tabelle im README.
- Klartext nie in Fehlermeldungen, Logs oder Testausgaben.
- `CHANGELOG.md` pflegen, Commits klein und auf Deutsch.
