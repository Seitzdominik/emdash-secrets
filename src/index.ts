/**
 * emdash-secrets: kleine Geheimnisse (Passwörter, API-Schlüssel) verschlüsselt im Plugin-Speicher ablegen.
 *
 *   import { createSecretBox, readEncryptionKey } from "emdash-secrets";
 *
 *   const key = await readEncryptionKey();              // EMDASH_ENCRYPTION_KEY
 *   const box = createSecretBox({ secret: key!, salt: "emdash-smtp", purpose: "smtp:password" });
 *   const stored = await box.seal("geheim", "smtp:password|smtp.example.com|user");
 *   const plain = await box.open(stored, "smtp:password|smtp.example.com|user");
 *
 * Verfahren: AES-256-GCM. Der AES-Schlüssel wird per HKDF-SHA-256 aus dem Geheimnis abgeleitet (Salt und Zweck
 * je Paket verschieden, damit kein Paket die Werte eines anderen lesen kann). Je Verschlüsselung ein zufälliger
 * 12-Byte-IV. Der Kontext wird als Zusatzdaten (AAD) gebunden: Ein Wert lässt sich nur mit genau diesem Kontext
 * öffnen, also z. B. nicht in ein anderes Feld kopieren. Ohne Kontext gilt der Zweck als Kontext.
 *
 * Gespeichert wird `v1.<kennung>.<iv>.<daten>` (base64url). Die Kennung sind 6 Bytes aus SHA-256 des abgeleiteten
 * Schlüssels; damit fällt ein gewechselter EMDASH_ENCRYPTION_KEY auf, ohne den Schlüssel preiszugeben.
 *
 * Schlüsselwechsel (ab 0.2.0, wie EmDash): EMDASH_ENCRYPTION_KEY darf eine Komma-Liste sein. Der erste Eintrag
 * verschlüsselt, beim Öffnen wählt die Kennung im Wert den passenden Eintrag. Jeder Eintrag wird genau so abgeleitet
 * wie bisher der ganze Wert: Ein mit dem alten Einzelschlüssel verschlüsselter Wert bleibt lesbar, solange dieser
 * Schlüssel irgendwo in der Liste steht. Nichts wird beim Lesen neu verschlüsselt.
 *
 * Gleiches Format wie emdash-commerce 0.4 (Mollie-Schlüssel, Salt „emdash-commerce“, Zweck
 * „commerce:mollie-keys“, Kontext „commerce:mollie-keys:test|live“). Läuft im Worker und in Node ≥ 22
 * (Web Crypto), ohne Abhängigkeiten.
 */

export const FORMAT_VERSION = "v1";
const IV_BYTES = 12;
const MIN_SECRET_LENGTH = 16;

export interface SecretBoxOptions {
	/**
	 * Grundgeheimnis, in EmDash-Seiten EMDASH_ENCRYPTION_KEY. Ab 0.2.0 auch eine Komma-Liste (Text) oder ein Array:
	 * der erste Eintrag verschlüsselt, alle lesen. Alte Schlüssel erst entfernen, wenn alle Werte neu gespeichert sind.
	 */
	secret: string | readonly string[];
	/** HKDF-Salt, je Paket fest, z. B. „emdash-smtp“ */
	salt: string;
	/** HKDF-Info und Standard-Kontext, z. B. „smtp:password“ */
	purpose: string;
}

export interface SecretBox {
	/** Klartext verschlüsseln. Ergebnis: `v1.<kennung>.<iv>.<daten>` */
	seal(plain: string, context?: string): Promise<string>;
	/** Wert entschlüsseln. Wirft SecretUnreadableError bei anderem Schlüssel, anderem Kontext oder verändertem Wert. */
	open(stored: string, context?: string): Promise<string>;
	/** Kennung des abgeleiteten Schlüssels (6 Bytes, base64url) */
	keyId(): Promise<string>;
	/** Lässt sich der Wert mit einem der Schlüssel öffnen? (prüft nur die Kennung, entschlüsselt nicht) */
	isOwn(stored: string): Promise<boolean>;
	/**
	 * Wurde der Wert mit dem ersten (aktuellen) Schlüssel verschlüsselt? false heißt: alter Schlüssel, bitte neu
	 * speichern, bevor der alte aus der Liste entfernt wird (ab 0.2.0).
	 */
	isPrimary(stored: string): Promise<boolean>;
}

/** Wert lässt sich nicht entschlüsseln. Die Meldung enthält nie den Wert. */
export class SecretUnreadableError extends Error {
	readonly reason: "format" | "key" | "data";
	constructor(reason: "format" | "key" | "data") {
		super(
			reason === "key"
				? "Gespeicherter Wert wurde mit einem anderen Schlüssel verschlüsselt (EMDASH_ENCRYPTION_KEY gewechselt?)"
				: reason === "format"
					? "Gespeicherter Wert hat kein bekanntes Format"
					: "Gespeicherter Wert lässt sich nicht entschlüsseln (verändert oder anderer Kontext)",
		);
		this.name = "SecretUnreadableError";
		this.reason = reason;
	}
}

/**
 * EMDASH_ENCRYPTION_KEY ist eine Liste mit einem ungültigen Eintrag (ab 0.2.0). Lieber laut scheitern als mit einem
 * falschen Schlüssel verschlüsseln. Die Meldung nennt nur die Position, nie den Wert.
 */
export class InvalidEncryptionKeyError extends Error {
	readonly position: number;
	constructor(position: number) {
		super(`EMDASH_ENCRYPTION_KEY: Eintrag ${position} der Liste ist zu kurz (mindestens ${MIN_SECRET_LENGTH} Zeichen). Bitte die Liste prüfen.`);
		this.name = "InvalidEncryptionKeyError";
		this.position = position;
	}
}

/** EMDASH_ENCRYPTION_KEY fehlt oder ist zu kurz. */
export class MissingEncryptionKeyError extends Error {
	constructor(message = "EMDASH_ENCRYPTION_KEY fehlt. Ohne ihn lassen sich Geheimnisse nicht sicher speichern.") {
		super(message);
		this.name = "MissingEncryptionKeyError";
	}
}

const enc = new TextEncoder();
const dec = new TextDecoder();

export function toBase64Url(bytes: Uint8Array): string {
	let bin = "";
	for (const b of bytes) bin += String.fromCharCode(b);
	return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64Url(s: string): Uint8Array<ArrayBuffer> {
	if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error("kein base64url");
	const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4));
	const out = new Uint8Array(bin.length);
	for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
	return out;
}

/** Sieht der Wert wie ein verschlüsselter Wert aus? (nur Form, keine Entschlüsselung) */
export function isSealed(value: unknown): value is string {
	if (typeof value !== "string") return false;
	const parts = value.split(".");
	return parts.length === 4 && parts[0] === FORMAT_VERSION && parts.slice(1).every((p) => p.length > 0 && /^[A-Za-z0-9_-]+$/.test(p));
}

/** Schlüssel aus EMDASH_ENCRYPTION_KEY: erster verschlüsselt; legacy = ganzer Rohwert, nur zum Lesen */
export interface EncryptionKeys {
	keys: string[];
	/** Rohwert mit Komma: so hat 0.1 abgeleitet. Nur zum Öffnen alter Werte, nie zum Verschlüsseln. */
	legacy: string | null;
}

/**
 * EMDASH_ENCRYPTION_KEY lesen wie EmDash 1.7: Komma-Liste, Einträge getrimmt, leere und doppelte entfallen.
 *
 * - Kein Komma: der Wert unverändert, wie in 0.1 (zu kurz → null, wie „fehlt“).
 * - Liste mit einem Eintrag (z. B. Komma am Ende): wie ein Einzelschlüssel.
 * - Liste mit mehreren Einträgen: jeder braucht mindestens 16 Zeichen, sonst InvalidEncryptionKeyError (laut).
 *
 * Gibt null zurück, wenn kein brauchbarer Schlüssel gesetzt ist.
 */
export function parseEncryptionKeys(raw: string | null | undefined): EncryptionKeys | null {
	if (typeof raw !== "string" || !raw) return null;
	if (!raw.includes(",")) return raw.length >= MIN_SECRET_LENGTH ? { keys: [raw], legacy: null } : null;
	const entries = raw.split(",").map((e) => e.trim());
	const filled = entries.filter((e) => e.length > 0);
	if (filled.length === 0) return null;
	const legacy = raw.length >= MIN_SECRET_LENGTH ? raw : null;
	if (filled.length === 1) return filled[0]!.length >= MIN_SECRET_LENGTH ? { keys: [filled[0]!], legacy } : null;
	const keys: string[] = [];
	let position = 0;
	for (const e of entries) {
		if (!e) continue;
		position++;
		if (e.length < MIN_SECRET_LENGTH) throw new InvalidEncryptionKeyError(position);
		if (!keys.includes(e)) keys.push(e);
	}
	return { keys, legacy };
}

/** Kurzbefund zum Schlüssel für Status und Dashboard, ohne Werte (ab 0.2.0). */
export interface EncryptionKeyStatus {
	/** missing = nicht gesetzt; short = gesetzt, aber zu kurz (wie fehlend); invalid = Liste mit ungültigem Eintrag */
	state: "ok" | "missing" | "short" | "invalid";
	/** Anzahl brauchbarer Schlüssel */
	count: number;
	/** Erster Schlüssel nicht im EmDash-Format `emdash_enc_v1_` + 43 Zeichen (Hinweis, kein Fehler) */
	freeFormat: boolean;
	/** Meldung für die Oberfläche (ohne Werte) */
	message: string | null;
}

const EMDASH_KEY_RE = /^emdash_enc_v1_[A-Za-z0-9_-]{43}$/;

export function encryptionKeyStatus(raw: string | null | undefined): EncryptionKeyStatus {
	if (typeof raw !== "string" || !raw.trim()) return { state: "missing", count: 0, freeFormat: false, message: "EMDASH_ENCRYPTION_KEY fehlt." };
	let parsed: EncryptionKeys | null;
	try {
		parsed = parseEncryptionKeys(raw);
	} catch (e) {
		return { state: "invalid", count: 0, freeFormat: false, message: e instanceof Error ? e.message : "EMDASH_ENCRYPTION_KEY ist ungültig." };
	}
	if (!parsed) return { state: "short", count: 0, freeFormat: false, message: `EMDASH_ENCRYPTION_KEY ist zu kurz (mindestens ${MIN_SECRET_LENGTH} Zeichen). Bitte einen neuen Schlüssel erzeugen (npx emdash secrets generate) und rotieren.` };
	const freeFormat = !EMDASH_KEY_RE.test(parsed.keys[0]!);
	return {
		state: "ok",
		count: parsed.keys.length,
		freeFormat,
		message: freeFormat ? "EMDASH_ENCRYPTION_KEY hat nicht das EmDash-Format (emdash_enc_v1_…). Empfohlen: neuen Schlüssel erzeugen (npx emdash secrets generate) und rotieren." : null,
	};
}

interface Derived {
	key: CryptoKey;
	kid: string;
}

// Je Worker-Instanz einmal ableiten. Schlüssel: Geheimnis, Salt und Zweck (durch \0 getrennt, kommt in keinem vor).
const cache = new Map<string, Promise<Derived>>();

function derive(o: { secret: string; salt: string; purpose: string }): Promise<Derived> {
	const id = `${o.secret}\0${o.salt}\0${o.purpose}`;
	let d = cache.get(id);
	if (!d) {
		d = (async () => {
			const ikm = await crypto.subtle.importKey("raw", enc.encode(o.secret), "HKDF", false, ["deriveBits"]);
			const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: enc.encode(o.salt), info: enc.encode(o.purpose) }, ikm, 256));
			const key = await crypto.subtle.importKey("raw", bits, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
			const kid = toBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", bits)).slice(0, 6));
			return { key, kid };
		})();
		// Fehlgeschlagene Ableitung nicht merken
		d.catch(() => cache.delete(id));
		cache.set(id, d);
	}
	return d;
}

function keysOf(secret: unknown): EncryptionKeys {
	if (Array.isArray(secret)) {
		const keys: string[] = [];
		secret.forEach((k, i) => {
			if (typeof k !== "string" || k.length < MIN_SECRET_LENGTH) throw new InvalidEncryptionKeyError(i + 1);
			if (!keys.includes(k)) keys.push(k);
		});
		if (!keys.length) throw new MissingEncryptionKeyError();
		return { keys, legacy: null };
	}
	if (typeof secret !== "string") throw new MissingEncryptionKeyError();
	const parsed = parseEncryptionKeys(secret);
	if (!parsed) throw new MissingEncryptionKeyError();
	return parsed;
}

export function createSecretBox(options: SecretBoxOptions): SecretBox {
	const { keys, legacy } = keysOf(options.secret);
	const { salt, purpose } = options;
	if (!salt || !purpose) throw new Error("emdash-secrets: salt und purpose sind Pflicht");
	const aad = (context: string | undefined) => enc.encode(context ?? purpose);
	const primary = () => derive({ secret: keys[0]!, salt, purpose });
	/** Schlüssel zur Kennung: erst die Liste, dann der Rohwert von 0.1 (nur lesen) */
	const byKid = async (kid: string): Promise<Derived | null> => {
		for (const secret of legacy ? [...keys, legacy] : keys) {
			const d = await derive({ secret, salt, purpose });
			if (d.kid === kid) return d;
		}
		return null;
	};

	return {
		async seal(plain, context) {
			if (typeof plain !== "string") throw new TypeError("emdash-secrets: Klartext muss ein String sein");
			const { key, kid } = await primary();
			const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
			const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad(context) }, key, enc.encode(plain)));
			return `${FORMAT_VERSION}.${kid}.${toBase64Url(iv)}.${toBase64Url(ct)}`;
		},
		async open(stored, context) {
			if (!isSealed(stored)) throw new SecretUnreadableError("format");
			const [, kidPart, ivPart, dataPart] = stored.split(".") as [string, string, string, string];
			const d = await byKid(kidPart);
			if (!d) throw new SecretUnreadableError("key");
			try {
				const iv = fromBase64Url(ivPart);
				if (iv.length !== IV_BYTES) throw new Error("iv");
				return dec.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: aad(context) }, d.key, fromBase64Url(dataPart)));
			} catch {
				throw new SecretUnreadableError("data");
			}
		},
		async keyId() {
			return (await primary()).kid;
		},
		async isOwn(stored) {
			return isSealed(stored) && (await byKid(stored.split(".")[1]!)) !== null;
		},
		async isPrimary(stored) {
			return isSealed(stored) && stored.split(".")[1] === (await primary()).kid;
		},
	};
}

/**
 * Umgebungsvariable lesen: im Worker aus `cloudflare:workers` (Secrets und Variablen), sonst aus process.env
 * (Node, Tests, astro dev). Leere Werte gelten als nicht gesetzt.
 */
export async function readEnv(name: string): Promise<string | undefined> {
	try {
		// @ts-ignore: Modul gibt es nur im Worker; Typen nicht vorausgesetzt (auch beim Typcheck in Projekten)
		const mod = (await import(/* @vite-ignore */ "cloudflare:workers")) as { env?: Record<string, unknown> };
		const v = mod.env?.[name];
		if (typeof v === "string" && v) return v;
	} catch {
		// nicht auf Cloudflare
	}
	const p = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
	return p?.env?.[name] || undefined;
}

/**
 * EMDASH_ENCRYPTION_KEY als Rohwert lesen (bei einer Liste der ganze Text, für createSecretBox); undefined, wenn er
 * fehlt oder zu kurz ist. Wie in 0.1.
 */
export async function readEncryptionKey(): Promise<string | undefined> {
	const v = await readEnv("EMDASH_ENCRYPTION_KEY");
	return v && v.length >= MIN_SECRET_LENGTH ? v : undefined;
}

/**
 * EMDASH_ENCRYPTION_KEY als Liste (ab 0.2.0), z. B. für eigene HMACs: mit keys[0] signieren, gegen alle Einträge und
 * legacy prüfen. null, wenn kein brauchbarer Schlüssel gesetzt ist; InvalidEncryptionKeyError bei kaputter Liste.
 */
export async function readEncryptionKeys(): Promise<EncryptionKeys | null> {
	return parseEncryptionKeys(await readEnv("EMDASH_ENCRYPTION_KEY"));
}
