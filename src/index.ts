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
 * Gleiches Format wie emdash-commerce 0.4 (Mollie-Schlüssel, Salt „emdash-commerce“, Zweck
 * „commerce:mollie-keys“, Kontext „commerce:mollie-keys:test|live“). Läuft im Worker und in Node ≥ 22
 * (Web Crypto), ohne Abhängigkeiten.
 */

export const FORMAT_VERSION = "v1";
const IV_BYTES = 12;
const MIN_SECRET_LENGTH = 16;

export interface SecretBoxOptions {
	/** Grundgeheimnis, in EmDash-Seiten EMDASH_ENCRYPTION_KEY (nie wechseln, sonst sind alle Werte verloren) */
	secret: string;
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
	/** Wurde der Wert mit diesem Schlüssel verschlüsselt? (prüft nur die Kennung, entschlüsselt nicht) */
	isOwn(stored: string): Promise<boolean>;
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

interface Derived {
	key: CryptoKey;
	kid: string;
}

// Je Worker-Instanz einmal ableiten. Schlüssel: Geheimnis, Salt und Zweck (durch \0 getrennt, kommt in keinem vor).
const cache = new Map<string, Promise<Derived>>();

function derive(o: SecretBoxOptions): Promise<Derived> {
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

export function createSecretBox(options: SecretBoxOptions): SecretBox {
	const o = { ...options };
	if (typeof o.secret !== "string" || o.secret.length < MIN_SECRET_LENGTH) throw new MissingEncryptionKeyError();
	if (!o.salt || !o.purpose) throw new Error("emdash-secrets: salt und purpose sind Pflicht");
	const aad = (context: string | undefined) => enc.encode(context ?? o.purpose);

	return {
		async seal(plain, context) {
			if (typeof plain !== "string") throw new TypeError("emdash-secrets: Klartext muss ein String sein");
			const { key, kid } = await derive(o);
			const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
			const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad(context) }, key, enc.encode(plain)));
			return `${FORMAT_VERSION}.${kid}.${toBase64Url(iv)}.${toBase64Url(ct)}`;
		},
		async open(stored, context) {
			if (!isSealed(stored)) throw new SecretUnreadableError("format");
			const [, kidPart, ivPart, dataPart] = stored.split(".") as [string, string, string, string];
			const { key, kid } = await derive(o);
			if (kidPart !== kid) throw new SecretUnreadableError("key");
			try {
				const iv = fromBase64Url(ivPart);
				if (iv.length !== IV_BYTES) throw new Error("iv");
				return dec.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: aad(context) }, key, fromBase64Url(dataPart)));
			} catch {
				throw new SecretUnreadableError("data");
			}
		},
		async keyId() {
			return (await derive(o)).kid;
		},
		async isOwn(stored) {
			return isSealed(stored) && stored.split(".")[1] === (await derive(o)).kid;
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

/** EMDASH_ENCRYPTION_KEY lesen; undefined, wenn er fehlt oder zu kurz ist. */
export async function readEncryptionKey(): Promise<string | undefined> {
	const v = await readEnv("EMDASH_ENCRYPTION_KEY");
	return v && v.length >= MIN_SECRET_LENGTH ? v : undefined;
}
