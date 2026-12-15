import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it } from "vitest";
import { createSecretBox, FORMAT_VERSION, isSealed, MissingEncryptionKeyError, readEncryptionKey, SecretUnreadableError } from "../index";

const SECRET = "test-schluessel-mit-genug-zeichen-1234567890";
const box = (o: Partial<{ secret: string; salt: string; purpose: string }> = {}) =>
	createSecretBox({ secret: SECRET, salt: "emdash-smtp", purpose: "smtp:password", ...o });

async function reason(p: Promise<unknown>): Promise<string | null> {
	try {
		await p;
		return null;
	} catch (e) {
		expect(e).toBeInstanceOf(SecretUnreadableError);
		return (e as SecretUnreadableError).reason;
	}
}

describe("seal/open", () => {
	it("verschlüsselt und entschlüsselt wieder", async () => {
		const b = box();
		const stored = await b.seal("geheimes Passwort äöü €");
		expect(isSealed(stored)).toBe(true);
		expect(stored.startsWith(`${FORMAT_VERSION}.`)).toBe(true);
		expect(stored).not.toContain("geheim");
		expect(await b.open(stored)).toBe("geheimes Passwort äöü €");
	});

	it("leerer Klartext geht", async () => {
		const b = box();
		expect(await b.open(await b.seal(""))).toBe("");
	});

	it("jede Verschlüsselung hat einen eigenen IV", async () => {
		const b = box();
		const a = await b.seal("x");
		const c = await b.seal("x");
		expect(a).not.toBe(c);
		expect(a.split(".")[2]).not.toBe(c.split(".")[2]);
		expect(a.split(".")[1]).toBe(c.split(".")[1]);
	});

	it("Kontext ist gebunden", async () => {
		const b = box();
		const stored = await b.seal("pw", "smtp:password|smtp.a.de|u");
		expect(await b.open(stored, "smtp:password|smtp.a.de|u")).toBe("pw");
		expect(await reason(b.open(stored, "smtp:password|evil.example|u"))).toBe("data");
		expect(await reason(b.open(stored))).toBe("data");
	});

	it("ohne Kontext gilt der Zweck", async () => {
		const b = box();
		expect(await b.open(await b.seal("pw"), "smtp:password")).toBe("pw");
	});

	it("anderer Schlüssel, anderes Salt oder anderer Zweck: nicht lesbar (Kennung)", async () => {
		const stored = await box().seal("pw");
		expect(await reason(box({ secret: `${SECRET}x` }).open(stored))).toBe("key");
		expect(await reason(box({ salt: "emdash-commerce" }).open(stored))).toBe("key");
		expect(await reason(box({ purpose: "commerce:mollie-keys" }).open(stored))).toBe("key");
		expect(await box().isOwn(stored)).toBe(true);
		expect(await box({ secret: `${SECRET}x` }).isOwn(stored)).toBe(false);
	});

	it("veränderte Daten oder kaputtes Format: nicht lesbar, Meldung ohne Wert", async () => {
		const b = box();
		const stored = await b.seal("pw-klartext");
		const parts = stored.split(".");
		const flipped = parts[3]!.startsWith("A") ? `B${parts[3]!.slice(1)}` : `A${parts[3]!.slice(1)}`;
		expect(await reason(b.open([parts[0], parts[1], parts[2], flipped].join(".")))).toBe("data");
		expect(await reason(b.open([parts[0], parts[1], "AAAA", parts[3]].join(".")))).toBe("data");
		expect(await reason(b.open(`v2.${parts.slice(1).join(".")}`))).toBe("format");
		expect(await reason(b.open("klartext"))).toBe("format");
		expect(await reason(b.open(""))).toBe("format");
		try {
			await b.open([parts[0], parts[1], parts[2], flipped].join("."));
		} catch (e) {
			expect(String(e)).not.toContain("pw-klartext");
		}
	});

	it("verlangt einen ausreichend langen Schlüssel und Salt/Zweck", () => {
		expect(() => box({ secret: "" })).toThrow(MissingEncryptionKeyError);
		expect(() => box({ secret: "kurz" })).toThrow(MissingEncryptionKeyError);
		expect(() => box({ salt: "" })).toThrow();
		expect(() => box({ purpose: "" })).toThrow();
	});
});

describe("isSealed", () => {
	it("erkennt nur das Format v1.a.b.c", () => {
		expect(isSealed("v1.abc.def.ghi")).toBe(true);
		expect(isSealed("v1.abc.def")).toBe(false);
		expect(isSealed("v1.abc..ghi")).toBe(false);
		expect(isSealed("v1.a+c.def.ghi")).toBe(false);
		expect(isSealed(null)).toBe(false);
		expect(isSealed(42)).toBe(false);
	});
});

describe("Kompatibilität mit emdash-commerce 0.4", () => {
	// Erzeugt mit encryptKey() aus emdash-commerce v0.4.0 (src/engine/mollie-keys.ts), Modus „test“.
	const vector = JSON.parse(readFileSync(new URL("./fixtures/commerce-0.4.0.json", import.meta.url), "utf8")) as { secret: string; plain: string; stored: string };
	const commerce = () => createSecretBox({ secret: vector.secret, salt: "emdash-commerce", purpose: "commerce:mollie-keys" });

	it("öffnet einen von Commerce gespeicherten Mollie-Schlüssel", async () => {
		expect(await commerce().open(vector.stored, "commerce:mollie-keys:test")).toBe(vector.plain);
	});

	it("bindet das Feld wie Commerce (test ≠ live)", async () => {
		expect(await reason(commerce().open(vector.stored, "commerce:mollie-keys:live"))).toBe("data");
	});

	it("erzeugt Werte, die Commerce lesen kann (gleiche Kennung, gleiches Format)", async () => {
		const sealed = await commerce().seal(vector.plain, "commerce:mollie-keys:test");
		expect(sealed.split(".")[1]).toBe(vector.stored.split(".")[1]);
		expect(await commerce().open(sealed, "commerce:mollie-keys:test")).toBe(vector.plain);
	});

	it("SMTP-Werte sind mit Commerce-Parametern nicht lesbar", async () => {
		const smtp = createSecretBox({ secret: vector.secret, salt: "emdash-smtp", purpose: "smtp:password" });
		const stored = await smtp.seal("pw");
		expect(await reason(commerce().open(stored, "smtp:password"))).toBe("key");
	});
});

describe("readEncryptionKey", () => {
	const before = process.env.EMDASH_ENCRYPTION_KEY;
	afterEach(() => {
		if (before === undefined) delete process.env.EMDASH_ENCRYPTION_KEY;
		else process.env.EMDASH_ENCRYPTION_KEY = before;
	});

	it("liest process.env außerhalb von Cloudflare", async () => {
		process.env.EMDASH_ENCRYPTION_KEY = SECRET;
		expect(await readEncryptionKey()).toBe(SECRET);
	});

	it("fehlend oder zu kurz → undefined", async () => {
		delete process.env.EMDASH_ENCRYPTION_KEY;
		expect(await readEncryptionKey()).toBeUndefined();
		process.env.EMDASH_ENCRYPTION_KEY = "kurz";
		expect(await readEncryptionKey()).toBeUndefined();
	});
});
