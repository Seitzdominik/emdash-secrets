/**
 * Schlüsselwechsel (0.2.0, SE-1): EMDASH_ENCRYPTION_KEY als Komma-Liste wie in EmDash 1.7. Werte aus 0.1 bleiben
 * lesbar, solange ihr Schlüssel in der Liste steht; nichts wird beim Lesen neu verschlüsselt; kaputte Listen
 * scheitern laut.
 */
import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it } from "vitest";
import { createSecretBox, encryptionKeyStatus, InvalidEncryptionKeyError, MissingEncryptionKeyError, parseEncryptionKeys, readEncryptionKeys, SecretUnreadableError } from "../index";

const v = JSON.parse(readFileSync(new URL("./fixtures/secrets-0.1.0.json", import.meta.url), "utf8")) as {
	salt: string;
	purpose: string;
	context: string;
	single: { secret: string; plain: string; stored: string };
	commaList: { secret: string; plain: string; stored: string };
};
const NEU = "emdash_enc_v1_NEUneuNEUneuNEUneuNEUneuNEUneuNEUneuNEUneuN";
const box = (secret: string | string[]) => createSecretBox({ secret, salt: v.salt, purpose: v.purpose });

async function reason(p: Promise<unknown>): Promise<string | null> {
	try {
		await p;
		return null;
	} catch (e) {
		expect(e).toBeInstanceOf(SecretUnreadableError);
		return (e as SecretUnreadableError).reason;
	}
}

describe("Liste lesen wie EmDash", () => {
	it("Einzelschlüssel ohne Komma bleibt unverändert (auch Leerzeichen), zu kurz → null wie in 0.1", () => {
		expect(parseEncryptionKeys(v.single.secret)).toEqual({ keys: [v.single.secret], legacy: null });
		expect(parseEncryptionKeys(" mit-leerzeichen-am-rand-123 ")).toEqual({ keys: [" mit-leerzeichen-am-rand-123 "], legacy: null });
		expect(parseEncryptionKeys("kurz")).toBeNull();
		expect(parseEncryptionKeys("")).toBeNull();
		expect(parseEncryptionKeys(undefined)).toBeNull();
	});

	it("Liste: getrimmt, leere und doppelte Einträge entfallen, Reihenfolge bleibt", () => {
		expect(parseEncryptionKeys(` ${NEU} , ${v.single.secret},,${NEU},`)?.keys).toEqual([NEU, v.single.secret]);
	});

	it("Liste mit einem Eintrag (Komma am Ende) gilt wie ein Einzelschlüssel, auch die Länge", () => {
		expect(parseEncryptionKeys(`${v.single.secret},`)?.keys).toEqual([v.single.secret]);
		expect(parseEncryptionKeys("kurz,")).toBeNull();
		expect(parseEncryptionKeys(" , ")).toBeNull();
	});

	it("Liste mit mehreren Einträgen: zu kurzer Eintrag scheitert laut, Meldung nur mit Position", () => {
		expect(() => parseEncryptionKeys(`${NEU},kurz`)).toThrow(InvalidEncryptionKeyError);
		try {
			parseEncryptionKeys(`${NEU},geheim1`);
		} catch (e) {
			expect((e as InvalidEncryptionKeyError).position).toBe(2);
			expect(String(e)).not.toContain("geheim1");
			expect(String(e)).not.toContain(NEU);
		}
		expect(() => box(`${NEU},kurz`)).toThrow(InvalidEncryptionKeyError);
		expect(() => box([NEU, "kurz"])).toThrow(InvalidEncryptionKeyError);
		expect(() => box([])).toThrow(MissingEncryptionKeyError);
		expect(() => box("kurz")).toThrow(MissingEncryptionKeyError);
	});
});

describe("Werte aus 0.1 bleiben lesbar", () => {
	it("Einzelschlüssel K: lesbar mit K, „neu,K“ und „ K , neu,“", async () => {
		for (const secret of [v.single.secret, `${NEU},${v.single.secret}`, ` ${v.single.secret} , ${NEU},`, [NEU, v.single.secret]]) {
			expect(await box(secret).open(v.single.stored, v.context), String(secret).slice(0, 20)).toBe(v.single.plain);
		}
	});

	it("neue Werte tragen die Kennung des ersten Schlüssels; der alte Wert bleibt, wie er ist", async () => {
		const b = box(`${NEU},${v.single.secret}`);
		const fresh = await b.seal("neu", v.context);
		expect(fresh.split(".")[1]).toBe(await box(NEU).keyId());
		expect(await b.keyId()).toBe(await box(NEU).keyId());
		expect(await b.isPrimary(fresh)).toBe(true);
		expect(await b.isPrimary(v.single.stored)).toBe(false);
		expect(await b.isOwn(v.single.stored)).toBe(true);
		// mit dem alten Schlüssel allein lässt sich der neue Wert nicht öffnen
		expect(await reason(box(v.single.secret).open(fresh, v.context))).toBe("key");
	});

	it("alter Schlüssel fehlt in der Liste: „key“-Fehler, kein Datenverlust (Wert unverändert, wieder lesbar)", async () => {
		const stored = v.single.stored;
		expect(await reason(box(NEU).open(stored, v.context))).toBe("key");
		expect(await box(NEU).isOwn(stored)).toBe(false);
		expect(stored).toBe(v.single.stored);
		expect(await box(`${NEU},${v.single.secret}`).open(stored, v.context)).toBe(v.single.plain);
	});

	it("schon unter 0.1 gesetzte Komma-Liste: Rohwert liest alte Werte (nur lesen), neue mit dem ersten Eintrag", async () => {
		const b = box(v.commaList.secret);
		expect(await b.open(v.commaList.stored, v.context)).toBe(v.commaList.plain);
		const fresh = await b.seal("neu", v.context);
		const first = v.commaList.secret.split(",")[0]!;
		expect(fresh.split(".")[1]).toBe(await box(first).keyId());
		expect(await b.isPrimary(v.commaList.stored)).toBe(false);
		// als Array gibt es keinen Rohwert: der alte Wert ist dann nicht lesbar (laut, nicht still)
		expect(await reason(box(v.commaList.secret.split(",")).open(v.commaList.stored, v.context))).toBe("key");
	});
});

describe("Status für die Oberfläche", () => {
	it("ok, Anzahl und freies Format als Hinweis, nie Werte", () => {
		expect(encryptionKeyStatus(v.single.secret)).toMatchObject({ state: "ok", count: 1, freeFormat: false, message: null });
		expect(encryptionKeyStatus(`${NEU},${v.single.secret}`)).toMatchObject({ state: "ok", count: 2, freeFormat: false });
		const free = encryptionKeyStatus("freier-schluessel-ohne-format-123");
		expect(free).toMatchObject({ state: "ok", freeFormat: true });
		expect(free.message).toMatch(/nicht das EmDash-Format/);
		expect(free.message).not.toContain("freier-schluessel");
	});

	it("fehlend, zu kurz (Einzelschlüssel wie 0.1) und kaputte Liste", () => {
		expect(encryptionKeyStatus(undefined).state).toBe("missing");
		expect(encryptionKeyStatus("kurz")).toMatchObject({ state: "short", count: 0 });
		expect(encryptionKeyStatus("kurz").message).toMatch(/zu kurz.*rotieren/);
		const bad = encryptionKeyStatus(`${NEU},geheim1`);
		expect(bad.state).toBe("invalid");
		expect(bad.message).toMatch(/Eintrag 2/);
		expect(bad.message).not.toContain("geheim1");
	});
});

describe("readEncryptionKeys", () => {
	const before = process.env.EMDASH_ENCRYPTION_KEY;
	afterEach(() => {
		if (before === undefined) delete process.env.EMDASH_ENCRYPTION_KEY;
		else process.env.EMDASH_ENCRYPTION_KEY = before;
	});

	it("liefert die Liste aus der Umgebung", async () => {
		process.env.EMDASH_ENCRYPTION_KEY = `${NEU}, ${v.single.secret}`;
		expect(await readEncryptionKeys()).toEqual({ keys: [NEU, v.single.secret], legacy: `${NEU}, ${v.single.secret}` });
		delete process.env.EMDASH_ENCRYPTION_KEY;
		expect(await readEncryptionKeys()).toBeNull();
	});
});
