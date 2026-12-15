/** Im Worker vorhanden, in Node nicht (wird nur dynamisch geladen). */
declare module "cloudflare:workers" {
	export const env: Record<string, unknown>;
}
