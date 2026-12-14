/**
 * Canonical site metadata, route parameter predicates, and URL path builders.
 *
 * # Contracts
 * - `SITE_ORIGIN` is the canonical HTTPS origin with no trailing slash.
 * - `RESERVED_PAGE_SLUGS` enumerates top-level path segments that standalone pages must never claim.
 * - `isValidYear`, `isValidSlug`, `isValidPageSlug`, and `parsePositiveInteger` provide pure zero-dependency route-parameter validation so route matchers in `src/web/` and `src/worker/` never need Valibot.
 * - `postPath`, `yearPath`, `pagePath`, and `canonicalUrl` produce canonical routes without trailing slashes, except for the root path `/`.
 *
 * # Invariants
 * - Zero runtime dependencies or platform globals: safe under `lib: ["ESNext"]` with `types: []` and safe for direct browser import.
 */

export const SITE_TITLE = "EAimTY's Blog";

export const SITE_ORIGIN = "https://eaimty.com";

export const SITE_DESCRIPTION = "EAimTY's Blog";

export const RSS_PATH = "/rss.xml";

export const RSS_MAX_ITEMS = 20;

export const RESERVED_PAGE_SLUGS: ReadonlySet<string> = new Set([
  "api",
  "assets",
  "rss.xml",
  ".well-known",
]);

const YEAR_PATTERN = /^\d{4}$/;
const SLUG_PATTERN = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const POSITIVE_INTEGER_PATTERN = /^[1-9]\d*$/;

export function isValidYear(value: string): boolean {
  return YEAR_PATTERN.test(value);
}

export function isValidSlug(value: string): boolean {
  return SLUG_PATTERN.test(value);
}

export function isValidPageSlug(value: string): boolean {
  return isValidSlug(value) && !isValidYear(value) && !RESERVED_PAGE_SLUGS.has(value);
}

export function parsePositiveInteger(value: string): number | null {
  if (!POSITIVE_INTEGER_PATTERN.test(value)) {
    return null;
  }
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

export function postPath(year: string, slug: string): string {
  return `/${year}/${slug}`;
}

export function yearPath(year: string): string {
  return `/${year}`;
}

export function pagePath(slug: string): string {
  return `/${slug}`;
}

export function canonicalUrl(path: string): string {
  const leadingSlashPath = path.startsWith("/") ? path : `/${path}`;
  const trimmedPath = leadingSlashPath.replace(/\/+$/, "");
  const normalizedPath = trimmedPath.length === 0 ? "/" : trimmedPath;
  return `${SITE_ORIGIN}${normalizedPath}`;
}
