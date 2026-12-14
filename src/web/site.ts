/**
 * Browser-side site metadata reader populated from Worker-injected HTML shell `<meta>` tags.
 *
 * # Contracts
 * - `getSiteTitle()` reads the `content` attribute of `<meta property="og:site_name">` injected by `src/worker/html.ts` on every HTML document response (both 200 and 404), memoizing the value for the lifetime of the document.
 * - Trusts the first-party HTML shell write contract without re-validating content, failing fast only if the DOM tag is absent.
 */

let cachedSiteTitle: string | null = null;

export function getSiteTitle(): string {
  if (cachedSiteTitle !== null) {
    return cachedSiteTitle;
  }

  const siteTitle = document
    .querySelector('meta[property="og:site_name"]')
    ?.getAttribute("content");

  if (siteTitle === null || siteTitle === undefined) {
    throw new Error('Missing Worker-injected <meta property="og:site_name">');
  }

  cachedSiteTitle = siteTitle;
  return cachedSiteTitle;
}
