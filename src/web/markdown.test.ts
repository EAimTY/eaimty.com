/**
 * Unit tests for client-side Markdown element sanitization invariants in
 * `src/web/markdown.ts`.
 *
 * # Coverage
 * - Same-origin non-SPA Worker endpoint links (`/rss.xml`, `/api`, `/api/*`,
 *   `/.well-known`, `/.well-known/*`, `/assets`, `/assets/*`) receive
 *   `rel="external"` so `@solidjs/router` v2 bypasses SPA interception.
 * - Cross-origin HTTP(S) links receive `rel="noopener noreferrer"`.
 * - Same-origin SPA routes, non-reserved prefix siblings (`/api-docs`,
 *   `/rss.xml/extra`), fragment links, and `mailto:` links have `rel` removed.
 * - Relative links resolve accurately against `window.location.href` when
 *   present and against `SITE_ORIGIN` otherwise.
 * - Security invariants: disallowed URI schemes (`javascript:`, `data:`),
 *   untrusted CSS classes, image referrer/lazy attributes, and non-checkbox
 *   `<input>` removal.
 */

import { afterEach, describe, expect, it } from "vitest";
import { SITE_ORIGIN } from "../shared/site.ts";
import { type SanitizableElement, sanitizeElementAttributes } from "./markdown.ts";

interface FakeElement extends SanitizableElement {
  isRemoved: boolean;
  readonly attributes: Map<string, string>;
}

function createFakeElement(
  tagName: string,
  initialAttributes: Record<string, string>,
): FakeElement {
  const attributes = new Map<string, string>(Object.entries(initialAttributes));
  const element: FakeElement = {
    tagName: tagName.toUpperCase(),
    isRemoved: false,
    attributes,
    getAttribute(qualifiedName: string): string | null {
      return attributes.get(qualifiedName) ?? null;
    },
    hasAttribute(qualifiedName: string): boolean {
      return attributes.has(qualifiedName);
    },
    getAttributeNames(): string[] {
      return [...attributes.keys()];
    },
    setAttribute(qualifiedName: string, value: string): void {
      attributes.set(qualifiedName, value);
    },
    removeAttribute(qualifiedName: string): void {
      attributes.delete(qualifiedName);
    },
    remove(): void {
      element.isRemoved = true;
    },
  };
  return element;
}

const originalWindowDescriptor = Object.getOwnPropertyDescriptor(globalThis, "window");

function stubWindowLocation(href: string): void {
  const parsed = new URL(href);
  Object.defineProperty(globalThis, "window", {
    value: {
      location: {
        href: parsed.href,
        origin: parsed.origin,
      },
    },
    configurable: true,
    writable: true,
  });
}

afterEach(() => {
  if (originalWindowDescriptor === undefined) {
    Reflect.deleteProperty(globalThis, "window");
  } else {
    Object.defineProperty(globalThis, "window", originalWindowDescriptor);
  }
});

describe("sanitizeElementAttributes link rel policy", () => {
  it('sets rel="external" on same-origin non-SPA Worker endpoint links', () => {
    const nonSpaLinks = [
      `${SITE_ORIGIN}/rss.xml`,
      `${SITE_ORIGIN}/rss.xml?format=2#top`,
      "/rss.xml",
      "/api",
      "/api/",
      "/api/posts",
      `${SITE_ORIGIN}/api/comments/auth/login?return_to=%2Fabout`,
      "/.well-known",
      "/.well-known/acme-challenge/test-token",
      `${SITE_ORIGIN}/.well-known/acme-challenge/test-token`,
      "/assets",
      "/assets/index-abc123.js",
    ];

    for (const href of nonSpaLinks) {
      const anchor = createFakeElement("a", { href, rel: "nofollow" });
      sanitizeElementAttributes(anchor);
      expect(anchor.getAttribute("rel"), `href=${href}`).toBe("external");
    }
  });

  it('sets rel="noopener noreferrer" on cross-origin HTTP(S) links, including remote /rss.xml', () => {
    const externalLinks = [
      "https://example.com/rss.xml",
      "https://github.com/EAimTY/eaimty.com",
      "http://eaimty.com/rss.xml",
      "https://www.eaimty.com/rss.xml",
    ];

    for (const href of externalLinks) {
      const anchor = createFakeElement("a", { href, rel: "external" });
      sanitizeElementAttributes(anchor);
      expect(anchor.getAttribute("rel"), `href=${href}`).toBe("noopener noreferrer");
    }
  });

  it("removes rel on same-origin SPA links, non-reserved sibling prefixes, fragments, and mailto links", () => {
    const spaAndNonHttpLinks = [
      "/",
      "/about",
      "/2025",
      "/2025/hello-workers",
      `${SITE_ORIGIN}/2025/hello-workers`,
      "/api-docs",
      "/assets-guide",
      "/rss.xml/extra",
      "#comments",
      "mailto:test@eaimty.com",
    ];

    for (const href of spaAndNonHttpLinks) {
      const anchor = createFakeElement("a", { href, rel: "external" });
      sanitizeElementAttributes(anchor);
      expect(anchor.getAttribute("rel"), `href=${href}`).toBeNull();
    }
  });

  it("resolves relative links against window.location.href and preserves SITE_ORIGIN non-SPA links in dev", () => {
    stubWindowLocation(`${SITE_ORIGIN}/2025/post-53`);

    const parentRss = createFakeElement("a", { href: "../rss.xml" });
    sanitizeElementAttributes(parentRss);
    expect(parentRss.getAttribute("rel")).toBe("external");

    const siblingRss = createFakeElement("a", { href: "./rss.xml" });
    sanitizeElementAttributes(siblingRss);
    expect(siblingRss.getAttribute("rel")).toBeNull();

    stubWindowLocation("http://localhost:5173/2025/post-53");

    const devRelativeRss = createFakeElement("a", { href: "/rss.xml" });
    sanitizeElementAttributes(devRelativeRss);
    expect(devRelativeRss.getAttribute("rel")).toBe("external");

    const canonicalRssFromDev = createFakeElement("a", { href: `${SITE_ORIGIN}/rss.xml` });
    sanitizeElementAttributes(canonicalRssFromDev);
    expect(canonicalRssFromDev.getAttribute("rel")).toBe("external");
  });

  it("strips disallowed URI schemes and enforces class, img, and checkbox invariants", () => {
    const jsLink = createFakeElement("a", { href: "javascript:alert(1)", rel: "external" });
    sanitizeElementAttributes(jsLink);
    expect(jsLink.getAttribute("href")).toBeNull();
    expect(jsLink.getAttribute("rel")).toBeNull();

    const dataImg = createFakeElement("img", {
      src: "data:image/svg+xml,<svg/>",
      class: "text-red-500 hljs-keyword",
    });
    sanitizeElementAttributes(dataImg);
    expect(dataImg.getAttribute("src")).toBeNull();
    expect(dataImg.getAttribute("loading")).toBe("lazy");
    expect(dataImg.getAttribute("decoding")).toBe("async");
    expect(dataImg.getAttribute("referrerpolicy")).toBe("no-referrer");
    expect(dataImg.getAttribute("class")).toBe("hljs-keyword");

    const textInput = createFakeElement("input", { type: "text" });
    sanitizeElementAttributes(textInput);
    expect(textInput.isRemoved).toBe(true);
  });
});
