/**
 * Synchronous client-side Markdown renderer with selective highlight.js syntax
 * highlighting and strict DOMPurify HTML sanitization.
 *
 * # Rendering Contract
 * - Uses a dedicated `Marked` instance with GitHub Flavored Markdown enabled.
 * - Article and standalone page bodies render with `isComment: false`
 *   (`breaks: false`); comment bodies render with `isComment: true`
 *   (`breaks: true`).
 * - Fenced code blocks are highlighted synchronously via a dedicated
 *   `highlight.js/lib/core` instance registering only explicitly imported ESM
 *   language grammars (zero WASM). Unknown or invalid fence languages fall back
 *   to HTML-escaped plain text inside `<pre><code class="hljs">...</code></pre>`
 *   without throwing.
 *
 * # Sanitization Allowlist
 * - Tags: `a`, `blockquote`, `br`, `code`, `del`, `em`, `h1`-`h6`, `hr`, `img`,
 *   `input`, `li`, `ol`, `p`, `pre`, `span`, `strong`, `sub`, `sup`, `table`,
 *   `tbody`, `td`, `th`, `thead`, `tr`, `ul`.
 * - Attributes: `href`, `title`, `src`, `alt`, `width`, `height`, `class`,
 *   `loading`, `decoding`, `referrerpolicy`, `rel`, `align`, `colspan`,
 *   `rowspan`, `checked`, `disabled`, `type`.
 * - Explicitly forbids `style`, `target`, inline event handlers, `data-*` and
 *   `aria-*` attributes, non-HTML namespaces, and `<script>`, `<iframe>`,
 *   `<svg>`, `<math>`, `<form>`, `<object>`, `<embed>`, `<style>`.
 * - `ALLOWED_URI_REGEXP` permits only `https://`, `http://`, `mailto:`,
 *   root-relative `/` (excluding protocol-relative `//` and `/\`), relative
 *   `./` and `../`, and `#` fragment URLs. The `afterSanitizeAttributes` hook
 *   re-validates both `href` and `src` against the same pattern so DOMPurify's
 *   built-in `img` data-URI allowlist cannot pass `data:` URLs through.
 *
 * # Security & Attribute Invariants (`afterSanitizeAttributes` hook)
 * - Class filtering: on every surviving element, `class` tokens are filtered to
 *   retain only `hljs`, `hljs-built_in`, `hljs-[a-z0-9-]+`, or
 *   `language-[a-z0-9-]+`. Empty `class` attributes are removed, blocking
 *   arbitrary Tailwind or custom CSS class injection from untrusted Markdown.
 * - Link `rel` policy: on every `<a>`, if `href` resolves to an `http:` or
 *   `https:` URL whose origin differs from `window.location.origin` (or a
 *   synthetic `.invalid` origin when running outside a browser),
 *   `rel="noopener noreferrer"` is set unconditionally; if `href` resolves to a
 *   same-origin non-SPA Worker endpoint (`RSS_PATH` or a path whose first
 *   segment belongs to `RESERVED_PAGE_SLUGS`, i.e., `/rss.xml`, `/api`,
 *   `/api/*`, `/.well-known`, `/.well-known/*`, `/assets`, `/assets/*`),
 *   `rel="external"` is set unconditionally so `@solidjs/router` v2 bypasses
 *   SPA interception and lets the browser navigate directly to the Worker; on
 *   all other `<a>` elements, `rel` is removed.
 * - Image attribute invariants: on every `<img>`, `loading="lazy"`,
 *   `decoding="async"`, and `referrerpolicy="no-referrer"` are set
 *   unconditionally.
 * - Task list checkboxes: any `<input>` element whose lowercased `type` is not
 *   `"checkbox"` is removed from the DOM; surviving checkboxes are locked to
 *   `type="checkbox"` and `disabled=""` with all non-checkbox attributes
 *   stripped (preserving only `checked=""` when present).
 */

import DOMPurify, { type Config } from "dompurify";
import type { HLJSApi } from "highlight.js";
import hljs from "highlight.js/lib/core";
import bash from "highlight.js/lib/languages/bash";
import c from "highlight.js/lib/languages/c";
import cpp from "highlight.js/lib/languages/cpp";
import css from "highlight.js/lib/languages/css";
import diff from "highlight.js/lib/languages/diff";
import dockerfile from "highlight.js/lib/languages/dockerfile";
import go from "highlight.js/lib/languages/go";
import ini from "highlight.js/lib/languages/ini";
import javascript from "highlight.js/lib/languages/javascript";
import json from "highlight.js/lib/languages/json";
import markdown from "highlight.js/lib/languages/markdown";
import nginx from "highlight.js/lib/languages/nginx";
import php from "highlight.js/lib/languages/php";
import plaintext from "highlight.js/lib/languages/plaintext";
import python from "highlight.js/lib/languages/python";
import rust from "highlight.js/lib/languages/rust";
import sql from "highlight.js/lib/languages/sql";
import typescript from "highlight.js/lib/languages/typescript";
import xml from "highlight.js/lib/languages/xml";
import yaml from "highlight.js/lib/languages/yaml";
import { Marked } from "marked";
import { RESERVED_PAGE_SLUGS, RSS_PATH } from "../shared/site.ts";

const FALLBACK_NON_BROWSER_ORIGIN = "https://blog.invalid";

export interface RenderMarkdownOptions {
  readonly isComment: boolean;
}

export interface SanitizableElement {
  readonly tagName: string;
  getAttribute(qualifiedName: string): string | null;
  hasAttribute(qualifiedName: string): boolean;
  getAttributeNames(): string[];
  setAttribute(qualifiedName: string, value: string): void;
  removeAttribute(qualifiedName: string): void;
  remove(): void;
}

const ALLOWED_URI_REGEXP = /^(?:https?:\/\/|mailto:|\/(?![/\\])|\.\.?\/|#)/i;

const ALLOWED_CLASS_TOKEN_PATTERN = /^(?:hljs(?:-(?:built_in|[a-z0-9-]+))?|language-[a-z0-9-]+)$/;

const SAFE_LANGUAGE_CLASS_PATTERN = /^[a-z0-9-]+$/;

const SANITIZE_CONFIG: Config = {
  ALLOWED_TAGS: [
    "a",
    "blockquote",
    "br",
    "code",
    "del",
    "em",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "hr",
    "img",
    "input",
    "li",
    "ol",
    "p",
    "pre",
    "span",
    "strong",
    "sub",
    "sup",
    "table",
    "tbody",
    "td",
    "th",
    "thead",
    "tr",
    "ul",
  ],
  ALLOWED_ATTR: [
    "href",
    "title",
    "src",
    "alt",
    "width",
    "height",
    "class",
    "loading",
    "decoding",
    "referrerpolicy",
    "rel",
    "align",
    "colspan",
    "rowspan",
    "checked",
    "disabled",
    "type",
  ],
  ADD_URI_SAFE_ATTR: [
    "width",
    "height",
    "loading",
    "decoding",
    "referrerpolicy",
    "rel",
    "align",
    "colspan",
    "rowspan",
    "checked",
    "disabled",
    "type",
  ],
  ALLOWED_NAMESPACES: ["http://www.w3.org/1999/xhtml"],
  ALLOWED_URI_REGEXP,
  ALLOW_ARIA_ATTR: false,
  ALLOW_DATA_ATTR: false,
  ALLOW_UNKNOWN_PROTOCOLS: false,
  FORBID_TAGS: ["script", "iframe", "svg", "math", "form", "object", "embed", "style"],
  FORBID_ATTR: ["style", "target"],
  SANITIZE_DOM: true,
};

function createHighlighter(): HLJSApi {
  const instance = hljs.newInstance();

  instance.registerLanguage("nginx", nginx);
  instance.registerAliases(["conf"], { languageName: "nginx" });

  instance.registerLanguage("xml", xml);
  instance.registerLanguage("json", json);
  instance.registerLanguage("php", php);
  instance.registerLanguage("rust", rust);

  instance.registerLanguage("bash", bash);
  instance.registerAliases(["shell"], { languageName: "bash" });

  instance.registerLanguage("sql", sql);
  instance.registerLanguage("ini", ini);
  instance.registerLanguage("javascript", javascript);
  instance.registerLanguage("typescript", typescript);
  instance.registerLanguage("css", css);
  instance.registerLanguage("yaml", yaml);
  instance.registerLanguage("markdown", markdown);
  instance.registerLanguage("diff", diff);
  instance.registerLanguage("c", c);
  instance.registerLanguage("cpp", cpp);
  instance.registerLanguage("python", python);
  instance.registerLanguage("go", go);
  instance.registerLanguage("dockerfile", dockerfile);
  instance.registerLanguage("plaintext", plaintext);

  return instance;
}

const highlighter = createHighlighter();

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function toSafeLanguageClass(languageToken: string): string {
  const normalized = languageToken.replaceAll("+", "p").replace(/[^a-z0-9-]/g, "");
  return SAFE_LANGUAGE_CLASS_PATTERN.test(normalized) ? normalized : "";
}

export function highlightCodeBlock(code: string, rawLanguage: string): string {
  const languageToken = rawLanguage.trim().split(/\s+/)[0]?.toLowerCase() ?? "";

  if (languageToken.length > 0 && highlighter.getLanguage(languageToken) !== undefined) {
    try {
      const highlighted = highlighter.highlight(code, {
        language: languageToken,
        ignoreIllegals: true,
      }).value;
      const safeLanguage = toSafeLanguageClass(languageToken);
      const className = safeLanguage.length > 0 ? `hljs language-${safeLanguage}` : "hljs";
      return `<pre><code class="${className}">${highlighted}</code></pre>\n`;
    } catch {
      // Fall through to plain escaped code output on unexpected grammar failure.
    }
  }

  return `<pre><code class="hljs">${escapeHtml(code)}</code></pre>\n`;
}

function createMarkdownParser(): Marked {
  const parser = new Marked({
    gfm: true,
    breaks: false,
    async: false,
  });

  parser.use({
    renderer: {
      code({ text, lang }) {
        return highlightCodeBlock(text, lang ?? "");
      },
    },
  });

  return parser;
}

const markdownParser = createMarkdownParser();

function compactUriValue(value: string): string {
  let compacted = "";
  for (const character of value) {
    const codePoint = character.codePointAt(0);
    if (codePoint === undefined || codePoint <= 0x20 || codePoint === 0x7f) {
      continue;
    }
    if (!/\s/.test(character)) {
      compacted += character;
    }
  }
  return compacted;
}

function stripDisallowedUriAttribute(
  node: SanitizableElement,
  attributeName: "href" | "src",
): void {
  const rawValue = node.getAttribute(attributeName);
  if (rawValue === null) {
    return;
  }
  if (!ALLOWED_URI_REGEXP.test(compactUriValue(rawValue))) {
    node.removeAttribute(attributeName);
  }
}

function resolveCurrentOrigin(): string {
  if (
    typeof window !== "undefined" &&
    window.location.origin.length > 0 &&
    window.location.origin !== "null"
  ) {
    return window.location.origin;
  }
  return FALLBACK_NON_BROWSER_ORIGIN;
}

function resolveCurrentBaseUrl(currentOrigin: string): string {
  if (
    typeof window !== "undefined" &&
    window.location.href.length > 0 &&
    window.location.origin === currentOrigin
  ) {
    return window.location.href;
  }
  return `${currentOrigin}/`;
}

function isNonSpaSameOriginPathname(pathname: string): boolean {
  if (pathname === RSS_PATH) {
    return true;
  }
  const firstSegment = pathname.slice(1).split("/", 1)[0];
  if (firstSegment === undefined || firstSegment.length === 0) {
    return false;
  }
  if (`/${firstSegment}` === RSS_PATH) {
    return false;
  }
  return RESERVED_PAGE_SLUGS.has(firstSegment);
}

function resolveAnchorRel(href: string): "noopener noreferrer" | "external" | null {
  const currentOrigin = resolveCurrentOrigin();
  const baseUrl = resolveCurrentBaseUrl(currentOrigin);
  try {
    const parsedUrl = new URL(href, baseUrl);
    const isHttpProtocol = parsedUrl.protocol === "http:" || parsedUrl.protocol === "https:";
    if (!isHttpProtocol) {
      return null;
    }
    const isExternalOrigin = parsedUrl.origin !== currentOrigin;
    if (isExternalOrigin) {
      return "noopener noreferrer";
    }
    if (isNonSpaSameOriginPathname(parsedUrl.pathname)) {
      return "external";
    }
    return null;
  } catch {
    return null;
  }
}

function filterAllowedClassTokens(node: SanitizableElement): void {
  const rawClass = node.getAttribute("class");
  if (rawClass === null) {
    return;
  }

  const allowedTokens = rawClass
    .trim()
    .split(/\s+/)
    .filter((token) => ALLOWED_CLASS_TOKEN_PATTERN.test(token));

  if (allowedTokens.length === 0) {
    node.removeAttribute("class");
  } else {
    node.setAttribute("class", allowedTokens.join(" "));
  }
}

export function sanitizeElementAttributes(node: SanitizableElement): void {
  const tagName = node.tagName.toLowerCase();

  if (tagName === "input") {
    const inputType = node.getAttribute("type")?.trim().toLowerCase();
    if (inputType !== "checkbox") {
      node.remove();
      return;
    }

    const isChecked = node.hasAttribute("checked");
    for (const attributeName of node.getAttributeNames()) {
      node.removeAttribute(attributeName);
    }
    node.setAttribute("type", "checkbox");
    node.setAttribute("disabled", "");
    if (isChecked) {
      node.setAttribute("checked", "");
    }
    return;
  }

  stripDisallowedUriAttribute(node, "href");
  stripDisallowedUriAttribute(node, "src");

  if (tagName === "img") {
    node.setAttribute("loading", "lazy");
    node.setAttribute("decoding", "async");
    node.setAttribute("referrerpolicy", "no-referrer");
  }

  if (tagName === "a") {
    const href = node.getAttribute("href");
    const resolvedRel = href === null ? null : resolveAnchorRel(href);
    if (resolvedRel !== null) {
      node.setAttribute("rel", resolvedRel);
    } else {
      node.removeAttribute("rel");
    }
  }

  filterAllowedClassTokens(node);
}

let isSanitizerHookRegistered = false;

function ensureSanitizerHookRegistered(): void {
  if (isSanitizerHookRegistered) {
    return;
  }
  DOMPurify.addHook("afterSanitizeAttributes", sanitizeElementAttributes);
  isSanitizerHookRegistered = true;
}

export function renderMarkdownToSafeHtml(
  markdownSource: string,
  options: RenderMarkdownOptions,
): string {
  ensureSanitizerHookRegistered();
  const rawHtml = markdownParser.parse(markdownSource, {
    async: false,
    breaks: options.isComment,
  });
  return DOMPurify.sanitize(rawHtml, SANITIZE_CONFIG);
}
