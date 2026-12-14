/**
 * HTML shell metadata extraction, route metadata builders, and streaming `HTMLRewriter` injection for SPA document responses.
 *
 * # Contracts
 * - `extractMarkdownDescription` strips Markdown/HTML syntax (comments including `<!--more-->`, fenced code blocks, images, links, headings, blockquotes, lists, emphasis, and raw HTML tags), collapses whitespace, truncates cleanly within `maxLength` characters (default 160) without splitting surrogate pairs, and falls back to `fallbackDescription` when empty.
 * - `buildHomeMeta`, `buildYearMeta`, `buildPostMeta`, `buildPageMeta`, and `buildNotFoundMeta` construct deterministic metadata for all 5 document route shapes using canonical URLs built from the resolved `HtmlSiteConfig` without trailing slashes.
 * - `renderHtmlShell` fetches `/index.html` from the Cloudflare `ASSETS` binding (requiring `assets.htmlHandling: "none"` in `cloudflare.config.ts` so `/index.html` returns `200 OK` directly rather than a `307` redirect to `/`), fails fast on any non-200 status, rewrites `<html lang>`, `<title>`, `<meta name="description">`, RSS `<link rel="alternate">`, OpenGraph tags (including `og:site_name` consumed synchronously by the SPA), and optional canonical `<link>` via native Cloudflare Workers `HTMLRewriter`, and returns real HTTP `200` or `404` status.
 *
 * # Caching & Escaping Invariants
 * - `200` HTML shell responses emit `Content-Type: text/html; charset=utf-8` and `Cache-Control: no-cache`.
 * - `404` HTML shell responses omit `og:url` and `<link rel="canonical">` and emit `Cache-Control: no-store`.
 * - All injected metadata values are HTML-escaped; untrusted titles, post excerpts, or URLs can never break out of element or attribute contexts.
 */

import {
  canonicalUrl,
  type PageDetail,
  type PostDetail,
  pagePath,
  postPath,
  RSS_PATH,
  yearPath,
} from "../shared/index.ts";
import type { RssSiteConfig } from "./rss.ts";

export interface HtmlSiteConfig extends RssSiteConfig {
  readonly lang: string;
}

const DEFAULT_DESCRIPTION_MAX_LENGTH = 160;
const WORD_BOUNDARY_THRESHOLD_RATIO = 0.6;

const HTML_COMMENT_PATTERN = /<!--[\s\S]*?-->/g;
const BACKTICK_FENCE_PATTERN = /```[\s\S]*?(?:```|$)/g;
const TILDE_FENCE_PATTERN = /~~~[\s\S]*?(?:~~~|$)/g;
const INLINE_IMAGE_PATTERN = /!\[[^\]]*\]\([^)\n]*\)/g;
const REFERENCE_IMAGE_PATTERN = /!\[[^\]]*\]\[[^\]]*\]/g;
const INLINE_LINK_PATTERN = /\[([^\]]+)\]\([^)\n]*\)/g;
const REFERENCE_LINK_PATTERN = /\[([^\]]+)\]\[[^\]]*\]/g;
const REFERENCE_DEFINITION_PATTERN = /^\s*\[[^\]]+\]:\s+\S+.*$/gm;
const INLINE_CODE_PATTERN = /`+([^`\n]+)`+/g;
const RAW_HTML_TAG_PATTERN = /<[^>]+>/g;
const HORIZONTAL_RULE_PATTERN = /^\s*(?:[-*_]\s*){3,}$/gm;
const BLOCKQUOTE_PREFIX_PATTERN = /^\s{0,3}(?:>\s?)+/gm;
const HEADING_PREFIX_PATTERN = /^\s{0,3}#{1,6}\s+/gm;
const UNORDERED_LIST_PREFIX_PATTERN = /^\s*[-*+]\s+/gm;
const ORDERED_LIST_PREFIX_PATTERN = /^\s*\d+\.\s+/gm;
const TABLE_DELIMITER_PATTERN = /^\s*\|?(?:\s*:?-+:?\s*\|)+\s*:?-+:?\s*\|?\s*$/gm;
const STRONG_OR_STRIKE_PATTERN = /(\*\*|__|~~)([\s\S]*?)\1/g;
const EMPHASIS_PATTERN =
  /(^|[^\p{L}\p{N}_])([*_])([^\s*_](?:[^*_\n]*[^\s*_])?)\2(?=[^\p{L}\p{N}_]|$)/gu;
const COLLAPSE_WHITESPACE_PATTERN = /\s+/g;

export interface HtmlDocumentMeta {
  readonly title: string;
  readonly description: string;
  readonly canonicalUrl: string | null;
  readonly ogType: "website" | "article";
  readonly status: 200 | 404;
}

function escapeHtmlText(value: string): string {
  return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}

function escapeHtmlAttribute(value: string): string {
  return escapeHtmlText(value).replaceAll('"', "&quot;").replaceAll("'", "&#39;");
}

function cancelResponseBody(response: Response): void {
  if (response.body !== null) {
    void response.body.cancel().catch(() => undefined);
  }
}

function sliceWithoutTrailingHighSurrogate(value: string, endIndex: number): string {
  let safeEnd = Math.min(value.length, Math.max(0, endIndex));
  if (safeEnd > 0) {
    const lastCodeUnit = value.charCodeAt(safeEnd - 1);
    if (lastCodeUnit >= 0xd800 && lastCodeUnit <= 0xdbff) {
      safeEnd -= 1;
    }
  }
  return value.slice(0, safeEnd);
}

function truncateCleanly(value: string, maxLength: number): string {
  if (value.length <= maxLength) {
    return value;
  }
  if (maxLength === 1) {
    return sliceWithoutTrailingHighSurrogate(value, 1);
  }

  const budget = maxLength - 1;
  const rawSlice = sliceWithoutTrailingHighSurrogate(value, budget);
  const lastSpaceIndex = rawSlice.lastIndexOf(" ");
  const minimumWordBoundary = Math.floor(budget * WORD_BOUNDARY_THRESHOLD_RATIO);

  const trimmed =
    lastSpaceIndex >= minimumWordBoundary
      ? rawSlice.slice(0, lastSpaceIndex).trimEnd()
      : rawSlice.trimEnd();

  return `${trimmed}…`;
}

export function extractMarkdownDescription(
  markdown: string,
  fallbackDescription: string,
  maxLength: number = DEFAULT_DESCRIPTION_MAX_LENGTH,
): string {
  let text = markdown
    .replace(HTML_COMMENT_PATTERN, " ")
    .replace(BACKTICK_FENCE_PATTERN, " ")
    .replace(TILDE_FENCE_PATTERN, " ")
    .replace(INLINE_IMAGE_PATTERN, " ")
    .replace(REFERENCE_IMAGE_PATTERN, " ")
    .replace(REFERENCE_DEFINITION_PATTERN, " ")
    .replace(INLINE_LINK_PATTERN, "$1")
    .replace(REFERENCE_LINK_PATTERN, "$1")
    .replace(INLINE_CODE_PATTERN, "$1")
    .replace(RAW_HTML_TAG_PATTERN, " ")
    .replace(HORIZONTAL_RULE_PATTERN, " ")
    .replace(TABLE_DELIMITER_PATTERN, " ")
    .replace(BLOCKQUOTE_PREFIX_PATTERN, "")
    .replace(HEADING_PREFIX_PATTERN, "")
    .replace(UNORDERED_LIST_PREFIX_PATTERN, "")
    .replace(ORDERED_LIST_PREFIX_PATTERN, "")
    .replaceAll("|", " ");

  for (let pass = 0; pass < 2; pass += 1) {
    text = text.replace(STRONG_OR_STRIKE_PATTERN, "$2").replace(EMPHASIS_PATTERN, "$1$3");
  }

  const collapsed = text.replace(COLLAPSE_WHITESPACE_PATTERN, " ").trim();
  if (collapsed.length === 0) {
    return fallbackDescription;
  }

  return truncateCleanly(collapsed, maxLength);
}

export function buildHomeMeta(
  site: Pick<HtmlSiteConfig, "origin" | "title" | "description">,
): HtmlDocumentMeta {
  return {
    title: site.title,
    description: site.description,
    canonicalUrl: site.origin,
    ogType: "website",
    status: 200,
  };
}

export function buildYearMeta(
  year: string,
  site: Pick<HtmlSiteConfig, "origin" | "title">,
): HtmlDocumentMeta {
  return {
    title: `Posts in ${year} - ${site.title}`,
    description: `Posts published in ${year} on ${site.title}`,
    canonicalUrl: canonicalUrl(site.origin, yearPath(year)),
    ogType: "website",
    status: 200,
  };
}

export function buildPostMeta(
  post: Pick<PostDetail, "title" | "year" | "slug" | "body">,
  site: Pick<HtmlSiteConfig, "origin" | "title" | "description">,
): HtmlDocumentMeta {
  return {
    title: `${post.title} - ${site.title}`,
    description: extractMarkdownDescription(post.body, site.description),
    canonicalUrl: canonicalUrl(site.origin, postPath(post.year, post.slug)),
    ogType: "article",
    status: 200,
  };
}

export function buildPageMeta(
  page: Pick<PageDetail, "title" | "slug" | "body">,
  site: Pick<HtmlSiteConfig, "origin" | "title" | "description">,
): HtmlDocumentMeta {
  return {
    title: `${page.title} - ${site.title}`,
    description: extractMarkdownDescription(page.body, site.description),
    canonicalUrl: canonicalUrl(site.origin, pagePath(page.slug)),
    ogType: "website",
    status: 200,
  };
}

export function buildNotFoundMeta(
  site: Pick<HtmlSiteConfig, "title" | "description">,
): HtmlDocumentMeta {
  return {
    title: `Not Found - ${site.title}`,
    description: site.description,
    canonicalUrl: null,
    ogType: "website",
    status: 404,
  };
}

function buildHeadInjectionHtml(meta: HtmlDocumentMeta, siteTitle: string): string {
  const escapedSiteTitle = escapeHtmlAttribute(siteTitle);
  const tags: string[] = [
    `<link rel="alternate" type="application/rss+xml" title="${escapedSiteTitle}" href="${RSS_PATH}" />`,
    `<meta property="og:site_name" content="${escapedSiteTitle}" />`,
    `<meta property="og:type" content="${escapeHtmlAttribute(meta.ogType)}" />`,
    `<meta property="og:title" content="${escapeHtmlAttribute(meta.title)}" />`,
    `<meta property="og:description" content="${escapeHtmlAttribute(meta.description)}" />`,
  ];

  if (meta.canonicalUrl !== null) {
    const escapedCanonicalUrl = escapeHtmlAttribute(meta.canonicalUrl);
    tags.push(`<meta property="og:url" content="${escapedCanonicalUrl}" />`);
    tags.push(`<link rel="canonical" href="${escapedCanonicalUrl}" />`);
  }

  return `\n    ${tags.join("\n    ")}\n  `;
}

export async function renderHtmlShell(
  assets: Fetcher,
  site: HtmlSiteConfig,
  meta: HtmlDocumentMeta,
): Promise<Response> {
  const assetResponse = await assets.fetch(new Request(`${site.origin}/index.html`));
  if (assetResponse.status !== 200) {
    cancelResponseBody(assetResponse);
    throw new Error(`Failed to fetch HTML shell asset /index.html (HTTP ${assetResponse.status})`);
  }

  const headTagsHtml = buildHeadInjectionHtml(meta, site.title);
  const headers = new Headers({
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": meta.status === 404 ? "no-store" : "no-cache",
  });

  const transformed = new HTMLRewriter()
    .on("html", {
      element(element) {
        element.setAttribute("lang", site.lang);
      },
    })
    .on("title", {
      element(element) {
        element.setInnerContent(meta.title);
      },
    })
    .on('meta[name="description"]', {
      element(element) {
        element.setAttribute("content", meta.description);
      },
    })
    .on("head", {
      element(element) {
        element.append(headTagsHtml, { html: true });
      },
    })
    .transform(assetResponse);

  return new Response(transformed.body, {
    status: meta.status,
    headers,
  });
}
