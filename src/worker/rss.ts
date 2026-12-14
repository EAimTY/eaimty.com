/**
 * RSS 2.0 XML feed renderer for blog posts.
 *
 * # Contracts
 * - `renderRssFeed(posts, site)` renders at most `RSS_MAX_ITEMS` (20) posts, assuming
 *   `posts` is already sorted newest-first.
 * - Uses a dedicated lightweight `Marked` instance with GFM enabled and no
 *   syntax highlighting to keep rendering sub-millisecond per post.
 * - Emits valid RSS 2.0 XML declaring `xmlns:atom="http://www.w3.org/2005/Atom"`
 *   and an `<atom:link rel="self" type="application/rss+xml"/>` self-reference.
 * - Omits `<lastBuildDate>` if and only if `posts` is empty; otherwise formats
 *   the newest post's `date` as RFC 2822 UTC at `00:00:00 GMT`.
 * - Every emitted URL (`<link>`, `<atom:link>`, `<guid isPermaLink="true">`)
 *   uses canonical HTTPS URLs built from `site.origin` with no trailing slash.
 *
 * # Escaping Invariants
 * - Illegal XML 1.0 control characters are stripped before escaping.
 * - Element character data escapes `&`, `<`, and `>`; attribute values also
 *   escape `"` and `'`.
 * - Post Markdown is rendered to HTML and XML-escaped inside `<description>`.
 */

import { Marked } from "marked";
import { canonicalUrl, postPath, RSS_MAX_ITEMS, RSS_PATH } from "../shared/index.ts";
import type { StoredPost } from "./github.ts";

export interface RssSiteConfig {
  readonly origin: string;
  readonly title: string;
  readonly description: string;
}

const rssMarkdown = new Marked({
  gfm: true,
  breaks: false,
});

function stripInvalidXmlChars(value: string): string {
  let result = "";
  let segmentStart = 0;

  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    const isInvalidControl =
      code <= 0x08 ||
      code === 0x0b ||
      code === 0x0c ||
      (code >= 0x0e && code <= 0x1f) ||
      code === 0xfffe ||
      code === 0xffff;

    if (isInvalidControl) {
      result += value.slice(segmentStart, index);
      segmentStart = index + 1;
    }
  }

  if (segmentStart === 0) {
    return value;
  }

  return result + value.slice(segmentStart);
}

function escapeXmlText(value: string): string {
  return stripInvalidXmlChars(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

function escapeXmlAttribute(value: string): string {
  return escapeXmlText(value).replaceAll('"', "&quot;").replaceAll("'", "&apos;");
}

function formatRfc2822UtcDate(calendarDate: string): string {
  return new Date(`${calendarDate}T00:00:00Z`).toUTCString();
}

function renderPostHtml(markdown: string): string {
  return rssMarkdown.parse(markdown, { async: false }).trim();
}

function renderRssItem(post: StoredPost, siteOrigin: string): string {
  const itemUrl = canonicalUrl(siteOrigin, postPath(post.year, post.slug));
  const escapedTitle = escapeXmlText(post.title);
  const escapedUrl = escapeXmlText(itemUrl);
  const pubDate = formatRfc2822UtcDate(post.date);
  const escapedDescription = escapeXmlText(renderPostHtml(post.body));

  return [
    "    <item>",
    `      <title>${escapedTitle}</title>`,
    `      <link>${escapedUrl}</link>`,
    `      <guid isPermaLink="true">${escapedUrl}</guid>`,
    `      <pubDate>${pubDate}</pubDate>`,
    `      <description>${escapedDescription}</description>`,
    "    </item>",
  ].join("\n");
}

export function renderRssFeed(
  posts: readonly StoredPost[],
  site: Pick<RssSiteConfig, "origin" | "title" | "description">,
): string {
  const feedPosts = posts.slice(0, RSS_MAX_ITEMS);
  const selfFeedUrl = canonicalUrl(site.origin, RSS_PATH);

  const channelLines: string[] = [
    `    <title>${escapeXmlText(site.title)}</title>`,
    `    <link>${escapeXmlText(site.origin)}</link>`,
    `    <description>${escapeXmlText(site.description)}</description>`,
    `    <atom:link href="${escapeXmlAttribute(selfFeedUrl)}" rel="self" type="application/rss+xml"/>`,
  ];

  const newestPost = feedPosts[0];
  if (newestPost !== undefined) {
    channelLines.push(
      `    <lastBuildDate>${formatRfc2822UtcDate(newestPost.date)}</lastBuildDate>`,
    );
  }

  for (const post of feedPosts) {
    channelLines.push(renderRssItem(post, site.origin));
  }

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">',
    "  <channel>",
    ...channelLines,
    "  </channel>",
    "</rss>",
  ].join("\n");
}
