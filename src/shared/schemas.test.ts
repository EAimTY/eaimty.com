/**
 * Unit tests for shared site route helpers/predicates and strict external-boundary Valibot schemas.
 *
 * # Coverage
 * - Canonical site constants, URL/path builders, and zero-dependency route parameter predicates in `site.ts`.
 * - Gregorian calendar date, HTTP(S) URL syntax/scheme guard, and ISO-8601 UTC timestamp validators.
 * - Strict frontmatter schemas (`LegacyCommentUserSchema`, `LegacyCommentSchema`, `PostFrontmatterSchema`, `PageFrontmatterSchema`) and `CreateCommentRequestSchema`.
 */

import * as valibot from "valibot";
import { describe, expect, it } from "vitest";
import {
  CalendarDateSchema,
  CreateCommentRequestSchema,
  canonicalUrl,
  HttpsUrlSchema,
  HttpUrlSchema,
  IsoUtcTimestampSchema,
  isValidPageSlug,
  isValidSlug,
  isValidYear,
  LegacyCommentSchema,
  LegacyCommentUserSchema,
  PageFrontmatterSchema,
  PostFrontmatterSchema,
  pagePath,
  parsePositiveInteger,
  postPath,
  RESERVED_PAGE_SLUGS,
  RSS_MAX_ITEMS,
  RSS_PATH,
  SITE_DESCRIPTION,
  SITE_ORIGIN,
  SITE_TITLE,
  yearPath,
} from "./index.ts";

describe("site constants and canonical path helpers", () => {
  it("exposes expected site constants and reserved page slugs", () => {
    expect(SITE_TITLE).toBe("EAimTY's Blog");
    expect(SITE_ORIGIN).toBe("https://eaimty.com");
    expect(SITE_DESCRIPTION).toBe("EAimTY's Blog");
    expect(RSS_PATH).toBe("/rss.xml");
    expect(RSS_MAX_ITEMS).toBe(20);
    expect([...RESERVED_PAGE_SLUGS]).toEqual(["api", "assets", "rss.xml", ".well-known"]);
  });

  it("builds canonical paths and URLs without trailing slashes except root", () => {
    expect(postPath("2024", "hello-world")).toBe("/2024/hello-world");
    expect(yearPath("2024")).toBe("/2024");
    expect(pagePath("about")).toBe("/about");

    expect(canonicalUrl("/")).toBe("https://eaimty.com/");
    expect(canonicalUrl("")).toBe("https://eaimty.com/");
    expect(canonicalUrl("///")).toBe("https://eaimty.com/");
    expect(canonicalUrl("/2024/hello-world")).toBe("https://eaimty.com/2024/hello-world");
    expect(canonicalUrl("/2024/hello-world/")).toBe("https://eaimty.com/2024/hello-world");
    expect(canonicalUrl("about/")).toBe("https://eaimty.com/about");
    expect(canonicalUrl(RSS_PATH)).toBe("https://eaimty.com/rss.xml");
  });
});

describe("route parameter predicates", () => {
  it("validates 4-digit years strictly with isValidYear", () => {
    expect(isValidYear("2024")).toBe(true);
    expect(isValidYear("2015")).toBe(true);
    expect(isValidYear("0000")).toBe(true);

    const invalidYears = ["", "24", "20245", "abcd", "2024 ", " 2024", "-202"];
    for (const yearValue of invalidYears) {
      expect(isValidYear(yearValue), yearValue).toBe(false);
    }
  });

  it("validates lowercase kebab-case slugs with isValidSlug", () => {
    expect(isValidSlug("hello-world")).toBe(true);
    expect(isValidSlug("post-123")).toBe(true);
    expect(isValidSlug("2024")).toBe(true);
    expect(isValidSlug("a")).toBe(true);

    const invalidSlugs = ["", "Hello", "hello_world", "a/b", "-lead", "trail-", "double--dash"];
    for (const slugValue of invalidSlugs) {
      expect(isValidSlug(slugValue), slugValue).toBe(false);
    }
  });

  it("rejects 4-digit years, reserved slugs, uppercase, and slashes in isValidPageSlug", () => {
    expect(isValidPageSlug("about")).toBe(true);
    expect(isValidPageSlug("friends")).toBe(true);
    expect(isValidPageSlug("2024-recap")).toBe(true);
    expect(isValidPageSlug("api-notes")).toBe(true);

    const invalidPageSlugs = [
      "2024",
      "0000",
      "api",
      "assets",
      "rss.xml",
      ".well-known",
      "About",
      "about/me",
      "-about",
    ];
    for (const pageSlug of invalidPageSlugs) {
      expect(isValidPageSlug(pageSlug), pageSlug).toBe(false);
    }
  });

  it("parses positive safe integers strictly with parsePositiveInteger", () => {
    expect(parsePositiveInteger("1")).toBe(1);
    expect(parsePositiveInteger("42")).toBe(42);
    expect(parsePositiveInteger(String(Number.MAX_SAFE_INTEGER))).toBe(Number.MAX_SAFE_INTEGER);

    const invalidIntegers = [
      "",
      "0",
      "01",
      "-1",
      "1.5",
      "1e2",
      " 1",
      "1 ",
      "abc",
      "9007199254740992",
      "999999999999999999999",
    ];
    for (const rawValue of invalidIntegers) {
      expect(parsePositiveInteger(rawValue), rawValue).toBeNull();
    }
  });
});

describe("CalendarDateSchema", () => {
  it("accepts real Gregorian calendar dates including leap days", () => {
    const validDates = [
      "2015-12-31",
      "2024-02-29",
      "2000-02-29",
      "2025-02-28",
      "2025-04-30",
      "2025-01-31",
    ];
    for (const dateValue of validDates) {
      expect(valibot.safeParse(CalendarDateSchema, dateValue).success).toBe(true);
    }
  });

  it("rejects impossible calendar dates and malformed strings", () => {
    const invalidDates = [
      "2025-02-29",
      "1900-02-29",
      "2025-04-31",
      "2025-13-01",
      "2025-00-10",
      "2025-01-00",
      "2025-1-01",
      "2025-01-1",
      "2025-01-01T00:00:00Z",
      "",
    ];
    for (const dateValue of invalidDates) {
      expect(valibot.safeParse(CalendarDateSchema, dateValue).success).toBe(false);
    }
  });
});

describe("HttpsUrlSchema and HttpUrlSchema", () => {
  it("accepts valid HTTPS URLs including ports, IPv4, IPv6, IDN hosts, queries, and path segments", () => {
    const validHttpsUrls = [
      "https://eaimty.com",
      "https://eaimty.com?page=1",
      "https://eaimty.com#top",
      "https://eaimty.com/2024/hello?page=1#comments",
      "https://secure.gravatar.com/avatar/0b7a4c2253965e346881bf944d17781f?d=retro",
      "https://bestCherish.com:8443/path",
      "https://127.0.0.1:8080/health",
      "https://[::1]:8443/check",
      "https://[2001:db8::1]/profile",
      "https://\u53f6\u5f00.cn",
      "https://github.com/@octocat",
    ];
    for (const url of validHttpsUrls) {
      expect(valibot.safeParse(HttpsUrlSchema, url).success, url).toBe(true);
      expect(valibot.safeParse(HttpUrlSchema, url).success, url).toBe(true);
    }
  });

  it("permits http:// only in HttpUrlSchema and rejects it in HttpsUrlSchema", () => {
    const legacyHttpUrls = ["http://typecho.org", "http://1314.li/", "http://www.example.com:8080"];
    for (const url of legacyHttpUrls) {
      expect(valibot.safeParse(HttpsUrlSchema, url).success, url).toBe(false);
      expect(valibot.safeParse(HttpUrlSchema, url).success, url).toBe(true);
    }
  });

  it("rejects dangerous schemes, empty hosts, authority spoofing, HTML breakout chars, whitespace, and control chars", () => {
    const invalidUrls = [
      "",
      "javascript:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "vbscript:msgbox(1)",
      "ftp://example.com/file",
      "mailto:user@example.com",
      "/relative/path",
      "//protocol-relative.example.com",
      "https://",
      "http://",
      "https:///missing-host",
      "https://?query-without-host",
      "https://#hash-without-host",
      "https://user:pass@example.com",
      "https://example.com\\evil",
      'https://example.com/"onclick="alert(1)',
      "https://example.com/'onclick='alert(1)",
      "https://example.com/<script>",
      "https://example.com/a>b",
      "https://example.com/has space",
      "https://example.com/\ttab",
      "https://example.com/\nnewline",
      "https://example.com/\u00a0nbsp",
      "https://example.com/\u0000null",
      "https://example.com/\u001funit-sep",
      "https://example.com/\u007fdel",
      "https://example.com/\u0085nel",
    ];
    for (const url of invalidUrls) {
      expect(valibot.safeParse(HttpsUrlSchema, url).success, url).toBe(false);
      expect(valibot.safeParse(HttpUrlSchema, url).success, url).toBe(false);
    }
  });
});

describe("IsoUtcTimestampSchema", () => {
  it("accepts strict UTC timestamps with or without millisecond precision", () => {
    const validTimestamps = [
      "2015-12-30T15:00:00Z",
      "2024-02-29T23:59:59Z",
      "2024-02-29T00:00:00.000Z",
      "2025-06-15T12:34:56.789Z",
    ];
    for (const timestamp of validTimestamps) {
      expect(valibot.safeParse(IsoUtcTimestampSchema, timestamp).success).toBe(true);
    }
  });

  it("rejects invalid dates, out-of-range times, non-UTC offsets, and malformed fractions", () => {
    const invalidTimestamps = [
      "2025-02-29T12:00:00Z",
      "2025-04-31T00:00:00Z",
      "2024-01-15T24:00:00Z",
      "2024-01-15T12:60:00Z",
      "2024-01-15T12:34:60Z",
      "2024-01-15T12:34:56+00:00",
      "2024-01-15T12:34:56+08:00",
      "2024-01-15 12:34:56Z",
      "2024-01-15t12:34:56z",
      "2024-01-15T12:34:56.Z",
      "2024-01-15T12:34:56.12Z",
      "2024-01-15T12:34:56.1234Z",
    ];
    for (const timestamp of invalidTimestamps) {
      expect(valibot.safeParse(IsoUtcTimestampSchema, timestamp).success).toBe(false);
    }
  });
});

describe("frontmatter schemas", () => {
  const validLegacyUser = {
    login: "alice",
    avatar_url: "https://secure.gravatar.com/avatar/abc?d=retro",
    html_url: "http://alice.example.com",
  };

  const validLegacyComment = {
    user: validLegacyUser,
    created_at: "2024-02-29T12:34:56Z",
    body: "Great post!",
  };

  it("accepts valid legacy comments, post frontmatter, and page frontmatter", () => {
    expect(valibot.safeParse(LegacyCommentUserSchema, validLegacyUser).success).toBe(true);
    expect(
      valibot.safeParse(LegacyCommentUserSchema, { ...validLegacyUser, html_url: null }).success,
    ).toBe(true);
    expect(valibot.safeParse(LegacyCommentSchema, validLegacyComment).success).toBe(true);
    expect(
      valibot.safeParse(PostFrontmatterSchema, {
        date: "2024-02-29",
        slug: "leap-day",
        legacy_comments: [validLegacyComment],
      }).success,
    ).toBe(true);
    expect(valibot.safeParse(PageFrontmatterSchema, { slug: "about", weight: 0 }).success).toBe(
      true,
    );
    expect(valibot.safeParse(PageFrontmatterSchema, { slug: "friends", weight: -5 }).success).toBe(
      true,
    );
  });

  it("rejects unknown keys, omitted fields, non-https avatars, invalid slugs, and non-integer weights", () => {
    expect(
      valibot.safeParse(LegacyCommentUserSchema, {
        login: "alice",
        avatar_url: "https://secure.gravatar.com/avatar/abc?d=retro",
      }).success,
    ).toBe(false);

    expect(
      valibot.safeParse(LegacyCommentUserSchema, {
        ...validLegacyUser,
        avatar_url: "http://insecure.example.com/avatar.png",
      }).success,
    ).toBe(false);

    expect(
      valibot.safeParse(PostFrontmatterSchema, {
        date: "2024-02-29",
        slug: "missing-comments",
      }).success,
    ).toBe(false);

    expect(
      valibot.safeParse(PostFrontmatterSchema, {
        date: "2024-02-29",
        slug: "Invalid_Slug",
        legacy_comments: [],
      }).success,
    ).toBe(false);

    expect(
      valibot.safeParse(PostFrontmatterSchema, {
        date: "2024-02-29",
        slug: "extra-key",
        legacy_comments: [],
        unknown: true,
      }).success,
    ).toBe(false);

    expect(
      valibot.safeParse(PageFrontmatterSchema, {
        slug: "api",
        weight: 1,
      }).success,
    ).toBe(false);

    expect(
      valibot.safeParse(PageFrontmatterSchema, {
        slug: "2024",
        weight: 1,
      }).success,
    ).toBe(false);

    expect(
      valibot.safeParse(PageFrontmatterSchema, {
        slug: "about",
        weight: 1.5,
      }).success,
    ).toBe(false);

    expect(
      valibot.safeParse(PageFrontmatterSchema, {
        slug: "about",
        weight: 1,
        extra: "nope",
      }).success,
    ).toBe(false);
  });
});

describe("CreateCommentRequestSchema", () => {
  it("trims whitespace and enforces length and strict-object boundaries", () => {
    const trimmedResult = valibot.safeParse(CreateCommentRequestSchema, {
      body: "  hello world  \n",
    });
    expect(trimmedResult.success).toBe(true);
    if (trimmedResult.success) {
      expect(trimmedResult.output.body).toBe("hello world");
    }

    expect(valibot.safeParse(CreateCommentRequestSchema, { body: "   \t\n  " }).success).toBe(
      false,
    );
    expect(valibot.safeParse(CreateCommentRequestSchema, { body: "a".repeat(65536) }).success).toBe(
      true,
    );
    expect(valibot.safeParse(CreateCommentRequestSchema, { body: "a".repeat(65537) }).success).toBe(
      false,
    );
    expect(
      valibot.safeParse(CreateCommentRequestSchema, { body: "ok", extra: "bad" }).success,
    ).toBe(false);
  });
});
