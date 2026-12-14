/**
 * Strict Valibot validation schemas strictly for external untrusted inputs: human-authored GitHub Issue frontmatter and visitor comment submission payloads.
 *
 * # Contracts
 * - Covers ONLY external untrusted boundaries (GitHub Issue frontmatter, external URL/date/timestamp fields, and visitor `POST /api/comments/:issueNumber` request bodies). Internal first-party API DTOs live exclusively as pure compile-time types in `types.ts` and are never given Valibot schemas here.
 * - Every object schema uses `strictObject`: unknown keys are rejected and nullable fields are explicit (`T | null`) rather than optional.
 * - Frontmatter schemas preserve the exact GitHub Issue JSON snake_case keys and reuse `isValidSlug` / `isValidPageSlug` from `site.ts`.
 * - `HttpsUrlSchema` restricts URLs to `https://`; `HttpUrlSchema` permits `http://` and `https://` to accommodate legacy commenter homepage URLs.
 *
 * # Invariants
 * - Pure ECMAScript validation only: no DOM, Node, or Cloudflare globals (including `URL`) are referenced.
 * - Calendar dates and ISO-8601 UTC timestamps are validated against real proleptic Gregorian month lengths and leap-year rules.
 * - URL syntax checks enforce allowed schemes, a non-empty authority without userinfo (`@`) or backslashes, and zero whitespace, control characters, or HTML attribute breakout characters (`<`, `>`, `"`, `'`).
 */

import * as valibot from "valibot";
import { isValidPageSlug, isValidSlug } from "./site.ts";

const CALENDAR_DATE_PATTERN = /^(\d{4})-(\d{2})-(\d{2})$/;
const ISO_UTC_TIMESTAMP_PATTERN = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{3})?Z$/;
const HTTPS_URL_PATTERN = /^https:\/\/[^\s/?#\\@<>"']+(?:[/?#][^\s<>"']*)?$/;
const HTTP_URL_PATTERN = /^https?:\/\/[^\s/?#\\@<>"']+(?:[/?#][^\s<>"']*)?$/;

function isLeapYear(year: number): boolean {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
}

function daysInMonth(year: number, month: number): number {
  switch (month) {
    case 2:
      return isLeapYear(year) ? 29 : 28;
    case 4:
    case 6:
    case 9:
    case 11:
      return 30;
    default:
      return 31;
  }
}

function isValidCalendarDateParts(year: number, month: number, day: number): boolean {
  if (month < 1 || month > 12) {
    return false;
  }
  return day >= 1 && day <= daysInMonth(year, month);
}

function isValidCalendarDate(value: string): boolean {
  const match = CALENDAR_DATE_PATTERN.exec(value);
  if (match === null) {
    return false;
  }
  const [, yearPart, monthPart, dayPart] = match;
  if (yearPart === undefined || monthPart === undefined || dayPart === undefined) {
    return false;
  }
  return isValidCalendarDateParts(Number(yearPart), Number(monthPart), Number(dayPart));
}

function isValidIsoUtcTimestamp(value: string): boolean {
  const match = ISO_UTC_TIMESTAMP_PATTERN.exec(value);
  if (match === null) {
    return false;
  }
  const [, yearPart, monthPart, dayPart, hourPart, minutePart, secondPart] = match;
  if (
    yearPart === undefined ||
    monthPart === undefined ||
    dayPart === undefined ||
    hourPart === undefined ||
    minutePart === undefined ||
    secondPart === undefined
  ) {
    return false;
  }
  if (!isValidCalendarDateParts(Number(yearPart), Number(monthPart), Number(dayPart))) {
    return false;
  }
  const hour = Number(hourPart);
  const minute = Number(minutePart);
  const second = Number(secondPart);
  return hour <= 23 && minute <= 59 && second <= 59;
}

function hasControlCharacter(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const codeUnit = value.charCodeAt(index);
    if (codeUnit <= 0x1f || (codeUnit >= 0x7f && codeUnit <= 0x9f)) {
      return true;
    }
  }
  return false;
}

function isValidNetworkUrl(url: string, isHttpsOnly: boolean): boolean {
  const pattern = isHttpsOnly ? HTTPS_URL_PATTERN : HTTP_URL_PATTERN;
  return !hasControlCharacter(url) && pattern.test(url);
}

const NonEmptyStringSchema = valibot.pipe(valibot.string(), valibot.minLength(1));
const IntegerSchema = valibot.pipe(valibot.number(), valibot.integer());
const SlugSchema = valibot.pipe(
  valibot.string(),
  valibot.check(isValidSlug, "Expected a lowercase kebab-case slug"),
);
const PageSlugSchema = valibot.pipe(
  valibot.string(),
  valibot.check(
    isValidPageSlug,
    "Expected a lowercase kebab-case page slug that is neither a 4-digit year nor reserved",
  ),
);

export const CalendarDateSchema = valibot.pipe(
  valibot.string(),
  valibot.check(isValidCalendarDate, "Expected a valid Gregorian calendar date (YYYY-MM-DD)"),
);

export const HttpsUrlSchema = valibot.pipe(
  valibot.string(),
  valibot.check((url) => isValidNetworkUrl(url, true), "Expected a valid https:// URL"),
);

export const HttpUrlSchema = valibot.pipe(
  valibot.string(),
  valibot.check((url) => isValidNetworkUrl(url, false), "Expected a valid http:// or https:// URL"),
);

export const IsoUtcTimestampSchema = valibot.pipe(
  valibot.string(),
  valibot.check(
    isValidIsoUtcTimestamp,
    "Expected a valid ISO-8601 UTC timestamp (YYYY-MM-DDTHH:MM:SSZ or YYYY-MM-DDTHH:MM:SS.SSSZ)",
  ),
);

export const LegacyCommentUserSchema = valibot.strictObject({
  login: NonEmptyStringSchema,
  avatar_url: HttpsUrlSchema,
  html_url: valibot.nullable(HttpUrlSchema),
});
export type LegacyCommentUser = valibot.InferOutput<typeof LegacyCommentUserSchema>;

export const LegacyCommentSchema = valibot.strictObject({
  user: LegacyCommentUserSchema,
  created_at: IsoUtcTimestampSchema,
  body: NonEmptyStringSchema,
});
export type LegacyComment = valibot.InferOutput<typeof LegacyCommentSchema>;

export const PostFrontmatterSchema = valibot.strictObject({
  date: CalendarDateSchema,
  slug: SlugSchema,
  legacy_comments: valibot.array(LegacyCommentSchema),
});
export type PostFrontmatter = valibot.InferOutput<typeof PostFrontmatterSchema>;

export const PageFrontmatterSchema = valibot.strictObject({
  slug: PageSlugSchema,
  weight: IntegerSchema,
});
export type PageFrontmatter = valibot.InferOutput<typeof PageFrontmatterSchema>;

export const CreateCommentRequestSchema = valibot.strictObject({
  body: valibot.pipe(
    valibot.string(),
    valibot.transform((value) => value.trim()),
    valibot.minLength(1),
    valibot.maxLength(65536),
  ),
});
export type CreateCommentRequest = valibot.InferOutput<typeof CreateCommentRequestSchema>;
