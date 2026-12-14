/**
 * Parser and serializer for the GitHub Issue HTML-comment JSON frontmatter protocol used by blog posts and standalone pages.
 *
 * # Contracts
 * - `parsePostIssueBody` and `parsePageIssueBody` are the single strict validation boundary for human-edited GitHub Issue Markdown: CRLF line endings are normalized to LF, the frontmatter header must start at index 0 with `<!--\n` and end with `\n-->` followed immediately by EOF or `\n`, and the JSON payload is validated against `PostFrontmatterSchema` or `PageFrontmatterSchema`. Any violation throws `IssueProtocolError` carrying the `issueNumber` and cause.
 * - `serializePostIssueBody` and `serializePageIssueBody` are internal serializers that trust typed `PostFrontmatter` / `PageFrontmatter` inputs directly without re-running Valibot validation.
 * - Markdown bodies have leading blank lines and trailing whitespace stripped while preserving leading indentation on the first content line.
 *
 * # Invariants
 * - Post frontmatter serializes into a compact 5-line JSON object with one top-level key per line and compact single-line JSON for `legacy_comments`.
 * - Every `--` sequence inside serialized frontmatter JSON is escaped to `\u002d\u002d`; because the replacement contains no `-`, serialized frontmatter JSON never contains `--`, ensuring embedded `---` or `<!--more-->` sequences cannot terminate the HTML comment.
 */

import * as valibot from "valibot";
import {
  type PageFrontmatter,
  PageFrontmatterSchema,
  type PostFrontmatter,
  PostFrontmatterSchema,
} from "./schemas.ts";

const OPENING_MARKER = "<!--\n";
const CLOSING_MARKER = "\n-->";
const LEADING_BLANK_LINES_PATTERN = /^(?:[ \t]*\n)+/;

export class IssueProtocolError extends Error {
  readonly issueNumber: number;

  constructor(message: string, issueNumber: number) {
    super(message);
    this.name = "IssueProtocolError";
    this.issueNumber = issueNumber;
  }
}

function normalizeLineEndings(value: string): string {
  return value.replaceAll("\r\n", "\n");
}

function normalizeMarkdownBody(value: string): string {
  return normalizeLineEndings(value).replace(LEADING_BLANK_LINES_PATTERN, "").trimEnd();
}

function formatValidationIssues(issues: readonly valibot.BaseIssue<unknown>[]): string {
  return issues
    .map((issue) => {
      const pathPrefix =
        issue.path !== undefined && issue.path.length > 0
          ? `${issue.path.map((segment) => String(segment.key)).join(".")}: `
          : "";
      return `${pathPrefix}${issue.message}`;
    })
    .join("; ");
}

function extractHeaderAndBody(
  rawBody: string,
  issueNumber: number,
  kind: "post" | "page",
): { readonly jsonText: string; readonly body: string } {
  const normalized = normalizeLineEndings(rawBody);
  if (!normalized.startsWith(OPENING_MARKER)) {
    throw new IssueProtocolError(
      `Issue #${issueNumber}: missing ${kind} frontmatter opening marker (<!--\\n) at index 0`,
      issueNumber,
    );
  }

  const closingMarkerIndex = normalized.indexOf(CLOSING_MARKER, OPENING_MARKER.length);
  if (closingMarkerIndex === -1) {
    throw new IssueProtocolError(
      `Issue #${issueNumber}: missing ${kind} frontmatter closing marker (\\n-->)`,
      issueNumber,
    );
  }

  const closingMarkerEnd = closingMarkerIndex + CLOSING_MARKER.length;
  const isTerminatedCleanly =
    closingMarkerEnd === normalized.length || normalized[closingMarkerEnd] === "\n";
  if (!isTerminatedCleanly) {
    throw new IssueProtocolError(
      `Issue #${issueNumber}: ${kind} frontmatter closing marker (\\n-->) must be followed by EOF or newline`,
      issueNumber,
    );
  }

  const jsonText = normalized.slice(OPENING_MARKER.length, closingMarkerIndex);
  const rawAfterHeader = normalized.slice(closingMarkerEnd);
  const body = normalizeMarkdownBody(rawAfterHeader);
  return { jsonText, body };
}

function parseJsonPayload(jsonText: string, issueNumber: number, kind: "post" | "page"): unknown {
  try {
    return JSON.parse(jsonText);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    throw new IssueProtocolError(
      `Issue #${issueNumber}: invalid JSON in ${kind} frontmatter header (${reason})`,
      issueNumber,
    );
  }
}

function escapeCommentDashes(jsonText: string): string {
  // Replacing every `--` with `\u002d\u002d` (which contains no `-`) reduces every run of hyphens to at most a single trailing `-`, so zero `--` substrings can remain.
  return jsonText.replaceAll("--", "\\u002d\\u002d");
}

function wrapSerializedIssue(escapedJson: string, body: string): string {
  const normalizedBody = normalizeMarkdownBody(body);
  const header = `${OPENING_MARKER}${escapedJson}${CLOSING_MARKER}`;
  return normalizedBody.length === 0 ? header : `${header}\n\n${normalizedBody}`;
}

function formatPostFrontmatterJson(frontmatter: PostFrontmatter): string {
  return [
    "{",
    `  "date": ${JSON.stringify(frontmatter.date)},`,
    `  "slug": ${JSON.stringify(frontmatter.slug)},`,
    `  "legacy_comments": ${JSON.stringify(frontmatter.legacy_comments)}`,
    "}",
  ].join("\n");
}

function formatPageFrontmatterJson(frontmatter: PageFrontmatter): string {
  return [
    "{",
    `  "slug": ${JSON.stringify(frontmatter.slug)},`,
    `  "weight": ${JSON.stringify(frontmatter.weight)}`,
    "}",
  ].join("\n");
}

export function parsePostIssueBody(
  rawBody: string,
  issueNumber: number,
): { readonly frontmatter: PostFrontmatter; readonly body: string } {
  const { jsonText, body } = extractHeaderAndBody(rawBody, issueNumber, "post");
  const parsedJson = parseJsonPayload(jsonText, issueNumber, "post");
  const validationResult = valibot.safeParse(PostFrontmatterSchema, parsedJson);
  if (!validationResult.success) {
    throw new IssueProtocolError(
      `Issue #${issueNumber}: invalid post frontmatter (${formatValidationIssues(validationResult.issues)})`,
      issueNumber,
    );
  }
  return { frontmatter: validationResult.output, body };
}

export function parsePageIssueBody(
  rawBody: string,
  issueNumber: number,
): { readonly frontmatter: PageFrontmatter; readonly body: string } {
  const { jsonText, body } = extractHeaderAndBody(rawBody, issueNumber, "page");
  const parsedJson = parseJsonPayload(jsonText, issueNumber, "page");
  const validationResult = valibot.safeParse(PageFrontmatterSchema, parsedJson);
  if (!validationResult.success) {
    throw new IssueProtocolError(
      `Issue #${issueNumber}: invalid page frontmatter (${formatValidationIssues(validationResult.issues)})`,
      issueNumber,
    );
  }
  return { frontmatter: validationResult.output, body };
}

export function serializePostIssueBody(frontmatter: PostFrontmatter, body: string): string {
  const formattedJson = formatPostFrontmatterJson(frontmatter);
  const escapedJson = escapeCommentDashes(formattedJson);
  return wrapSerializedIssue(escapedJson, body);
}

export function serializePageIssueBody(frontmatter: PageFrontmatter, body: string): string {
  const formattedJson = formatPageFrontmatterJson(frontmatter);
  const escapedJson = escapeCommentDashes(formattedJson);
  return wrapSerializedIssue(escapedJson, body);
}
