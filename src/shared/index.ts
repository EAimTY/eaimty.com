/**
 * Public barrel for shared site metadata/predicates, compile-time API DTO types, external-boundary Valibot schemas, and the GitHub Issue frontmatter protocol.
 *
 * # Contracts
 * - Re-exports the minimal public surface for Worker and test consumers.
 * - `src/web/` modules must never import this barrel; import runtime helpers directly from `./site.ts` and first-party DTO types via `import type` from `./types.ts` so Vite never pulls `valibot` into the client bundle.
 */

export {
  IssueProtocolError,
  parsePageIssueBody,
  parsePostIssueBody,
  serializePageIssueBody,
  serializePostIssueBody,
} from "./issue-protocol.ts";
export {
  CalendarDateSchema,
  type CreateCommentRequest,
  CreateCommentRequestSchema,
  HttpsUrlSchema,
  HttpUrlSchema,
  IsoUtcTimestampSchema,
  type LegacyComment,
  LegacyCommentSchema,
  type LegacyCommentUser,
  LegacyCommentUserSchema,
  type PageFrontmatter,
  PageFrontmatterSchema,
  type PostFrontmatter,
  PostFrontmatterSchema,
} from "./schemas.ts";
export {
  canonicalUrl,
  isValidPageSlug,
  isValidSlug,
  isValidYear,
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
} from "./site.ts";
export type {
  AcmeCertificateResponse,
  ApiError,
  AuthMeResponse,
  AuthUser,
  CommentItem,
  CommentSource,
  CommentUser,
  PageDetail,
  PageSummary,
  PostDetail,
  PostSummary,
} from "./types.ts";
