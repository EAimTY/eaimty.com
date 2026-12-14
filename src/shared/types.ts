/**
 * Pure compile-time first-party API DTO types shared between `src/worker/` and `src/web/`.
 *
 * # Contracts
 * - Defines the JSON payloads exchanged over Hono RPC (`hc<AppType>`) for pages, posts, comments, authentication state, ACME certificate responses, and API errors.
 * - Uses strict `readonly` properties with explicit `T | null` nullable fields and discriminated unions (`AuthMeResponse`), never optional (`?`) properties.
 *
 * # Invariants
 * - Trust boundary: these contracts represent first-party data produced by `src/worker/` after external inputs have already been validated at external boundaries. They intentionally have zero runtime Valibot schemas so internal responses and browser clients do not re-validate first-party data or ship Valibot to the browser.
 * - Zero runtime code and zero imports: safe under `lib: ["ESNext"]` with `types: []` and completely erased at compile time.
 */

export type PageSummary = {
  readonly slug: string;
  readonly title: string;
  readonly weight: number;
};

export type PageDetail = {
  readonly issueNumber: number;
  readonly title: string;
  readonly slug: string;
  readonly weight: number;
  readonly body: string;
};

export type PostSummary = {
  readonly issueNumber: number;
  readonly title: string;
  readonly date: string;
  readonly year: string;
  readonly slug: string;
};

export type PostDetail = {
  readonly issueNumber: number;
  readonly title: string;
  readonly date: string;
  readonly year: string;
  readonly slug: string;
  readonly body: string;
};

export type CommentUser = {
  readonly login: string;
  readonly avatarUrl: string;
  readonly htmlUrl: string | null;
};

export type CommentSource = "legacy" | "github";

export type CommentItem = {
  readonly id: string;
  readonly source: CommentSource;
  readonly user: CommentUser;
  readonly createdAt: string;
  readonly body: string;
};

export type AuthUser = {
  readonly login: string;
  readonly avatarUrl: string;
  readonly htmlUrl: string;
};

export type AuthMeResponse =
  | { readonly authenticated: true; readonly user: AuthUser }
  | { readonly authenticated: false; readonly user: null };

export type AcmeCertificateResponse = {
  readonly domains: readonly string[];
  readonly certificate: string;
  readonly privateKey: string;
};

export type ApiError = {
  readonly error: string;
};
