/**
 * Typed Hono RPC browser client and API readers/mutations for the EAimTY blog Worker endpoints.
 *
 * # Trust Boundary
 * - The frontend (`src/web/`) and Worker (`src/worker/`) build atomically from this repository and share `AppType`.
 * - Because every external input is validated at the Worker boundary before response construction, `api.ts` intentionally trusts compile-time Hono RPC response types rather than re-validating first-party JSON or bundling `valibot` in the browser.
 *
 * # Contracts
 * - Uses `hc<AppType>("/")` so every endpoint path, parameter, JSON request body, and status-narrowed JSON response payload is checked at compile time against `src/worker/app.ts` with zero `as` casts.
 * - Lookup endpoints (`fetchPageBySlug`, `fetchPostsByYear`, `fetchPostByYearAndSlug`, `fetchComments`) return `null` on HTTP `404` and throw `ApiRequestError` on unexpected non-2xx responses.
 * - Unexpected non-2xx responses (including non-JSON Cloudflare edge error pages) fall back safely to an HTTP status message when an `{ error: string }` JSON body is absent.
 * - `postComment` returns a discriminated union (`created`, `unauthorized`, or `error`) so callers handle session expiry and transient failures explicitly.
 * - `pagesQuery`, `postsQuery`, `postsByYearQuery`, `postQuery`, and `pageQuery` wrap the read-only content fetchers with `@solidjs/router`'s `query()` cache so `intentPreload()` route preloading seamlessly shares in-flight requests.
 * - `fetchComments` and `fetchAuthMe` remain uncached by `@solidjs/router` so explicit SolidJS `refresh(...)` calls after login, logout, or comment creation always hit the Worker directly.
 */

import { query } from "@solidjs/router";
import { hc } from "hono/client";
import type {
  AuthMeResponse,
  CommentItem,
  PageDetail,
  PageSummary,
  PostDetail,
  PostSummary,
} from "../shared/types.ts";
import type { AppType } from "../worker/app.ts";

const rpcClient = hc<AppType>("/");

export class ApiRequestError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiRequestError";
    this.status = status;
  }
}

export type PostCommentResult =
  | { readonly status: "created"; readonly comment: CommentItem }
  | { readonly status: "unauthorized"; readonly error: string }
  | { readonly status: "error"; readonly error: string };

async function readApiErrorMessage(response: Response, fallback: string): Promise<string> {
  try {
    const payload: unknown = await response.json();
    if (
      typeof payload === "object" &&
      payload !== null &&
      "error" in payload &&
      typeof payload.error === "string" &&
      payload.error.length > 0
    ) {
      return payload.error;
    }
  } catch {
    // Response body is not valid JSON; fall back to the HTTP status message.
  }
  return fallback;
}

async function throwApiRequestError(response: Response, failureContext: string): Promise<never> {
  const message = await readApiErrorMessage(
    response,
    `${failureContext} (HTTP ${response.status})`,
  );
  throw new ApiRequestError(response.status, message);
}

export async function fetchPages(): Promise<PageSummary[]> {
  const response = await rpcClient.api.pages.$get();
  if (response.status === 200) {
    return response.json();
  }
  return throwApiRequestError(response, "Failed to load pages");
}

export async function fetchPageBySlug(slug: string): Promise<PageDetail | null> {
  const response = await rpcClient.api.pages[":slug"].$get({ param: { slug } });
  if (response.status === 404) {
    return null;
  }
  if (response.status === 200) {
    return response.json();
  }
  return throwApiRequestError(response, "Failed to load page");
}

export async function fetchPosts(): Promise<PostSummary[]> {
  const response = await rpcClient.api.posts.$get();
  if (response.status === 200) {
    return response.json();
  }
  return throwApiRequestError(response, "Failed to load posts");
}

export async function fetchPostsByYear(year: string): Promise<PostSummary[] | null> {
  const response = await rpcClient.api.posts[":year"].$get({ param: { year } });
  if (response.status === 404) {
    return null;
  }
  if (response.status === 200) {
    return response.json();
  }
  return throwApiRequestError(response, `Failed to load posts for ${year}`);
}

export async function fetchPostByYearAndSlug(
  year: string,
  slug: string,
): Promise<PostDetail | null> {
  const response = await rpcClient.api.posts[":year"][":slug"].$get({
    param: { year, slug },
  });
  if (response.status === 404) {
    return null;
  }
  if (response.status === 200) {
    return response.json();
  }
  return throwApiRequestError(response, "Failed to load post");
}

export async function fetchComments(issueNumber: number): Promise<CommentItem[] | null> {
  const response = await rpcClient.api.comments[":issueNumber"].$get({
    param: { issueNumber: String(issueNumber) },
  });
  if (response.status === 404) {
    return null;
  }
  if (response.status === 200) {
    return response.json();
  }
  return throwApiRequestError(response, "Failed to load comments");
}

export async function fetchAuthMe(): Promise<AuthMeResponse> {
  const response = await rpcClient.api.comments.auth.me.$get();
  if (response.status === 200) {
    return response.json();
  }
  return throwApiRequestError(response, "Failed to verify comment session");
}

export async function postComment(issueNumber: number, body: string): Promise<PostCommentResult> {
  try {
    const response = await rpcClient.api.comments[":issueNumber"].$post({
      param: { issueNumber: String(issueNumber) },
      json: { body },
    });

    if (response.status === 201) {
      const comment = await response.json();
      return { status: "created", comment };
    }

    if (response.status === 401) {
      const error = await readApiErrorMessage(response, "Authentication required");
      return { status: "unauthorized", error };
    }

    const error = await readApiErrorMessage(response, `Request failed (HTTP ${response.status})`);
    return { status: "error", error };
  } catch (error: unknown) {
    const message =
      error instanceof Error && error.message.length > 0
        ? error.message
        : "Network error while posting comment";
    return { status: "error", error: message };
  }
}

export async function logoutComments(): Promise<void> {
  const response: Response = await rpcClient.api.comments.auth.logout.$post();
  if (!response.ok) {
    await throwApiRequestError(response, "Failed to log out");
  }
}

export function buildCommentLoginUrl(returnTo: string): string {
  return `/api/comments/auth/login?return_to=${encodeURIComponent(returnTo)}`;
}

export const pagesQuery = query(() => fetchPages(), "pages");
export const postsQuery = query(() => fetchPosts(), "posts");
export const postsByYearQuery = query((year: string) => fetchPostsByYear(year), "posts-by-year");
export const postQuery = query(
  (year: string, slug: string) => fetchPostByYearAndSlug(year, slug),
  "post",
);
export const pageQuery = query((slug: string) => fetchPageBySlug(slug), "page");
