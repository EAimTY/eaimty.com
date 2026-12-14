/**
 * Cloudflare Worker Hono application providing the blog JSON API, GitHub App comment OAuth flow, RSS 2.0 feed, authenticated ACME v2 DNS-01 certificate issuance endpoint, and metadata-injected SPA HTML shell routing.
 *
 * # Routing & Priority Invariants
 * - Strictly zero domain redirects (never redirects `www` or any other host) and strictly zero trailing-slash normalization redirects.
 * - Routes execute in deterministic priority order:
 *   1. `GET /rss.xml`
 *   2. `GET /api/pages`, `GET /api/pages/:slug`
 *   3. `GET /api/posts`, `GET /api/posts/:year`, `GET /api/posts/:year/:slug`
 *   4. `GET /api/comments/auth/login`, `GET /api/comments/auth/callback`, `GET /api/comments/auth/me`, `POST /api/comments/auth/logout`
 *   5. `GET /api/comments/:issueNumber`, `POST /api/comments/:issueNumber`
 *   6. `POST /api/acme`
 *   7. `ALL /api` and `ALL /api/*` (JSON 404 catch-all)
 *   8. `GET /`, `GET /:year/:slug`, `GET /:segment`, `ALL *` (HTML shell with real HTTP 200/404 status and route-specific SEO/OpenGraph metadata)
 * - Every route is chained on a single Hono builder so `hc<AppType>` infers every `/api/*` endpoint's path, method, params, query, request JSON, and response JSON without casts.
 *
 * # Trust Boundaries
 * - Validated at external HTTP/upstream boundaries: route parameters (`isValidYear`, `isValidSlug`, `isValidPageSlug`, `parsePositiveInteger`), `GET /api/comments/auth/login` query (`return_to` via `isSafeRelativeReturnPath`), `POST /api/comments/:issueNumber` JSON body (`CreateCommentRequestSchema`), `POST /api/acme` `Authorization: Bearer` header and repeated `domain` query parameters (`verifyAcmeBearerAuth`, `parseAcmeDomainsQuery`), pre-AEAD cookies (`session.ts`), external GitHub API wire responses and human-edited GitHub Issue frontmatter (`github.ts`), and external ACME CA / Cloudflare DNS API wire responses (`acme.ts`).
 * - Trusted internally without runtime re-validation: operator-configured `Cloudflare.Env` bindings (typed at compile time; vars and secrets are consumed directly while only structural parsing strictly required to consume a value runs lazily inside its feature — `GITHUB_REPO` splitting in `github.ts` and `ACME_ACCOUNT_PRIVATE_KEY` PKCS#8 PEM import in `acme-crypto.ts`), self-written `caches.default` entries under `CACHE_KEY_ORIGIN`, and post-AEAD authenticated cookie payloads.
 *
 * # Caching & Auth Invariants
 * - `posts`, `pages`, and `rss.xml` use independent SWR edge caches (300s TTL, 3600s stale window); when `rss.xml` refreshes, it fetches fresh posts directly from GitHub via `refreshJsonWithSwr` (coalesced on `postsCacheKey` and updating the posts cache) so stale posts are never re-stamped as fresh XML. Per-issue comments use a strict 60s edge cache TTL invalidated immediately upon `POST /api/comments/:issueNumber`.
 * - `POST /api/acme` authenticates callers with constant-time Bearer token verification (`verifyAcmeBearerAuth`) before query parsing, always sets `Cache-Control: no-store` on every response path, and is never cached.
 * - OAuth login derives `redirect_uri` from `SITE_DOMAIN` (`https://<SITE_DOMAIN>/api/comments/auth/callback`), omits `scope`, validates `return_to` once via `isSafeRelativeReturnPath`, and binds state in an AES-256-GCM encrypted `comment_oauth_state` cookie.
 * - OAuth callback always clears `comment_oauth_state`, verifies `state` in constant time, exchanges the code, and sets an encrypted `comment_session` cookie with `Cache-Control: no-store`.
 * - Unhandled errors log structured JSON (`event`, `path`, `errorName`, `message`) without leaking secrets, returning 500 JSON for `/api/*` and 500 `text/plain` for non-API requests.
 */

import { type Context, Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { validator } from "hono/validator";
import * as valibot from "valibot";
import {
  type AcmeCertificateResponse,
  type ApiError,
  type AuthMeResponse,
  type CommentItem,
  type CreateCommentRequest,
  CreateCommentRequestSchema,
  isValidPageSlug,
  isValidSlug,
  isValidYear,
  type PageDetail,
  type PageSummary,
  type PostDetail,
  type PostSummary,
  parsePositiveInteger,
} from "../shared/index.ts";
import {
  AcmeUpstreamError,
  issueAcmeCertificate,
  parseAcmeDomainsQuery,
  verifyAcmeBearerAuth,
} from "./acme.ts";
import {
  COMMENTS_CACHE_TTL_SECONDS,
  CONTENT_CACHE_STALE_WINDOW_SECONDS,
  CONTENT_CACHE_TTL_SECONDS,
  commentsCacheKey,
  type EdgeCacheStorage,
  getDefaultEdgeCache,
  invalidateCacheKey,
  pagesCacheKey,
  postsCacheKey,
  readOrFetchJsonTtl,
  readOrFetchJsonWithSwr,
  readOrFetchTextWithSwr,
  refreshJsonWithSwr,
  rssCacheKey,
} from "./cache.ts";
import {
  createGitHubComment,
  exchangeOAuthCode,
  type FetchFn,
  fetchGitHubCommentsForIssue,
  fetchGitHubUser,
  fetchPagesFromGitHub,
  fetchPostsFromGitHub,
  GitHubApiError,
  GitHubAuthError,
  mergeAndSortComments,
  type StoredPage,
  type StoredPost,
} from "./github.ts";
import {
  buildHomeMeta,
  buildNotFoundMeta,
  buildPageMeta,
  buildPostMeta,
  buildYearMeta,
  type HtmlSiteConfig,
  renderHtmlShell,
} from "./html.ts";
import { type RssSiteConfig, renderRssFeed } from "./rss.ts";
import {
  buildClearCookieHeader,
  buildSetCookieHeader,
  decryptOAuthStateCookie,
  decryptSessionToken,
  encryptOAuthStateCookie,
  encryptSessionToken,
  generateOAuthState,
  isConstantTimeEqual,
  isSafeRelativeReturnPath,
  OAUTH_STATE_COOKIE_NAME,
  OAUTH_STATE_MAX_AGE_SECONDS,
  readCookieValue,
  SESSION_COOKIE_NAME,
  SESSION_MAX_AGE_SECONDS,
} from "./session.ts";

const GITHUB_OAUTH_AUTHORIZE_URL = "https://github.com/login/oauth/authorize";
const OAUTH_CALLBACK_PATH = "/api/comments/auth/callback";
const OAuthLoginQuerySchema = valibot.object({
  return_to: valibot.pipe(valibot.string(), valibot.check(isSafeRelativeReturnPath)),
});

function getSiteOrigin(env: Cloudflare.Env): string {
  return `https://${env.SITE_DOMAIN}`;
}

function getRssSiteConfig(env: Cloudflare.Env): RssSiteConfig {
  return {
    origin: getSiteOrigin(env),
    title: env.SITE_TITLE,
    description: env.SITE_DESCRIPTION,
  };
}

function getHtmlSiteConfig(env: Cloudflare.Env): HtmlSiteConfig {
  return {
    ...getRssSiteConfig(env),
    lang: env.SITE_LANG,
  };
}

export interface WorkerEnv {
  Bindings: Cloudflare.Env;
}

export interface WorkerDependencies {
  readonly cache: EdgeCacheStorage | null;
  readonly fetchFn: FetchFn;
  readonly now: () => number;
  readonly inFlight: Map<string, Promise<unknown>>;
  readonly sleep: (ms: number) => Promise<void>;
}

interface AuthenticatedCommentPostContext {
  readonly issueNumber: number;
  readonly accessToken: string;
}

function resolveDependencies(overrides?: Partial<WorkerDependencies>): WorkerDependencies {
  return {
    cache: overrides?.cache ?? null,
    fetchFn: overrides?.fetchFn ?? ((input, init) => globalThis.fetch(input, init)),
    now: overrides?.now ?? Date.now,
    inFlight: overrides?.inFlight ?? new Map<string, Promise<unknown>>(),
    sleep: overrides?.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms))),
  };
}

function isApiRequestPath(path: string): boolean {
  return path === "/api" || path.startsWith("/api/");
}

function formatErrorDetail(error: unknown): { readonly name: string; readonly message: string } {
  if (error instanceof Error) {
    return { name: error.name, message: error.message };
  }
  return { name: "UnknownError", message: String(error) };
}

function logWorkerError(event: string, path: string, error: unknown): void {
  const detail = formatErrorDetail(error);
  console.error(
    JSON.stringify({
      event,
      path,
      errorName: detail.name,
      message: detail.message,
    }),
  );
}

function getWaitUntil(ctx: Context<WorkerEnv>): (promise: Promise<unknown>) => void {
  try {
    const executionCtx = ctx.executionCtx;
    return (promise) => {
      executionCtx.waitUntil(promise);
    };
  } catch {
    return (promise) => {
      void promise.catch(() => undefined);
    };
  }
}

function getSingleNonEmptyQueryParam(ctx: Context<WorkerEnv>, name: string): string | null {
  const values = ctx.req.queries(name);
  if (values === undefined || values.length !== 1) {
    return null;
  }
  const value = values[0];
  return value !== undefined && value.length > 0 ? value : null;
}

function toPageSummary(page: StoredPage): PageSummary {
  return {
    slug: page.slug,
    title: page.title,
    weight: page.weight,
  };
}

function toPageDetail(page: StoredPage): PageDetail {
  return {
    issueNumber: page.issueNumber,
    title: page.title,
    slug: page.slug,
    weight: page.weight,
    body: page.body,
  };
}

function toPostSummary(post: StoredPost): PostSummary {
  return {
    issueNumber: post.issueNumber,
    title: post.title,
    date: post.date,
    year: post.year,
    slug: post.slug,
  };
}

function toPostDetail(post: StoredPost): PostDetail {
  return {
    issueNumber: post.issueNumber,
    title: post.title,
    date: post.date,
    year: post.year,
    slug: post.slug,
    body: post.body,
  };
}

export function createWorkerApp(dependencies?: Partial<WorkerDependencies>) {
  const resolvedDependencies = resolveDependencies(dependencies);
  const commentPostContexts = new WeakMap<Request, AuthenticatedCommentPostContext>();

  const getCache = (): EdgeCacheStorage => resolvedDependencies.cache ?? getDefaultEdgeCache();

  const loadPosts = (
    env: Cloudflare.Env,
    waitUntil: (promise: Promise<unknown>) => void,
  ): Promise<StoredPost[]> =>
    readOrFetchJsonWithSwr({
      cache: getCache(),
      cacheKey: postsCacheKey(env.GITHUB_REPO),
      ttlSeconds: CONTENT_CACHE_TTL_SECONDS,
      staleWindowSeconds: CONTENT_CACHE_STALE_WINDOW_SECONDS,
      waitUntil,
      fetcher: () => fetchPostsFromGitHub(env, resolvedDependencies.fetchFn),
      now: resolvedDependencies.now,
      inFlight: resolvedDependencies.inFlight,
    });

  const refreshPosts = (env: Cloudflare.Env): Promise<StoredPost[]> =>
    refreshJsonWithSwr({
      cache: getCache(),
      cacheKey: postsCacheKey(env.GITHUB_REPO),
      ttlSeconds: CONTENT_CACHE_TTL_SECONDS,
      staleWindowSeconds: CONTENT_CACHE_STALE_WINDOW_SECONDS,
      fetcher: () => fetchPostsFromGitHub(env, resolvedDependencies.fetchFn),
      now: resolvedDependencies.now,
      inFlight: resolvedDependencies.inFlight,
    });

  const loadPages = (
    env: Cloudflare.Env,
    waitUntil: (promise: Promise<unknown>) => void,
  ): Promise<StoredPage[]> =>
    readOrFetchJsonWithSwr({
      cache: getCache(),
      cacheKey: pagesCacheKey(env.GITHUB_REPO),
      ttlSeconds: CONTENT_CACHE_TTL_SECONDS,
      staleWindowSeconds: CONTENT_CACHE_STALE_WINDOW_SECONDS,
      waitUntil,
      fetcher: () => fetchPagesFromGitHub(env, resolvedDependencies.fetchFn),
      now: resolvedDependencies.now,
      inFlight: resolvedDependencies.inFlight,
    });

  return (
    new Hono<WorkerEnv>()
      .onError((err, ctx) => {
        const path = ctx.req.path;
        if (err instanceof HTTPException && err.status === 400 && isApiRequestPath(path)) {
          const message = err.message.length > 0 ? err.message : "Bad request";
          return ctx.json({ error: message } satisfies ApiError, 400, {
            "Cache-Control": "no-store",
          });
        }

        logWorkerError("worker_unhandled_error", path, err);
        if (isApiRequestPath(path)) {
          return ctx.json({ error: "Internal server error" } satisfies ApiError, 500, {
            "Cache-Control": "no-store",
          });
        }

        return ctx.text("Internal server error", 500, {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "no-store",
        });
      })
      // 1. RSS 2.0 feed
      .get("/rss.xml", async (ctx) => {
        const site = getRssSiteConfig(ctx.env);
        const waitUntil = getWaitUntil(ctx);
        const xml = await readOrFetchTextWithSwr({
          cache: getCache(),
          cacheKey: rssCacheKey(ctx.env.GITHUB_REPO, site),
          ttlSeconds: CONTENT_CACHE_TTL_SECONDS,
          staleWindowSeconds: CONTENT_CACHE_STALE_WINDOW_SECONDS,
          waitUntil,
          contentType: "application/rss+xml; charset=utf-8",
          fetcher: async () => {
            const posts = await refreshPosts(ctx.env);
            return renderRssFeed(posts, site);
          },
          now: resolvedDependencies.now,
          inFlight: resolvedDependencies.inFlight,
        });

        return ctx.body(xml, 200, {
          "Content-Type": "application/rss+xml; charset=utf-8",
          "Cache-Control": `public, max-age=${CONTENT_CACHE_TTL_SECONDS}`,
        });
      })
      // 2. Pages list API
      .get("/api/pages", async (ctx) => {
        const pages = await loadPages(ctx.env, getWaitUntil(ctx));
        const summaries: PageSummary[] = pages.map(toPageSummary);
        ctx.header("Cache-Control", "no-cache");
        return ctx.json(summaries, 200);
      })
      // 3. Single page API
      .get("/api/pages/:slug", async (ctx) => {
        const slug = ctx.req.param("slug");
        if (!isValidPageSlug(slug)) {
          return ctx.json({ error: "Page not found" } satisfies ApiError, 404);
        }

        const pages = await loadPages(ctx.env, getWaitUntil(ctx));
        const page = pages.find((entry) => entry.slug === slug);
        if (page === undefined) {
          return ctx.json({ error: "Page not found" } satisfies ApiError, 404);
        }

        ctx.header("Cache-Control", "no-cache");
        return ctx.json(toPageDetail(page), 200);
      })
      // 4. Posts list API
      .get("/api/posts", async (ctx) => {
        const posts = await loadPosts(ctx.env, getWaitUntil(ctx));
        const summaries: PostSummary[] = posts.map(toPostSummary);
        ctx.header("Cache-Control", "no-cache");
        return ctx.json(summaries, 200);
      })
      // 5. Year archive posts API
      .get("/api/posts/:year", async (ctx) => {
        const year = ctx.req.param("year");
        if (!isValidYear(year)) {
          return ctx.json({ error: "Year archive not found" } satisfies ApiError, 404);
        }

        const posts = await loadPosts(ctx.env, getWaitUntil(ctx));
        const matchingPosts = posts.filter((entry) => entry.year === year);
        if (matchingPosts.length === 0) {
          return ctx.json({ error: "Year archive not found" } satisfies ApiError, 404);
        }

        const summaries: PostSummary[] = matchingPosts.map(toPostSummary);
        ctx.header("Cache-Control", "no-cache");
        return ctx.json(summaries, 200);
      })
      // 6. Single post detail API
      .get("/api/posts/:year/:slug", async (ctx) => {
        const year = ctx.req.param("year");
        const slug = ctx.req.param("slug");
        if (!isValidYear(year) || !isValidSlug(slug)) {
          return ctx.json({ error: "Post not found" } satisfies ApiError, 404);
        }

        const posts = await loadPosts(ctx.env, getWaitUntil(ctx));
        const post = posts.find((entry) => entry.year === year && entry.slug === slug);
        if (post === undefined) {
          return ctx.json({ error: "Post not found" } satisfies ApiError, 404);
        }

        ctx.header("Cache-Control", "no-cache");
        return ctx.json(toPostDetail(post), 200);
      })
      // 7. Comment OAuth login redirect
      .get(
        "/api/comments/auth/login",
        validator("query", (value, ctx) => {
          const parsed = valibot.safeParse(OAuthLoginQuerySchema, value);
          if (!parsed.success) {
            ctx.header("Cache-Control", "no-store");
            return ctx.json({ error: "Invalid return_to parameter" } satisfies ApiError, 400);
          }
          return parsed.output;
        }),
        async (ctx) => {
          const { return_to: returnTo } = ctx.req.valid("query");
          const oauthCallbackUrl = `${getSiteOrigin(ctx.env)}${OAUTH_CALLBACK_PATH}`;
          const state = generateOAuthState();
          const encryptedStateCookie = await encryptOAuthStateCookie(
            state,
            returnTo,
            ctx.env.SESSION_SECRET,
            resolvedDependencies.now(),
          );

          const authorizeUrl = new URL(GITHUB_OAUTH_AUTHORIZE_URL);
          authorizeUrl.searchParams.set("client_id", ctx.env.GITHUB_APP_CLIENT_ID);
          authorizeUrl.searchParams.set("redirect_uri", oauthCallbackUrl);
          authorizeUrl.searchParams.set("state", state);

          ctx.header("Cache-Control", "no-store");
          ctx.header(
            "Set-Cookie",
            buildSetCookieHeader(
              OAUTH_STATE_COOKIE_NAME,
              encryptedStateCookie,
              OAUTH_STATE_MAX_AGE_SECONDS,
            ),
            { append: true },
          );
          return ctx.redirect(authorizeUrl.toString(), 302);
        },
      )
      // 8. Comment OAuth callback
      .get("/api/comments/auth/callback", async (ctx) => {
        ctx.header("Cache-Control", "no-store");
        ctx.header("Set-Cookie", buildClearCookieHeader(OAUTH_STATE_COOKIE_NAME), { append: true });

        const code = getSingleNonEmptyQueryParam(ctx, "code");
        const state = getSingleNonEmptyQueryParam(ctx, "state");
        if (code === null || state === null) {
          return ctx.json(
            { error: "Missing or invalid OAuth callback parameters" } satisfies ApiError,
            400,
          );
        }

        const rawStateCookie = readCookieValue(ctx.req.header("Cookie"), OAUTH_STATE_COOKIE_NAME);
        if (rawStateCookie === null) {
          return ctx.json({ error: "Missing OAuth state cookie" } satisfies ApiError, 400);
        }

        const statePayload = await decryptOAuthStateCookie(
          rawStateCookie,
          ctx.env.SESSION_SECRET,
          resolvedDependencies.now(),
        );
        if (statePayload === null || !isConstantTimeEqual(state, statePayload.state)) {
          return ctx.json({ error: "Invalid or expired OAuth state" } satisfies ApiError, 400);
        }

        const oauthCallbackUrl = `${getSiteOrigin(ctx.env)}${OAUTH_CALLBACK_PATH}`;
        let accessToken: string;
        try {
          accessToken = await exchangeOAuthCode(
            ctx.env,
            code,
            oauthCallbackUrl,
            resolvedDependencies.fetchFn,
          );
        } catch (error) {
          if (error instanceof GitHubApiError) {
            logWorkerError("oauth_code_exchange_failed", ctx.req.path, error);
            if (error.status === 401) {
              return ctx.json(
                { error: "GitHub OAuth authorization failed" } satisfies ApiError,
                401,
              );
            }
            return ctx.json(
              { error: "GitHub OAuth token exchange failed" } satisfies ApiError,
              502,
            );
          }
          throw error;
        }

        const encryptedSessionCookie = await encryptSessionToken(
          accessToken,
          ctx.env.SESSION_SECRET,
          resolvedDependencies.now(),
        );
        ctx.header(
          "Set-Cookie",
          buildSetCookieHeader(
            SESSION_COOKIE_NAME,
            encryptedSessionCookie,
            SESSION_MAX_AGE_SECONDS,
          ),
          { append: true },
        );
        return ctx.redirect(statePayload.returnTo, 302);
      })
      // 9. Current authenticated comment user
      .get("/api/comments/auth/me", async (ctx) => {
        ctx.header("Cache-Control", "no-store");

        const rawSessionCookie = readCookieValue(ctx.req.header("Cookie"), SESSION_COOKIE_NAME);
        if (rawSessionCookie === null) {
          return ctx.json({ authenticated: false, user: null } satisfies AuthMeResponse, 200);
        }

        const sessionPayload = await decryptSessionToken(
          rawSessionCookie,
          ctx.env.SESSION_SECRET,
          resolvedDependencies.now(),
        );
        if (sessionPayload === null) {
          ctx.header("Set-Cookie", buildClearCookieHeader(SESSION_COOKIE_NAME), { append: true });
          return ctx.json({ authenticated: false, user: null } satisfies AuthMeResponse, 200);
        }

        const userResult = await fetchGitHubUser(
          sessionPayload.accessToken,
          ctx.env.SITE_DOMAIN,
          resolvedDependencies.fetchFn,
        );
        if (userResult.ok) {
          return ctx.json(
            { authenticated: true, user: userResult.user } satisfies AuthMeResponse,
            200,
          );
        }

        if (userResult.isUnauthorized) {
          ctx.header("Set-Cookie", buildClearCookieHeader(SESSION_COOKIE_NAME), { append: true });
          return ctx.json({ authenticated: false, user: null } satisfies AuthMeResponse, 200);
        }

        return ctx.json({ error: "Failed to verify GitHub session" } satisfies ApiError, 502);
      })
      // 10. Comment logout
      .post("/api/comments/auth/logout", (ctx) => {
        ctx.header("Cache-Control", "no-store");
        ctx.header("Set-Cookie", buildClearCookieHeader(SESSION_COOKIE_NAME), { append: true });
        return ctx.body(null, 204);
      })
      // 11. Issue comments list API (legacy + GitHub merged)
      .get("/api/comments/:issueNumber", async (ctx) => {
        const issueNumber = parsePositiveInteger(ctx.req.param("issueNumber"));
        if (issueNumber === null) {
          return ctx.json({ error: "Post not found" } satisfies ApiError, 404);
        }

        const posts = await loadPosts(ctx.env, getWaitUntil(ctx));
        const post = posts.find((entry) => entry.issueNumber === issueNumber);
        if (post === undefined) {
          return ctx.json({ error: "Post not found" } satisfies ApiError, 404);
        }

        const comments: CommentItem[] = await readOrFetchJsonTtl({
          cache: getCache(),
          cacheKey: commentsCacheKey(ctx.env.GITHUB_REPO, issueNumber),
          ttlSeconds: COMMENTS_CACHE_TTL_SECONDS,
          fetcher: async () => {
            const githubComments = await fetchGitHubCommentsForIssue(
              ctx.env,
              issueNumber,
              resolvedDependencies.fetchFn,
            );
            return mergeAndSortComments(post.legacyComments, githubComments);
          },
          now: resolvedDependencies.now,
          inFlight: resolvedDependencies.inFlight,
        });

        ctx.header("Cache-Control", "no-cache");
        return ctx.json(comments, 200);
      })
      // 12. Create comment API
      .post(
        "/api/comments/:issueNumber",
        async (ctx, next) => {
          ctx.header("Cache-Control", "no-store");

          const issueNumber = parsePositiveInteger(ctx.req.param("issueNumber"));
          if (issueNumber === null) {
            return ctx.json({ error: "Post not found" } satisfies ApiError, 404);
          }

          const posts = await loadPosts(ctx.env, getWaitUntil(ctx));
          const hasMatchingPost = posts.some((entry) => entry.issueNumber === issueNumber);
          if (!hasMatchingPost) {
            return ctx.json({ error: "Post not found" } satisfies ApiError, 404);
          }

          const rawSessionCookie = readCookieValue(ctx.req.header("Cookie"), SESSION_COOKIE_NAME);
          if (rawSessionCookie === null) {
            return ctx.json({ error: "Authentication required" } satisfies ApiError, 401);
          }

          const sessionPayload = await decryptSessionToken(
            rawSessionCookie,
            ctx.env.SESSION_SECRET,
            resolvedDependencies.now(),
          );
          if (sessionPayload === null) {
            ctx.header("Set-Cookie", buildClearCookieHeader(SESSION_COOKIE_NAME), { append: true });
            return ctx.json({ error: "Authentication required" } satisfies ApiError, 401);
          }

          commentPostContexts.set(ctx.req.raw, {
            issueNumber,
            accessToken: sessionPayload.accessToken,
          });
          await next();
        },
        validator("json", (value, ctx) => {
          const parsed = valibot.safeParse(CreateCommentRequestSchema, value);
          if (!parsed.success) {
            ctx.header("Cache-Control", "no-store");
            return ctx.json({ error: "Invalid comment body" } satisfies ApiError, 400);
          }
          const validPayload: CreateCommentRequest = parsed.output;
          return validPayload;
        }),
        async (ctx) => {
          const authContext = commentPostContexts.get(ctx.req.raw);
          if (authContext === undefined) {
            throw new Error("Missing authenticated comment request context");
          }

          const { issueNumber, accessToken } = authContext;
          const payload = ctx.req.valid("json");

          let createdComment: CommentItem;
          try {
            createdComment = await createGitHubComment(
              ctx.env,
              accessToken,
              issueNumber,
              payload.body,
              resolvedDependencies.fetchFn,
            );
          } catch (error) {
            if (error instanceof GitHubAuthError) {
              ctx.header("Set-Cookie", buildClearCookieHeader(SESSION_COOKIE_NAME), {
                append: true,
              });
              return ctx.json({ error: "Authentication required" } satisfies ApiError, 401);
            }
            if (error instanceof GitHubApiError) {
              logWorkerError("github_comment_create_failed", ctx.req.path, error);
              return ctx.json(
                { error: "Failed to post comment to GitHub" } satisfies ApiError,
                502,
              );
            }
            throw error;
          }

          try {
            await invalidateCacheKey(
              getCache(),
              commentsCacheKey(ctx.env.GITHUB_REPO, issueNumber),
            );
          } catch (error) {
            logWorkerError("comments_cache_invalidation_failed", ctx.req.path, error);
          }

          return ctx.json(createdComment, 201);
        },
      )
      // 13. ACME v2 DNS-01 certificate issuance API
      .post("/api/acme", async (ctx) => {
        ctx.header("Cache-Control", "no-store");

        if (!verifyAcmeBearerAuth(ctx.req.header("Authorization"), ctx.env.ACME_API_TOKEN)) {
          ctx.header("WWW-Authenticate", "Bearer");
          return ctx.json({ error: "Unauthorized" } satisfies ApiError, 401);
        }

        const parsedDomains = parseAcmeDomainsQuery(new URL(ctx.req.url), ctx.env.ACME_ROOT_DOMAIN);
        if (!parsedDomains.ok) {
          return ctx.json({ error: parsedDomains.error } satisfies ApiError, 400);
        }

        try {
          const certificateBundle = await issueAcmeCertificate(ctx.env, parsedDomains.domains, {
            fetchFn: resolvedDependencies.fetchFn,
            sleep: resolvedDependencies.sleep,
          });
          return ctx.json(certificateBundle satisfies AcmeCertificateResponse, 200);
        } catch (error) {
          if (error instanceof AcmeUpstreamError) {
            logWorkerError("acme_issuance_failed", ctx.req.path, error);
            const message =
              error.service === "cloudflare_dns"
                ? "Cloudflare DNS API error during ACME issuance"
                : "ACME certificate issuance failed";
            return ctx.json({ error: message } satisfies ApiError, 502);
          }
          throw error;
        }
      })
      // 14. API 404 catch-alls
      .all("/api", (ctx) => ctx.json({ error: "Not found" } satisfies ApiError, 404))
      .all("/api/*", (ctx) => ctx.json({ error: "Not found" } satisfies ApiError, 404))
      // 15. Home HTML shell
      .get("/", (ctx) => {
        const site = getHtmlSiteConfig(ctx.env);
        return renderHtmlShell(ctx.env.ASSETS, site, buildHomeMeta(site));
      })
      // 16. Post detail HTML shell
      .get("/:year/:slug", async (ctx) => {
        const site = getHtmlSiteConfig(ctx.env);
        const year = ctx.req.param("year");
        const slug = ctx.req.param("slug");
        if (!isValidYear(year) || !isValidSlug(slug)) {
          return renderHtmlShell(ctx.env.ASSETS, site, buildNotFoundMeta(site));
        }

        const posts = await loadPosts(ctx.env, getWaitUntil(ctx));
        const post = posts.find((entry) => entry.year === year && entry.slug === slug);
        if (post === undefined) {
          return renderHtmlShell(ctx.env.ASSETS, site, buildNotFoundMeta(site));
        }

        return renderHtmlShell(ctx.env.ASSETS, site, buildPostMeta(post, site));
      })
      // 17. Year archive or standalone page HTML shell
      .get("/:segment", async (ctx) => {
        const site = getHtmlSiteConfig(ctx.env);
        const segment = ctx.req.param("segment");

        if (isValidYear(segment)) {
          const posts = await loadPosts(ctx.env, getWaitUntil(ctx));
          const hasPostsInYear = posts.some((entry) => entry.year === segment);
          return renderHtmlShell(
            ctx.env.ASSETS,
            site,
            hasPostsInYear ? buildYearMeta(segment, site) : buildNotFoundMeta(site),
          );
        }

        if (isValidPageSlug(segment)) {
          const pages = await loadPages(ctx.env, getWaitUntil(ctx));
          const page = pages.find((entry) => entry.slug === segment);
          return renderHtmlShell(
            ctx.env.ASSETS,
            site,
            page !== undefined ? buildPageMeta(page, site) : buildNotFoundMeta(site),
          );
        }

        return renderHtmlShell(ctx.env.ASSETS, site, buildNotFoundMeta(site));
      })
      // 18. Fallback HTML 404 shell
      .all("*", (ctx) => {
        const site = getHtmlSiteConfig(ctx.env);
        return renderHtmlShell(ctx.env.ASSETS, site, buildNotFoundMeta(site));
      })
  );
}

export const app = createWorkerApp();

export type AppType = typeof app;
