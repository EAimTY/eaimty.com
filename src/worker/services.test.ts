/**
 * Unit tests for Worker domain services: edge caching (`cache.ts`), GitHub GraphQL/REST client (`github.ts`), RSS 2.0 generation (`rss.ts`), and HTML metadata extraction/builders/rewriting (`html.ts`).
 *
 * # Coverage
 * - SWR & TTL cache behavior: fresh hits, minor multi-POP negative clock skew clamping (`cachedAtMs > nowMs`), stale hits with deduplicated `waitUntil` refreshes, concurrent cold-miss coalescing, expiry/corrupt-JSON recovery, `invalidateCacheKey`, and `refreshJsonWithSwr`.
 * - GitHub GraphQL cursor pagination, fail-fast integrity & protocol errors, deterministic post/page sorting, empty GitHub comment body acceptance, comment merging, deleted-user `ghost` mapping, and 401 auth errors.
 * - RSS 2.0 item capping, canonical URLs, RFC 2822 dates, XML escaping and illegal control-character stripping, and empty-feed `<lastBuildDate>` omission.
 * - Markdown description extraction, surrogate-safe truncation, route metadata builders for all 5 document route shapes, and `renderHtmlShell` rewriting via the shared test-only `HTMLRewriter` harness.
 */

import * as valibot from "valibot";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import {
  IssueProtocolError,
  type LegacyComment,
  RSS_MAX_ITEMS,
  serializePageIssueBody,
  serializePostIssueBody,
} from "../shared/index.ts";
import {
  CACHED_AT_HEADER,
  commentsCacheKey,
  type EdgeCacheStorage,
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
  ContentIntegrityError,
  createGitHubComment,
  type FetchFn,
  fetchGitHubCommentsForIssue,
  fetchPagesFromGitHub,
  fetchPostsFromGitHub,
  GitHubApiError,
  GitHubAuthError,
  type GitHubServerEnv,
  mergeAndSortComments,
  type StoredPost,
} from "./github.ts";
import {
  buildHomeMeta,
  buildNotFoundMeta,
  buildPageMeta,
  buildPostMeta,
  buildYearMeta,
  extractMarkdownDescription,
  type HtmlSiteConfig,
  renderHtmlShell,
} from "./html.ts";
import { renderRssFeed } from "./rss.ts";
import { type InstalledHtmlRewriterHandle, installTestHtmlRewriter } from "./test-html-rewriter.ts";

let htmlRewriterHandle: InstalledHtmlRewriterHandle | null = null;

beforeAll(() => {
  htmlRewriterHandle = installTestHtmlRewriter();
});

afterEach(() => {
  vi.restoreAllMocks();
});

afterAll(() => {
  htmlRewriterHandle?.restore();
  htmlRewriterHandle = null;
});

function createMemoryCache(): EdgeCacheStorage & { readonly entries: Map<string, Response> } {
  const entries = new Map<string, Response>();
  return {
    entries,
    async match(request: Request): Promise<Response | undefined> {
      const stored = entries.get(request.url);
      return stored === undefined ? undefined : stored.clone();
    },
    async put(request: Request, response: Response): Promise<void> {
      entries.set(request.url, response.clone());
    },
    async delete(request: Request): Promise<boolean> {
      return entries.delete(request.url);
    },
  };
}

function createDeferred<T>(): {
  readonly promise: Promise<T>;
  readonly resolve: (value: T) => void;
  readonly reject: (reason?: unknown) => void;
} {
  let resolveFn: (value: T) => void = () => undefined;
  let rejectFn: (reason?: unknown) => void = () => undefined;
  const promise = new Promise<T>((resolve, reject) => {
    resolveFn = resolve;
    rejectFn = reject;
  });
  return { promise, resolve: resolveFn, reject: rejectFn };
}

function jsonResponse(payload: unknown, status: number = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

const TEST_SITE_DOMAIN = "blog.example.com";

const TEST_SITE: HtmlSiteConfig = {
  origin: `https://${TEST_SITE_DOMAIN}`,
  title: "Example's Blog",
  description: "Example blog description",
  lang: "zh-CN",
};

const TEST_REPO = "example/blog";

const TEST_GITHUB_ENV: GitHubServerEnv = {
  GITHUB_REPO: TEST_REPO,
  GITHUB_TOKEN: "ghp_testToken",
  SITE_DOMAIN: TEST_SITE_DOMAIN,
};

describe("edge cache helpers (cache.ts)", () => {
  it("serves fresh hits directly from cache without calling fetcher", async () => {
    const cache = createMemoryCache();
    const inFlight = new Map<string, Promise<unknown>>();
    const key = postsCacheKey(TEST_REPO);
    let nowMs = 1_000_000;
    let fetchCount = 0;

    const first = await readOrFetchJsonWithSwr<string[]>({
      cache,
      cacheKey: key,
      ttlSeconds: 300,
      staleWindowSeconds: 3600,
      waitUntil: () => undefined,
      fetcher: async () => {
        fetchCount += 1;
        return ["v1"];
      },
      now: () => nowMs,
      inFlight,
    });
    expect(first).toEqual(["v1"]);
    expect(fetchCount).toBe(1);

    nowMs += 299_999;
    const second = await readOrFetchJsonWithSwr<string[]>({
      cache,
      cacheKey: key,
      ttlSeconds: 300,
      staleWindowSeconds: 3600,
      waitUntil: () => {
        throw new Error("waitUntil must not be called on a fresh hit");
      },
      fetcher: async () => {
        fetchCount += 1;
        return ["v2"];
      },
      now: () => nowMs,
      inFlight,
    });

    expect(second).toEqual(["v1"]);
    expect(fetchCount).toBe(1);
  });

  it("clamps minor multi-POP negative clock skew (cachedAtMs > nowMs) to age 0 and serves a fresh hit without evicting", async () => {
    const cache = createMemoryCache();
    const inFlight = new Map<string, Promise<unknown>>();
    const key = postsCacheKey(TEST_REPO);
    const writeTimeMs = 1_500_000;
    let fetchCount = 0;

    const seeded = await readOrFetchJsonWithSwr<string[]>({
      cache,
      cacheKey: key,
      ttlSeconds: 300,
      staleWindowSeconds: 3600,
      waitUntil: () => undefined,
      fetcher: async () => {
        fetchCount += 1;
        return ["written-on-ahead-pop"];
      },
      now: () => writeTimeMs,
      inFlight,
    });
    expect(seeded).toEqual(["written-on-ahead-pop"]);
    expect(fetchCount).toBe(1);

    // Simulate another POP whose wall clock lags 5 seconds behind the writer POP.
    const skewedReadTimeMs = writeTimeMs - 5_000;
    const skewedHit = await readOrFetchJsonWithSwr<string[]>({
      cache,
      cacheKey: key,
      ttlSeconds: 300,
      staleWindowSeconds: 3600,
      waitUntil: () => {
        throw new Error("waitUntil must not be called on negative-skew fresh hit");
      },
      fetcher: async () => {
        fetchCount += 1;
        return ["unexpected-refetch"];
      },
      now: () => skewedReadTimeMs,
      inFlight,
    });

    expect(skewedHit).toEqual(["written-on-ahead-pop"]);
    expect(fetchCount).toBe(1);
    const storedEntry = await cache.match(new Request(key));
    expect(storedEntry?.headers.get(CACHED_AT_HEADER)).toBe(String(writeTimeMs));
  });

  it("serves stale hits immediately and schedules one deduplicated waitUntil refresh that updates cache", async () => {
    const cache = createMemoryCache();
    const inFlight = new Map<string, Promise<unknown>>();
    const key = pagesCacheKey(TEST_REPO);
    let nowMs = 2_000_000;

    // Seed cache at t = 2_000_000
    await readOrFetchJsonWithSwr<string[]>({
      cache,
      cacheKey: key,
      ttlSeconds: 300,
      staleWindowSeconds: 3600,
      waitUntil: () => undefined,
      fetcher: async () => ["stale-v1"],
      now: () => nowMs,
      inFlight,
    });

    // Advance into the stale window: 300s <= age < 3900s
    nowMs += 300_000;
    const deferredRefresh = createDeferred<string[]>();
    let refreshFetchCount = 0;
    const backgroundTasks: Promise<unknown>[] = [];

    const readStale = () =>
      readOrFetchJsonWithSwr<string[]>({
        cache,
        cacheKey: key,
        ttlSeconds: 300,
        staleWindowSeconds: 3600,
        waitUntil: (task) => {
          backgroundTasks.push(task);
        },
        fetcher: () => {
          refreshFetchCount += 1;
          return deferredRefresh.promise;
        },
        now: () => nowMs,
        inFlight,
      });

    // Two concurrent stale reads both return stale value immediately with one upstream refresh.
    const [firstStale, secondStale] = await Promise.all([readStale(), readStale()]);
    expect(firstStale).toEqual(["stale-v1"]);
    expect(secondStale).toEqual(["stale-v1"]);
    expect(refreshFetchCount).toBe(1);
    expect(backgroundTasks.length).toBe(2);

    deferredRefresh.resolve(["fresh-v2"]);
    await Promise.all(backgroundTasks);
    expect(inFlight.size).toBe(0);

    // Subsequent read sees the freshly populated v2 value without fetching again.
    let subsequentFetchCount = 0;
    const afterRefresh = await readOrFetchJsonWithSwr<string[]>({
      cache,
      cacheKey: key,
      ttlSeconds: 300,
      staleWindowSeconds: 3600,
      waitUntil: () => {
        throw new Error("Expected fresh cache hit after SWR refresh");
      },
      fetcher: async () => {
        subsequentFetchCount += 1;
        return ["should-not-run"];
      },
      now: () => nowMs + 1_000,
      inFlight,
    });

    expect(afterRefresh).toEqual(["fresh-v2"]);
    expect(subsequentFetchCount).toBe(0);
  });

  it("coalesces concurrent cold misses into a single upstream fetcher call", async () => {
    const cache = createMemoryCache();
    const inFlight = new Map<string, Promise<unknown>>();
    const key = rssCacheKey(TEST_REPO, TEST_SITE);
    expect(key).not.toBe(
      rssCacheKey(TEST_REPO, { ...TEST_SITE, origin: "https://other.example.com" }),
    );
    expect(key).not.toBe(rssCacheKey(TEST_REPO, { ...TEST_SITE, title: "Other Title" }));
    expect(key).not.toBe(
      rssCacheKey(TEST_REPO, { ...TEST_SITE, description: "Other Description" }),
    );
    const deferred = createDeferred<string>();
    let fetchCount = 0;

    const callOptions = {
      cache,
      cacheKey: key,
      ttlSeconds: 300,
      staleWindowSeconds: 3600,
      waitUntil: () => undefined,
      contentType: "application/rss+xml; charset=utf-8",
      fetcher: () => {
        fetchCount += 1;
        return deferred.promise;
      },
      now: () => 5_000_000,
      inFlight,
    };

    const p1 = readOrFetchTextWithSwr(callOptions);
    const p2 = readOrFetchTextWithSwr(callOptions);
    const p3 = readOrFetchTextWithSwr(callOptions);

    deferred.resolve("<rss>fresh</rss>");
    const results = await Promise.all([p1, p2, p3]);

    expect(results).toEqual(["<rss>fresh</rss>", "<rss>fresh</rss>", "<rss>fresh</rss>"]);
    expect(fetchCount).toBe(1);
    expect(inFlight.size).toBe(0);
  });

  it("refreshes in foreground when cached entry is past ttl + staleWindow or contains corrupt JSON", async () => {
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const cache = createMemoryCache();
    const inFlight = new Map<string, Promise<unknown>>();
    const key = postsCacheKey(TEST_REPO);
    let nowMs = 10_000_000;

    // Seed entry at t = 10_000_000
    await readOrFetchJsonWithSwr<string[]>({
      cache,
      cacheKey: key,
      ttlSeconds: 60,
      staleWindowSeconds: 120,
      waitUntil: () => undefined,
      fetcher: async () => ["initial"],
      now: () => nowMs,
      inFlight,
    });

    // Advance past ttl + staleWindow (180s)
    nowMs += 180_000;
    const afterExpiry = await readOrFetchJsonWithSwr<string[]>({
      cache,
      cacheKey: key,
      ttlSeconds: 60,
      staleWindowSeconds: 120,
      waitUntil: () => {
        throw new Error("Expired entry must refresh in foreground, not waitUntil");
      },
      fetcher: async () => ["after-expiry"],
      now: () => nowMs,
      inFlight,
    });
    expect(afterExpiry).toEqual(["after-expiry"]);

    // Inject corrupt JSON payload under a fresh timestamp
    await cache.put(
      new Request(key),
      new Response("{corrupt-json", {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          [CACHED_AT_HEADER]: String(nowMs),
        },
      }),
    );

    const afterCorruptJson = await readOrFetchJsonWithSwr<string[]>({
      cache,
      cacheKey: key,
      ttlSeconds: 60,
      staleWindowSeconds: 120,
      waitUntil: () => undefined,
      fetcher: async () => ["recovered-from-corrupt"],
      now: () => nowMs + 1_000,
      inFlight,
    });
    expect(afterCorruptJson).toEqual(["recovered-from-corrupt"]);
    expect(errorSpy).toHaveBeenCalled();
  });

  it("removes cached entries via invalidateCacheKey so the next TTL read fetches fresh data", async () => {
    const cache = createMemoryCache();
    const inFlight = new Map<string, Promise<unknown>>();
    const key = commentsCacheKey(TEST_REPO, 1);
    expect(key).toBe("https://cache.blog.internal/v1/repos/example%2Fblog/issues/1/comments");
    let version = 0;

    const read = () =>
      readOrFetchJsonTtl<string[]>({
        cache,
        cacheKey: key,
        ttlSeconds: 60,
        fetcher: async () => {
          version += 1;
          return [`comment-v${version}`];
        },
        now: () => 20_000_000,
        inFlight,
      });

    expect(await read()).toEqual(["comment-v1"]);
    expect(await read()).toEqual(["comment-v1"]);

    await invalidateCacheKey(cache, key);

    expect(await read()).toEqual(["comment-v2"]);
  });

  it("refreshJsonWithSwr bypasses stale entries, writes fresh timestamps, and coalesces with in-flight SWR refreshes", async () => {
    const cache = createMemoryCache();
    const inFlight = new Map<string, Promise<unknown>>();
    const key = postsCacheKey(TEST_REPO);
    let nowMs = 30_000_000;

    await readOrFetchJsonWithSwr<string[]>({
      cache,
      cacheKey: key,
      ttlSeconds: 300,
      staleWindowSeconds: 3600,
      waitUntil: () => undefined,
      fetcher: async () => ["v1"],
      now: () => nowMs,
      inFlight,
    });

    // Advance into the stale window; start an SWR background refresh, then join it via refreshJsonWithSwr.
    nowMs += 350_000;
    const deferredRefresh = createDeferred<string[]>();
    let fetchCount = 0;
    const backgroundTasks: Promise<unknown>[] = [];

    const staleValue = await readOrFetchJsonWithSwr<string[]>({
      cache,
      cacheKey: key,
      ttlSeconds: 300,
      staleWindowSeconds: 3600,
      waitUntil: (task) => {
        backgroundTasks.push(task);
      },
      fetcher: () => {
        fetchCount += 1;
        return deferredRefresh.promise;
      },
      now: () => nowMs,
      inFlight,
    });
    expect(staleValue).toEqual(["v1"]);
    expect(fetchCount).toBe(1);

    const directRefreshPromise = refreshJsonWithSwr<string[]>({
      cache,
      cacheKey: key,
      ttlSeconds: 300,
      staleWindowSeconds: 3600,
      fetcher: async () => {
        fetchCount += 1;
        return ["duplicate-should-not-run"];
      },
      now: () => nowMs,
      inFlight,
    });
    expect(fetchCount).toBe(1);

    deferredRefresh.resolve(["v2"]);
    expect(await directRefreshPromise).toEqual(["v2"]);
    await Promise.all(backgroundTasks);
    expect(inFlight.size).toBe(0);

    const cachedEntry = await cache.match(new Request(key));
    expect(cachedEntry?.headers.get(CACHED_AT_HEADER)).toBe(String(nowMs));
    expect(await cachedEntry?.json()).toEqual(["v2"]);
  });
});

describe("GitHub client (github.ts)", () => {
  it("cursor-paginates across 2 GraphQL pages and sorts posts descending by date then issueNumber", async () => {
    const observedCursors: (string | null)[] = [];

    const fetchFn: FetchFn = async (input, init) => {
      const url =
        typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      expect(url).toBe("https://api.github.com/graphql");

      const bodyText = typeof init?.body === "string" ? init.body : "";
      const parsedBody: unknown = JSON.parse(bodyText);
      const parsedReq = valibot.parse(
        valibot.object({
          variables: valibot.object({
            cursor: valibot.nullable(valibot.string()),
          }),
        }),
        parsedBody,
      );
      observedCursors.push(parsedReq.variables.cursor);

      if (parsedReq.variables.cursor === null) {
        return jsonResponse({
          data: {
            repository: {
              issues: {
                nodes: [
                  {
                    number: 10,
                    title: "Older Post",
                    body: serializePostIssueBody(
                      { date: "2024-03-10", slug: "older-post", legacy_comments: [] },
                      "Old body",
                    ),
                    labels: { nodes: [{ name: "post" }] },
                  },
                  {
                    number: 12,
                    title: "Same Day Lower Issue",
                    body: serializePostIssueBody(
                      { date: "2025-05-01", slug: "same-day-a", legacy_comments: [] },
                      "Body A",
                    ),
                    labels: { nodes: [{ name: "post" }] },
                  },
                ],
                pageInfo: { hasNextPage: true, endCursor: "cursor-page-1" },
              },
            },
          },
        });
      }

      return jsonResponse({
        data: {
          repository: {
            issues: {
              nodes: [
                {
                  number: 15,
                  title: "Same Day Higher Issue",
                  body: serializePostIssueBody(
                    { date: "2025-05-01", slug: "same-day-b", legacy_comments: [] },
                    "Body B",
                  ),
                  labels: { nodes: [{ name: "post" }] },
                },
                {
                  number: 20,
                  title: "Newest Post",
                  body: serializePostIssueBody(
                    { date: "2025-06-15", slug: "newest-post", legacy_comments: [] },
                    "Newest body",
                  ),
                  labels: { nodes: [{ name: "post" }] },
                },
              ],
              pageInfo: { hasNextPage: false, endCursor: null },
            },
          },
        },
      });
    };

    const posts = await fetchPostsFromGitHub(TEST_GITHUB_ENV, fetchFn);

    expect(observedCursors).toEqual([null, "cursor-page-1"]);
    expect(
      posts.map((post) => ({ issueNumber: post.issueNumber, date: post.date, slug: post.slug })),
    ).toEqual([
      { issueNumber: 20, date: "2025-06-15", slug: "newest-post" },
      { issueNumber: 15, date: "2025-05-01", slug: "same-day-b" },
      { issueNumber: 12, date: "2025-05-01", slug: "same-day-a" },
      { issueNumber: 10, date: "2024-03-10", slug: "older-post" },
    ]);
  });

  it("sorts pages ascending by weight then ascending by issueNumber", async () => {
    const fetchFn: FetchFn = async () =>
      jsonResponse({
        data: {
          repository: {
            issues: {
              nodes: [
                {
                  number: 8,
                  title: "Links",
                  body: serializePageIssueBody({ slug: "links", weight: 20 }, "Links body"),
                  labels: { nodes: [{ name: "page" }] },
                },
                {
                  number: 5,
                  title: "Projects",
                  body: serializePageIssueBody({ slug: "projects", weight: 10 }, "Projects body"),
                  labels: { nodes: [{ name: "page" }] },
                },
                {
                  number: 3,
                  title: "About",
                  body: serializePageIssueBody({ slug: "about", weight: 10 }, "About body"),
                  labels: { nodes: [{ name: "page" }] },
                },
              ],
              pageInfo: { hasNextPage: false, endCursor: null },
            },
          },
        },
      });

    const pages = await fetchPagesFromGitHub(TEST_GITHUB_ENV, fetchFn);
    expect(
      pages.map((page) => ({
        slug: page.slug,
        weight: page.weight,
        issueNumber: page.issueNumber,
      })),
    ).toEqual([
      { slug: "about", weight: 10, issueNumber: 3 },
      { slug: "projects", weight: 10, issueNumber: 5 },
      { slug: "links", weight: 20, issueNumber: 8 },
    ]);
  });

  it("fails fast with ContentIntegrityError on dual-labeled issues, duplicate post (year, slug), and duplicate page slug", async () => {
    const dualLabeledFetch: FetchFn = async () =>
      jsonResponse({
        data: {
          repository: {
            issues: {
              nodes: [
                {
                  number: 42,
                  title: "Ambiguous",
                  body: serializePostIssueBody(
                    { date: "2025-01-01", slug: "ambiguous", legacy_comments: [] },
                    "Body",
                  ),
                  labels: { nodes: [{ name: "post" }, { name: "PAGE" }] },
                },
              ],
              pageInfo: { hasNextPage: false, endCursor: null },
            },
          },
        },
      });

    await expect(fetchPostsFromGitHub(TEST_GITHUB_ENV, dualLabeledFetch)).rejects.toThrow(
      ContentIntegrityError,
    );
    await expect(fetchPagesFromGitHub(TEST_GITHUB_ENV, dualLabeledFetch)).rejects.toThrow(
      ContentIntegrityError,
    );

    const duplicatePostRouteFetch: FetchFn = async () =>
      jsonResponse({
        data: {
          repository: {
            issues: {
              nodes: [
                {
                  number: 1,
                  title: "First",
                  body: serializePostIssueBody(
                    { date: "2025-01-01", slug: "dup-slug", legacy_comments: [] },
                    "Body 1",
                  ),
                  labels: { nodes: [{ name: "post" }] },
                },
                {
                  number: 2,
                  title: "Second",
                  body: serializePostIssueBody(
                    { date: "2025-11-30", slug: "dup-slug", legacy_comments: [] },
                    "Body 2",
                  ),
                  labels: { nodes: [{ name: "post" }] },
                },
              ],
              pageInfo: { hasNextPage: false, endCursor: null },
            },
          },
        },
      });

    await expect(fetchPostsFromGitHub(TEST_GITHUB_ENV, duplicatePostRouteFetch)).rejects.toThrow(
      ContentIntegrityError,
    );

    const duplicatePageSlugFetch: FetchFn = async () =>
      jsonResponse({
        data: {
          repository: {
            issues: {
              nodes: [
                {
                  number: 11,
                  title: "About A",
                  body: serializePageIssueBody({ slug: "about", weight: 1 }, "A"),
                  labels: { nodes: [{ name: "page" }] },
                },
                {
                  number: 12,
                  title: "About B",
                  body: serializePageIssueBody({ slug: "about", weight: 2 }, "B"),
                  labels: { nodes: [{ name: "page" }] },
                },
              ],
              pageInfo: { hasNextPage: false, endCursor: null },
            },
          },
        },
      });

    await expect(fetchPagesFromGitHub(TEST_GITHUB_ENV, duplicatePageSlugFetch)).rejects.toThrow(
      ContentIntegrityError,
    );
  });

  it("fails fast with IssueProtocolError on malformed issue frontmatter", async () => {
    const malformedFetch: FetchFn = async () =>
      jsonResponse({
        data: {
          repository: {
            issues: {
              nodes: [
                {
                  number: 77,
                  title: "Broken Post",
                  body: "Missing frontmatter header completely",
                  labels: { nodes: [{ name: "post" }] },
                },
              ],
              pageInfo: { hasNextPage: false, endCursor: null },
            },
          },
        },
      });

    await expect(fetchPostsFromGitHub(TEST_GITHUB_ENV, malformedFetch)).rejects.toThrow(
      IssueProtocolError,
    );
  });

  it("paginates GitHub comments, maps deleted author null to ghost, and merges chronologically with legacy comments", async () => {
    let callCount = 0;
    const fetchFn: FetchFn = async () => {
      callCount += 1;
      if (callCount === 1) {
        return jsonResponse({
          data: {
            repository: {
              issue: {
                comments: {
                  nodes: [
                    {
                      databaseId: 502,
                      id: "IC_502",
                      createdAt: "2025-05-03T10:00:00Z",
                      body: "Deleted user comment",
                      author: null,
                    },
                  ],
                  pageInfo: { hasNextPage: true, endCursor: "c1" },
                },
              },
            },
          },
        });
      }
      return jsonResponse({
        data: {
          repository: {
            issue: {
              comments: {
                nodes: [
                  {
                    databaseId: 501,
                    id: "IC_501",
                    createdAt: "2025-05-02T12:00:00Z",
                    body: "Same-timestamp GitHub comment",
                    author: {
                      login: "octocat",
                      avatarUrl: "https://avatars.githubusercontent.com/u/583231?v=4",
                      url: "https://github.com/octocat",
                    },
                  },
                ],
                pageInfo: { hasNextPage: false, endCursor: null },
              },
            },
          },
        },
      });
    };

    const githubComments = await fetchGitHubCommentsForIssue(TEST_GITHUB_ENV, 10, fetchFn);
    expect(callCount).toBe(2);

    const legacyComments: readonly LegacyComment[] = [
      {
        user: {
          login: "legacy-bob",
          avatar_url: "https://secure.gravatar.com/avatar/bob?d=retro",
          html_url: null,
        },
        created_at: "2025-05-02T12:00:00Z",
        body: "Same-timestamp legacy comment",
      },
      {
        user: {
          login: "legacy-alice",
          avatar_url: "https://secure.gravatar.com/avatar/alice?d=retro",
          html_url: "http://alice.example.com",
        },
        created_at: "2025-05-01T08:00:00Z",
        body: "Earliest legacy comment",
      },
    ];

    const merged = mergeAndSortComments(legacyComments, githubComments);
    expect(
      merged.map((comment) => ({
        id: comment.id,
        source: comment.source,
        login: comment.user.login,
      })),
    ).toEqual([
      { id: "legacy-1", source: "legacy", login: "legacy-alice" },
      { id: "legacy-0", source: "legacy", login: "legacy-bob" },
      { id: "github-501", source: "github", login: "octocat" },
      { id: "github-502", source: "github", login: "ghost" },
    ]);

    const ghostComment = merged[3];
    expect(ghostComment?.user).toEqual({
      login: "ghost",
      avatarUrl: "https://avatars.githubusercontent.com/u/10137?v=4",
      htmlUrl: "https://github.com/ghost",
    });
  });

  it("accepts an empty GitHub comment body without breaking the issue's comments", async () => {
    const fetchFn: FetchFn = async () =>
      jsonResponse({
        data: {
          repository: {
            issue: {
              comments: {
                nodes: [
                  {
                    databaseId: 601,
                    id: "IC_601",
                    createdAt: "2025-05-01T10:00:00Z",
                    body: "",
                    author: {
                      login: "octocat",
                      avatarUrl: "https://avatars.githubusercontent.com/u/583231?v=4",
                      url: "https://github.com/octocat",
                    },
                  },
                  {
                    databaseId: 602,
                    id: "IC_602",
                    createdAt: "2025-05-01T11:00:00Z",
                    body: "Follow-up comment",
                    author: {
                      login: "alice",
                      avatarUrl: "https://avatars.githubusercontent.com/u/12345?v=4",
                      url: "https://github.com/alice",
                    },
                  },
                ],
                pageInfo: { hasNextPage: false, endCursor: null },
              },
            },
          },
        },
      });

    const comments = await fetchGitHubCommentsForIssue(TEST_GITHUB_ENV, 10, fetchFn);
    expect(comments).toEqual([
      {
        id: "github-601",
        source: "github",
        user: {
          login: "octocat",
          avatarUrl: "https://avatars.githubusercontent.com/u/583231?v=4",
          htmlUrl: "https://github.com/octocat",
        },
        createdAt: "2025-05-01T10:00:00Z",
        body: "",
      },
      {
        id: "github-602",
        source: "github",
        user: {
          login: "alice",
          avatarUrl: "https://avatars.githubusercontent.com/u/12345?v=4",
          htmlUrl: "https://github.com/alice",
        },
        createdAt: "2025-05-01T11:00:00Z",
        body: "Follow-up comment",
      },
    ]);
  });

  it("guards against GraphQL errors, pagination cursor loops, and 401 comment mutations", async () => {
    const graphQlErrorFetch: FetchFn = async () =>
      jsonResponse({ errors: [{ message: "Bad credentials" }] });
    await expect(fetchPostsFromGitHub(TEST_GITHUB_ENV, graphQlErrorFetch)).rejects.toThrow(
      GitHubApiError,
    );

    const repeatedCursorFetch: FetchFn = async () =>
      jsonResponse({
        data: {
          repository: {
            issues: {
              nodes: [],
              pageInfo: { hasNextPage: true, endCursor: "stuck-cursor" },
            },
          },
        },
      });
    await expect(fetchPostsFromGitHub(TEST_GITHUB_ENV, repeatedCursorFetch)).rejects.toThrow(
      GitHubApiError,
    );

    const unauthorizedCreateFetch: FetchFn = async () =>
      new Response(JSON.stringify({ message: "Requires authentication" }), { status: 401 });
    await expect(
      createGitHubComment(TEST_GITHUB_ENV, "ghu_revoked", 10, "Hello", unauthorizedCreateFetch),
    ).rejects.toThrow(GitHubAuthError);
  });
});

describe("RSS 2.0 renderer (rss.ts)", () => {
  function makePost(index: number, overrides: Partial<StoredPost> = {}): StoredPost {
    const day = String(Math.max(1, Math.min(28, 28 - (index % 28)))).padStart(2, "0");
    return {
      issueNumber: 100 - index,
      title: `Post #${index}`,
      date: `2025-05-${day}`,
      year: "2025",
      slug: `post-${index}`,
      body: `Paragraph for post **${index}**.`,
      legacyComments: [],
      ...overrides,
    };
  }

  it("caps output at RSS_MAX_ITEMS (20), emits canonical URLs without trailing slashes, and formats RFC 2822 UTC dates", () => {
    const posts: StoredPost[] = Array.from({ length: 25 }, (_, index) =>
      makePost(index, {
        date: index === 0 ? "2025-06-01" : "2025-05-01",
      }),
    );

    const xml = renderRssFeed(posts, TEST_SITE);
    const itemMatches = xml.match(/<item>/g) ?? [];
    expect(itemMatches.length).toBe(RSS_MAX_ITEMS);
    expect(xml).toContain(`<link>${TEST_SITE.origin}</link>`);
    expect(xml).toContain(
      `<atom:link href="${TEST_SITE.origin}/rss.xml" rel="self" type="application/rss+xml"/>`,
    );
    expect(xml).toContain("<lastBuildDate>Sun, 01 Jun 2025 00:00:00 GMT</lastBuildDate>");
    expect(xml).toContain(`<link>${TEST_SITE.origin}/2025/post-0</link>`);
    expect(xml).toContain(`<guid isPermaLink="true">${TEST_SITE.origin}/2025/post-0</guid>`);
    expect(xml).toContain("<pubDate>Sun, 01 Jun 2025 00:00:00 GMT</pubDate>");
    expect(xml).not.toContain("/2025/post-20");
    expect(xml).not.toContain(`${TEST_SITE.origin}/</link>`);
  });

  it("escapes XML special characters and strips illegal XML 1.0 control characters", () => {
    const post = makePost(0, {
      title: "A & B <script>\u0000\u0008\u000b\u000c\u001f\ufffe\uffffTitle",
      body: "Hello & **world** <tag>\u0000\tkept-tab\nkept-newline",
    });

    const xml = renderRssFeed([post], TEST_SITE);
    expect(xml).toContain("<title>A &amp; B &lt;script&gt;Title</title>");
    // Markdown renders `&` to HTML `&amp;`, which XML escaping then encodes as `&amp;amp;`.
    expect(xml).toContain("&lt;p&gt;Hello &amp;amp; &lt;strong&gt;world&lt;/strong&gt;");
    expect(xml).toContain("\tkept-tab");

    for (let index = 0; index < xml.length; index += 1) {
      const code = xml.charCodeAt(index);
      const isIllegalXmlChar =
        code <= 0x08 ||
        code === 0x0b ||
        code === 0x0c ||
        (code >= 0x0e && code <= 0x1f) ||
        code === 0xfffe ||
        code === 0xffff;
      expect(isIllegalXmlChar, `unexpected illegal XML code unit 0x${code.toString(16)}`).toBe(
        false,
      );
    }
  });

  it("omits <lastBuildDate> when posts list is empty", () => {
    const xml = renderRssFeed([], TEST_SITE);
    expect(xml).toContain(`<title>${TEST_SITE.title}</title>`);
    expect(xml).toContain(`<description>${TEST_SITE.description}</description>`);
    expect(xml).not.toContain("<lastBuildDate>");
    expect(xml).not.toContain("<item>");
  });
});

describe("HTML metadata extraction and builders (html.ts)", () => {
  it("strips Markdown syntax, <!--more-->, code fences, and images, truncates cleanly, and preserves surrogate pairs", () => {
    const markdown = [
      "<!--more-->",
      "# Heading Title",
      "",
      "![banner](https://example.com/banner.png)",
      "```ts",
      "const hidden = 'should not appear in description';",
      "```",
      "> Quoted **bold** and *italic* with `inlineCode` and [a link](https://example.com) plus <span>HTML</span>.",
    ].join("\n");

    const extracted = extractMarkdownDescription(markdown, TEST_SITE.description);
    expect(extracted).toBe(
      "Heading Title Quoted bold and italic with inlineCode and a link plus HTML .",
    );
    expect(extracted).not.toContain("<!--more-->");
    expect(extracted).not.toContain("should not appear");
    expect(extracted).not.toContain("banner");

    // Word-boundary truncation
    const longText = "Alpha beta gamma delta epsilon zeta eta theta iota kappa";
    const truncated = extractMarkdownDescription(longText, TEST_SITE.description, 25);
    expect(truncated.length).toBeLessThanOrEqual(25);
    expect(truncated.endsWith("…")).toBe(true);
    expect(truncated).toBe("Alpha beta gamma delta…");

    // Surrogate-pair safety (🚀 is two UTF-16 code units: 0xD83D 0xDE80)
    const withEmoji = "abc🚀def";
    const emojiTruncated = extractMarkdownDescription(withEmoji, TEST_SITE.description, 5);
    expect(emojiTruncated).toBe("abc…");
    // Ensure no unpaired high surrogate at the end before ellipsis
    for (let index = 0; index < emojiTruncated.length; index += 1) {
      const code = emojiTruncated.charCodeAt(index);
      expect(code >= 0xd800 && code <= 0xdbff).toBe(false);
    }

    // Fallback to configured site description when nothing visible remains
    expect(
      extractMarkdownDescription(
        "<!--more-->\n```\ncode only\n```\n![img](https://a.test/x.png)",
        TEST_SITE.description,
      ),
    ).toBe(TEST_SITE.description);
  });

  it("builds exact document metadata for home, year, post, page, and 404 routes", () => {
    expect(buildHomeMeta(TEST_SITE)).toEqual({
      title: TEST_SITE.title,
      description: TEST_SITE.description,
      canonicalUrl: TEST_SITE.origin,
      ogType: "website",
      status: 200,
    });

    expect(buildYearMeta("2025", TEST_SITE)).toEqual({
      title: `Posts in 2025 - ${TEST_SITE.title}`,
      description: `Posts published in 2025 on ${TEST_SITE.title}`,
      canonicalUrl: `${TEST_SITE.origin}/2025`,
      ogType: "website",
      status: 200,
    });

    expect(
      buildPostMeta(
        {
          title: "Hello Worker",
          year: "2025",
          slug: "hello-worker",
          body: "Intro paragraph with **formatting**.",
        },
        TEST_SITE,
      ),
    ).toEqual({
      title: `Hello Worker - ${TEST_SITE.title}`,
      description: "Intro paragraph with formatting.",
      canonicalUrl: `${TEST_SITE.origin}/2025/hello-worker`,
      ogType: "article",
      status: 200,
    });

    expect(
      buildPageMeta(
        {
          title: "About",
          slug: "about",
          body: "Standalone *about* page.",
        },
        TEST_SITE,
      ),
    ).toEqual({
      title: `About - ${TEST_SITE.title}`,
      description: "Standalone about page.",
      canonicalUrl: `${TEST_SITE.origin}/about`,
      ogType: "website",
      status: 200,
    });

    expect(buildNotFoundMeta(TEST_SITE)).toEqual({
      title: `Not Found - ${TEST_SITE.title}`,
      description: TEST_SITE.description,
      canonicalUrl: null,
      ogType: "website",
      status: 404,
    });
  });

  it("renderHtmlShell rewrites html lang, injects RSS link and og:site_name, escapes untrusted metadata, and fails fast when /index.html asset is not 200", async () => {
    const brokenAssets: Fetcher = {
      async fetch(): Promise<Response> {
        return new Response("Missing", { status: 404 });
      },
      connect(): never {
        throw new Error("connect not implemented in test stub");
      },
    };

    await expect(
      renderHtmlShell(brokenAssets, TEST_SITE, buildHomeMeta(TEST_SITE)),
    ).rejects.toThrow("Failed to fetch HTML shell asset /index.html (HTTP 404)");

    const htmlAssets: Fetcher = {
      async fetch(): Promise<Response> {
        return new Response(
          '<!doctype html><html><head><meta name="description" content="" /><title></title></head><body></body></html>',
          { status: 200, headers: { "Content-Type": "text/html; charset=utf-8" } },
        );
      },
      connect(): never {
        throw new Error("connect not implemented in test stub");
      },
    };

    const beforeTransformCount = htmlRewriterHandle?.getTransformCount() ?? 0;
    const meta = buildPostMeta(
      {
        title: 'A & B <script>"xss"</script>',
        year: "2025",
        slug: "xss-test",
        body: 'Body with "quotes" & <tags> and $& replacement chars',
      },
      TEST_SITE,
    );
    const response = await renderHtmlShell(htmlAssets, TEST_SITE, meta);
    expect(response.status).toBe(200);
    const html = await response.text();
    if (htmlRewriterHandle?.isInstalled) {
      expect(htmlRewriterHandle.getTransformCount()).toBeGreaterThan(beforeTransformCount);
    }
    expect(html).toContain(`<html lang="${TEST_SITE.lang}">`);
    expect(html).toContain(
      '<link rel="alternate" type="application/rss+xml" title="Example&#39;s Blog" href="/rss.xml" />',
    );
    expect(html).toContain('<meta property="og:site_name" content="Example&#39;s Blog" />');
    expect(html).toContain(
      `<title>A &amp; B &lt;script&gt;"xss"&lt;/script&gt; - ${TEST_SITE.title}</title>`,
    );
    expect(html).toContain(
      '<meta property="og:title" content="A &amp; B &lt;script&gt;&quot;xss&quot;&lt;/script&gt; - Example&#39;s Blog" />',
    );
    expect(html).toContain(
      '<meta name="description" content="Body with &quot;quotes&quot; &amp; and $&amp; replacement chars" />',
    );
    expect(html).not.toContain("<script>");
  });
});
