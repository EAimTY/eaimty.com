/**
 * Cloudflare Edge Cache helpers implementing stale-while-revalidate (SWR), strict TTL caching, and per-isolate in-flight Promise deduplication.
 *
 * # Contracts
 * - All cache keys live under the internal namespace `https://cache.eaimty.internal/v1/...` with independent keys for posts, pages, RSS XML, and per-issue comments.
 * - Cached responses store their write timestamp in `X-Cached-At` (epoch milliseconds) and set `Cache-Control: public, max-age=...` to the full retention window (`ttlSeconds + staleWindowSeconds` for SWR, `ttlSeconds` for strict TTL).
 * - Entry age is clamped via `Math.max(0, nowMs - cachedAtMs)` so minor multi-POP clock skew treats a newly written entry as fresh instead of triggering an unnecessary re-fetch.
 * - Fresh hits (`ageMs < ttlSeconds * 1000`) return immediately without calling `fetcher`.
 * - Stale SWR hits (`ttlSeconds * 1000 <= ageMs < (ttlSeconds + staleWindowSeconds) * 1000`) return the cached value immediately and schedule a deduplicated refresh via `waitUntil`.
 * - Cache misses, expired entries, and unreadable/corrupt storage responses await a deduplicated refresh and write the newly fetched payload back to edge cache.
 * - `refreshJsonWithSwr` bypasses cached reads to run (or join) a deduplicated upstream JSON refresh and update the SWR cache entry directly, preventing derived caches (such as RSS XML) from stamping stale upstream data with a fresh timestamp.
 * - All cache helpers require explicit `now`, `inFlight`, and (for text caches) `contentType` options with zero optional properties.
 *
 * # Trust Boundary
 * - `caches.default` entries under `CACHE_KEY_ORIGIN` are written exclusively by this Worker after external inputs have already been validated at the GitHub/HTTP boundary. Cache hits MUST NOT re-validate stored JSON shapes with Valibot; bump the `/v1` key version prefix in `CACHE_KEY_ORIGIN` whenever changing a cached payload shape.
 * - `parseTrustedCacheJson` confines the single internal `JSON.parse` cast and runs inside `readCachedEntry`'s `try/catch` so truncated or corrupt edge storage responses degrade cleanly to a cache miss without throwing.
 * - `getTrustedInFlightRefresh` confines the single same-isolate `inFlight` lookup cast so coalesced followers receive the leader's in-memory value directly with zero re-parsing.
 *
 * # Concurrency & Error Semantics
 * - Concurrent refreshes for the same `cacheKey` within an isolate share a single in-flight Promise stored in `inFlight` and always clean up in `finally`.
 * - Background SWR refresh errors are caught and logged as structured JSON so `waitUntil` never observes an unhandled rejection.
 * - Transient edge cache read/write errors are logged as structured JSON and fall back gracefully to live fetch results.
 */

const CACHE_KEY_ORIGIN = "https://cache.eaimty.internal/v1";
const UNSIGNED_INTEGER_PATTERN = /^\d+$/;

export const CONTENT_CACHE_TTL_SECONDS = 300;
export const CONTENT_CACHE_STALE_WINDOW_SECONDS = 3600;
export const COMMENTS_CACHE_TTL_SECONDS = 60;
export const CACHED_AT_HEADER = "X-Cached-At";

export interface EdgeCacheStorage {
  match(request: Request): Promise<Response | undefined>;
  put(request: Request, response: Response): Promise<void>;
  delete(request: Request): Promise<boolean>;
}

export interface RefreshSwrJsonCacheOptions<T> {
  readonly cache: EdgeCacheStorage;
  readonly cacheKey: string;
  readonly ttlSeconds: number;
  readonly staleWindowSeconds: number;
  readonly fetcher: () => Promise<T>;
  readonly now: () => number;
  readonly inFlight: Map<string, Promise<unknown>>;
}

export interface SwrJsonCacheOptions<T> extends RefreshSwrJsonCacheOptions<T> {
  readonly waitUntil: (promise: Promise<unknown>) => void;
}

export interface SwrTextCacheOptions {
  readonly cache: EdgeCacheStorage;
  readonly cacheKey: string;
  readonly ttlSeconds: number;
  readonly staleWindowSeconds: number;
  readonly waitUntil: (promise: Promise<unknown>) => void;
  readonly fetcher: () => Promise<string>;
  readonly contentType: string;
  readonly now: () => number;
  readonly inFlight: Map<string, Promise<unknown>>;
}

export interface TtlJsonCacheOptions<T> {
  readonly cache: EdgeCacheStorage;
  readonly cacheKey: string;
  readonly ttlSeconds: number;
  readonly fetcher: () => Promise<T>;
  readonly now: () => number;
  readonly inFlight: Map<string, Promise<unknown>>;
}

type CacheLookupResult<T> =
  | { readonly state: "miss" }
  | { readonly state: "fresh"; readonly value: T }
  | { readonly state: "stale"; readonly value: T };

interface InFlightJoin<T> {
  readonly isLeader: boolean;
  readonly promise: Promise<T>;
}

export function getDefaultEdgeCache(): EdgeCacheStorage {
  return caches.default;
}

export function postsCacheKey(repo: string): string {
  return `${CACHE_KEY_ORIGIN}/repos/${encodeURIComponent(repo)}/posts`;
}

export function pagesCacheKey(repo: string): string {
  return `${CACHE_KEY_ORIGIN}/repos/${encodeURIComponent(repo)}/pages`;
}

export function rssCacheKey(repo: string): string {
  return `${CACHE_KEY_ORIGIN}/repos/${encodeURIComponent(repo)}/rss`;
}

export function commentsCacheKey(repo: string, issueNumber: number): string {
  return `${CACHE_KEY_ORIGIN}/repos/${encodeURIComponent(repo)}/issues/${issueNumber}/comments`;
}

function formatErrorDetail(error: unknown): { readonly name: string; readonly message: string } {
  if (error instanceof Error) {
    return { name: error.name, message: error.message };
  }
  return { name: "UnknownError", message: String(error) };
}

function logCacheError(event: string, cacheKey: string, error: unknown): void {
  const detail = formatErrorDetail(error);
  console.error(
    JSON.stringify({
      level: "error",
      event,
      cacheKey,
      errorName: detail.name,
      errorMessage: detail.message,
    }),
  );
}

function cancelResponseBody(response: Response): void {
  if (response.body !== null) {
    void response.body.cancel().catch(() => undefined);
  }
}

function parseCachedAtMs(headerValue: string | null): number | null {
  if (headerValue === null || !UNSIGNED_INTEGER_PATTERN.test(headerValue)) {
    return null;
  }
  const parsed = Number(headerValue);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

/**
 * Parses self-written JSON stored under `CACHE_KEY_ORIGIN` without re-validating schema shape.
 *
 * Trust boundary: entries under `CACHE_KEY_ORIGIN` are written exclusively by this Worker after external validation. Any `SyntaxError` from truncated or corrupt edge storage responses is caught by `readCachedEntry` and recovered as a cache miss.
 */
function parseTrustedCacheJson<T>(rawText: string): T {
  return JSON.parse(rawText) as T;
}

/**
 * Looks up an active in-flight refresh Promise for `cacheKey` within the current isolate.
 *
 * Trust boundary: each internal cache key maps 1:1 to a single value type produced by this Worker, so coalesced followers directly share the leader's resolved in-memory value without re-parsing.
 */
function getTrustedInFlightRefresh<T>(
  inFlight: Map<string, Promise<unknown>>,
  cacheKey: string,
): Promise<T> | undefined {
  const existing = inFlight.get(cacheKey);
  return existing === undefined ? undefined : (existing as Promise<T>);
}

function startOrJoinRefresh<T>(
  inFlight: Map<string, Promise<unknown>>,
  cacheKey: string,
  refresh: () => Promise<T>,
): InFlightJoin<T> {
  const existing = getTrustedInFlightRefresh<T>(inFlight, cacheKey);
  if (existing !== undefined) {
    return { isLeader: false, promise: existing };
  }

  let isSettled = false;
  let registeredPromise: Promise<T> | null = null;

  const cleanup = (): void => {
    isSettled = true;
    if (registeredPromise !== null && inFlight.get(cacheKey) === registeredPromise) {
      inFlight.delete(cacheKey);
    }
  };

  const promise = (async (): Promise<T> => {
    try {
      return await refresh();
    } finally {
      cleanup();
    }
  })();

  if (!isSettled) {
    registeredPromise = promise;
    inFlight.set(cacheKey, promise);
  }

  return { isLeader: true, promise };
}

function scheduleBackgroundRefresh<T>(
  waitUntil: (promise: Promise<unknown>) => void,
  cacheKey: string,
  joined: InFlightJoin<T>,
): void {
  const backgroundTask = joined.promise.then(
    () => undefined,
    (error: unknown) => {
      if (joined.isLeader) {
        logCacheError("cache_background_refresh_failed", cacheKey, error);
      }
    },
  );
  waitUntil(backgroundTask);
}

async function readCachedEntry<T>(
  cache: EdgeCacheStorage,
  cacheKey: string,
  ttlSeconds: number,
  staleWindowSeconds: number,
  nowMs: number,
  decodeBody: (response: Response) => Promise<T>,
): Promise<CacheLookupResult<T>> {
  let cachedResponse: Response | undefined;
  try {
    cachedResponse = await cache.match(new Request(cacheKey));
  } catch (error) {
    logCacheError("cache_read_failed", cacheKey, error);
    return { state: "miss" };
  }

  if (cachedResponse === undefined) {
    return { state: "miss" };
  }

  if (!cachedResponse.ok) {
    cancelResponseBody(cachedResponse);
    logCacheError(
      "cache_entry_corrupt",
      cacheKey,
      new Error(`Unexpected cached response status ${cachedResponse.status}`),
    );
    return { state: "miss" };
  }

  const cachedAtMs = parseCachedAtMs(cachedResponse.headers.get(CACHED_AT_HEADER));
  if (cachedAtMs === null) {
    cancelResponseBody(cachedResponse);
    logCacheError(
      "cache_entry_corrupt",
      cacheKey,
      new Error(`Missing or invalid ${CACHED_AT_HEADER} header`),
    );
    return { state: "miss" };
  }

  const ageMs = Math.max(0, nowMs - cachedAtMs);
  const ttlMs = ttlSeconds * 1000;
  const maxRetentionMs = (ttlSeconds + staleWindowSeconds) * 1000;

  if (ageMs >= maxRetentionMs) {
    cancelResponseBody(cachedResponse);
    return { state: "miss" };
  }

  try {
    const value = await decodeBody(cachedResponse);
    const isFresh = ageMs < ttlMs;
    return isFresh ? { state: "fresh", value } : { state: "stale", value };
  } catch (error) {
    logCacheError("cache_entry_corrupt", cacheKey, error);
    return { state: "miss" };
  }
}

async function writeCacheEntry(
  cache: EdgeCacheStorage,
  cacheKey: string,
  body: string,
  contentType: string,
  maxAgeSeconds: number,
  cachedAtMs: number,
): Promise<void> {
  const headers = new Headers({
    "Content-Type": contentType,
    "Cache-Control": `public, max-age=${maxAgeSeconds}`,
    [CACHED_AT_HEADER]: String(Math.floor(cachedAtMs)),
  });
  const response = new Response(body, { status: 200, headers });
  try {
    await cache.put(new Request(cacheKey), response);
  } catch (error) {
    logCacheError("cache_write_failed", cacheKey, error);
  }
}

function createJsonSwrRefresh<T>(
  cache: EdgeCacheStorage,
  cacheKey: string,
  ttlSeconds: number,
  staleWindowSeconds: number,
  fetcher: () => Promise<T>,
  now: () => number,
): () => Promise<T> {
  return async (): Promise<T> => {
    const freshValue = await fetcher();
    const maxAgeSeconds = ttlSeconds + staleWindowSeconds;
    await writeCacheEntry(
      cache,
      cacheKey,
      JSON.stringify(freshValue),
      "application/json; charset=utf-8",
      maxAgeSeconds,
      now(),
    );
    return freshValue;
  };
}

export async function refreshJsonWithSwr<T>(options: RefreshSwrJsonCacheOptions<T>): Promise<T> {
  const { cache, cacheKey, ttlSeconds, staleWindowSeconds, fetcher, now, inFlight } = options;

  const refresh = createJsonSwrRefresh(
    cache,
    cacheKey,
    ttlSeconds,
    staleWindowSeconds,
    fetcher,
    now,
  );
  const joined = startOrJoinRefresh(inFlight, cacheKey, refresh);
  return await joined.promise;
}

export async function readOrFetchJsonWithSwr<T>(options: SwrJsonCacheOptions<T>): Promise<T> {
  const { cache, cacheKey, ttlSeconds, staleWindowSeconds, waitUntil, fetcher, now, inFlight } =
    options;

  const lookup = await readCachedEntry(
    cache,
    cacheKey,
    ttlSeconds,
    staleWindowSeconds,
    now(),
    async (response) => parseTrustedCacheJson<T>(await response.text()),
  );

  if (lookup.state === "fresh") {
    return lookup.value;
  }

  const refresh = createJsonSwrRefresh(
    cache,
    cacheKey,
    ttlSeconds,
    staleWindowSeconds,
    fetcher,
    now,
  );
  const joined = startOrJoinRefresh(inFlight, cacheKey, refresh);

  if (lookup.state === "stale") {
    scheduleBackgroundRefresh(waitUntil, cacheKey, joined);
    return lookup.value;
  }

  return await joined.promise;
}

export async function readOrFetchTextWithSwr(options: SwrTextCacheOptions): Promise<string> {
  const {
    cache,
    cacheKey,
    ttlSeconds,
    staleWindowSeconds,
    waitUntil,
    fetcher,
    contentType,
    now,
    inFlight,
  } = options;

  const lookup = await readCachedEntry(
    cache,
    cacheKey,
    ttlSeconds,
    staleWindowSeconds,
    now(),
    (response) => response.text(),
  );

  if (lookup.state === "fresh") {
    return lookup.value;
  }

  const refresh = async (): Promise<string> => {
    const freshText = await fetcher();
    const maxAgeSeconds = ttlSeconds + staleWindowSeconds;
    await writeCacheEntry(cache, cacheKey, freshText, contentType, maxAgeSeconds, now());
    return freshText;
  };

  const joined = startOrJoinRefresh(inFlight, cacheKey, refresh);

  if (lookup.state === "stale") {
    scheduleBackgroundRefresh(waitUntil, cacheKey, joined);
    return lookup.value;
  }

  return await joined.promise;
}

export async function readOrFetchJsonTtl<T>(options: TtlJsonCacheOptions<T>): Promise<T> {
  const { cache, cacheKey, ttlSeconds, fetcher, now, inFlight } = options;

  const lookup = await readCachedEntry(cache, cacheKey, ttlSeconds, 0, now(), async (response) =>
    parseTrustedCacheJson<T>(await response.text()),
  );

  if (lookup.state === "fresh") {
    return lookup.value;
  }

  const refresh = async (): Promise<T> => {
    const freshValue = await fetcher();
    await writeCacheEntry(
      cache,
      cacheKey,
      JSON.stringify(freshValue),
      "application/json; charset=utf-8",
      ttlSeconds,
      now(),
    );
    return freshValue;
  };

  const joined = startOrJoinRefresh(inFlight, cacheKey, refresh);
  return await joined.promise;
}

export async function invalidateCacheKey(cache: EdgeCacheStorage, cacheKey: string): Promise<void> {
  await cache.delete(new Request(cacheKey));
}
