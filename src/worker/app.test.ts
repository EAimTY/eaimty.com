/**
 * End-to-end HTTP integration tests for the Cloudflare Worker Hono application (`createWorkerApp`), exercising routing priority, caching & invalidation, GitHub App OAuth flows, comment mutations, ACME v2 DNS-01 certificate issuance, SEO/OpenGraph HTML shell rewriting, feature isolation, and strict non-redirect invariants.
 *
 * # Test Harness
 * - Runs completely in-process with `Cloudflare.Env` fixtures, an injectable in-memory `EdgeCacheStorage`, a stateful GitHub GraphQL/REST/OAuth plus ACME v2 / Cloudflare DNS stub `fetchFn`, a no-op `sleep` dependency, a stub `ASSETS` `Fetcher`, and the shared test-only `HTMLRewriter` harness (`test-html-rewriter.ts`) installed via `beforeAll`/`afterAll` only when native `HTMLRewriter` is absent.
 */

import * as valibot from "valibot";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import {
  type AcmeCertificateResponse,
  type ApiError,
  type AuthMeResponse,
  type CommentItem,
  type PageDetail,
  type PageSummary,
  type PostDetail,
  type PostSummary,
  serializePageIssueBody,
  serializePostIssueBody,
} from "../shared/index.ts";
import { computeDns01TxtValue, encodeBase64Url, importAcmeAccountKey } from "./acme-crypto.ts";
import { createWorkerApp } from "./app.ts";
import {
  CACHED_AT_HEADER,
  type EdgeCacheStorage,
  invalidateCacheKey,
  postsCacheKey,
  rssCacheKey,
} from "./cache.ts";
import type { FetchFn } from "./github.ts";
import { encryptSessionToken, OAUTH_STATE_COOKIE_NAME, SESSION_COOKIE_NAME } from "./session.ts";
import { type InstalledHtmlRewriterHandle, installTestHtmlRewriter } from "./test-html-rewriter.ts";

const TEST_SITE_DOMAIN = "blog.example.com";
const TEST_SITE_ORIGIN = `https://${TEST_SITE_DOMAIN}`;
const TEST_SITE_TITLE = "Example's Blog";
const TEST_SITE_DESCRIPTION = "Example blog description";
const TEST_SITE_LANG = "zh-CN";
const TEST_GITHUB_REPO = "example/blog";
const TEST_ACME_ROOT_DOMAIN = "acme.example.org";
const TEST_SESSION_SECRET = "e2e-test-session-secret-0123456789abcdef";
const TEST_CLIENT_ID = "Iv1.testClientId123";
const TEST_CLIENT_SECRET = "test-client-secret-abcdef";
const TEST_ACME_ORIGIN = "https://acme-v02.api.letsencrypt.org";
const TEST_ACME_DIRECTORY_URL = "https://acme-v02.api.letsencrypt.org/directory";
const TEST_ACME_NEW_NONCE_URL = `${TEST_ACME_ORIGIN}/acme/new-nonce`;
const TEST_ACME_NEW_ACCOUNT_URL = `${TEST_ACME_ORIGIN}/acme/new-acct`;
const TEST_ACME_ACCOUNT_URL = `${TEST_ACME_ORIGIN}/acme/acct/1`;
const TEST_ACME_NEW_ORDER_URL = `${TEST_ACME_ORIGIN}/acme/new-order`;
const TEST_ACME_ORDER_URL = `${TEST_ACME_ORIGIN}/acme/order/1`;
const TEST_ACME_FINALIZE_URL = `${TEST_ACME_ORIGIN}/acme/finalize/1`;
const TEST_ACME_CERTIFICATE_URL = `${TEST_ACME_ORIGIN}/acme/cert/1`;
const TEST_ACME_API_TOKEN = "e2e-test-acme-api-token-0123456789abcdef";
const TEST_CLOUDFLARE_ZONE_ID = "0123456789abcdef0123456789abcdef";
const TEST_CLOUDFLARE_DNS_API_TOKEN = "cf-dns-secret-token-never-leak-0123456789";
const BASE_TIME_MS = 1_750_000_000_000;

const SAMPLE_CERT_CHAIN_PEM = [
  "-----BEGIN CERTIFICATE-----",
  "MIIBTESTLEAFDATA000000000000000000000000000000000000000000000000",
  "-----END CERTIFICATE-----",
  "",
  "-----BEGIN CERTIFICATE-----",
  "MIIBTESTINTERMEDIATEDATA0000000000000000000000000000000000000000",
  "-----END CERTIFICATE-----",
  "",
].join("\n");

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

const INDEX_HTML_FIXTURE = `<!doctype html>
<html>
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <meta name="description" content="" />
    <link rel="icon" href="/favicon.ico" />
    <title></title>
  </head>
  <body>
    <div id="root"></div>
  </body>
</html>`;

let htmlRewriterHandle: InstalledHtmlRewriterHandle | null = null;
let testAcmeAccountKeyPem = "";

async function generateTestP384AccountKeyPem(): Promise<string> {
  const generated = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, [
    "sign",
    "verify",
  ]);
  if (!("privateKey" in generated)) {
    throw new Error("Expected CryptoKeyPair from generateKey");
  }
  const pkcs8Buffer = await crypto.subtle.exportKey("pkcs8", generated.privateKey);
  if (!(pkcs8Buffer instanceof ArrayBuffer)) {
    throw new Error("Expected ArrayBuffer from pkcs8 exportKey");
  }
  const bytes = new Uint8Array(pkcs8Buffer);
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  const base64 = btoa(binary);
  const lines: string[] = [];
  for (let offset = 0; offset < base64.length; offset += 64) {
    lines.push(base64.slice(offset, offset + 64));
  }
  return `-----BEGIN PRIVATE KEY-----\n${lines.join("\n")}\n-----END PRIVATE KEY-----\n`;
}

beforeAll(async () => {
  htmlRewriterHandle = installTestHtmlRewriter();
  testAcmeAccountKeyPem = await generateTestP384AccountKeyPem();
});

afterEach(() => {
  vi.restoreAllMocks();
});

afterAll(() => {
  htmlRewriterHandle?.restore();
  htmlRewriterHandle = null;
});

// ---------------------------------------------------------------------------
// In-process Worker fixtures (Memory cache, ASSETS Fetcher, GitHub stub)
// ---------------------------------------------------------------------------

interface StubCommentNode {
  readonly databaseId: number;
  readonly id: string;
  readonly createdAt: string;
  readonly body: string;
  readonly author: {
    readonly login: string;
    readonly avatarUrl: string;
    readonly url: string;
  } | null;
}

interface StubIssueNode {
  readonly number: number;
  readonly title: string;
  readonly body: string;
  readonly labels: {
    readonly nodes: readonly { readonly name: string }[];
  };
}

interface GitHubFixtureState {
  postsQueries: number;
  pagesQueries: number;
  commentsQueries: number;
  postsEndpointStatus: 200 | 500;
  userEndpointStatus: 200 | 401 | 500;
  createCommentStatus: 201 | 401 | 500;
  lastTokenExchangeBody: Record<string, unknown> | null;
  readonly postNodes: StubIssueNode[];
  readonly commentsByIssue: Map<number, StubCommentNode[]>;
  readonly fetchFn: FetchFn;
}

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

function createAssetsFetcher(html: string = INDEX_HTML_FIXTURE): Fetcher {
  return {
    async fetch(input: RequestInfo | URL): Promise<Response> {
      const url =
        typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith("/index.html")) {
        return new Response(html, {
          status: 200,
          headers: { "Content-Type": "text/html; charset=utf-8" },
        });
      }
      return new Response("Not found", { status: 404 });
    },
    connect(): never {
      throw new Error("connect not implemented in ASSETS stub");
    },
  };
}

function jsonResponse(payload: unknown, status: number = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

function createGitHubFixture(): GitHubFixtureState {
  const commentsByIssue = new Map<number, StubCommentNode[]>([
    [
      101,
      [
        {
          databaseId: 9001,
          id: "IC_9001",
          createdAt: "2025-05-03T10:00:00Z",
          body: "GitHub comment from octocat",
          author: {
            login: "octocat",
            avatarUrl: "https://avatars.githubusercontent.com/u/583231?v=4",
            url: "https://github.com/octocat",
          },
        },
        {
          databaseId: 9002,
          id: "IC_9002",
          createdAt: "2025-05-02T09:00:00Z",
          body: "Comment from deleted user",
          author: null,
        },
      ],
    ],
  ]);

  let nextCommentId = 9100;

  const postNodes: StubIssueNode[] = [
    {
      number: 101,
      title: "Hello Cloudflare & Workers",
      body: serializePostIssueBody(
        {
          date: "2025-05-01",
          slug: "hello-workers",
          legacy_comments: [
            {
              user: {
                login: "legacy-alice",
                avatar_url: "https://secure.gravatar.com/avatar/alice?d=retro",
                html_url: "http://alice.example.com",
              },
              created_at: "2025-05-01T12:00:00Z",
              body: "Earliest legacy comment",
            },
          ],
        },
        "First post **body** with <!--more--> marker.",
      ),
      labels: { nodes: [{ name: "post" }] },
    },
    {
      number: 102,
      title: "Second 2025 Post",
      body: serializePostIssueBody(
        { date: "2025-06-10", slug: "second-post", legacy_comments: [] },
        "Newer 2025 post content.",
      ),
      labels: { nodes: [{ name: "post" }] },
    },
    {
      number: 100,
      title: "Archive 2023 Post",
      body: serializePostIssueBody(
        { date: "2023-11-20", slug: "archive-2023", legacy_comments: [] },
        "Older 2023 post content.",
      ),
      labels: { nodes: [{ name: "post" }] },
    },
  ];

  const pageNodes = [
    {
      number: 202,
      title: "Links",
      body: serializePageIssueBody({ slug: "links", weight: 20 }, "Friends & links."),
      labels: { nodes: [{ name: "page" }] },
    },
    {
      number: 201,
      title: "About",
      body: serializePageIssueBody({ slug: "about", weight: 10 }, "About **Example**."),
      labels: { nodes: [{ name: "page" }] },
    },
  ];

  const state: GitHubFixtureState = {
    postsQueries: 0,
    pagesQueries: 0,
    commentsQueries: 0,
    postsEndpointStatus: 200,
    userEndpointStatus: 200,
    createCommentStatus: 201,
    lastTokenExchangeBody: null,
    postNodes,
    commentsByIssue,
    fetchFn: async (input, init) => {
      const url =
        typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const method = (init?.method ?? "GET").toUpperCase();

      if (url === "https://api.github.com/graphql" && method === "POST") {
        const parsed: unknown = JSON.parse(typeof init?.body === "string" ? init.body : "{}");
        const req = valibot.parse(
          valibot.object({
            query: valibot.string(),
            variables: valibot.record(valibot.string(), valibot.unknown()),
          }),
          parsed,
        );

        if (req.query.includes("query FetchPosts")) {
          state.postsQueries += 1;
          if (state.postsEndpointStatus === 500) {
            return jsonResponse({ message: "Upstream GraphQL outage" }, 500);
          }
          return jsonResponse({
            data: {
              repository: {
                issues: {
                  nodes: postNodes,
                  pageInfo: { hasNextPage: false, endCursor: null },
                },
              },
            },
          });
        }

        if (req.query.includes("query FetchPages")) {
          state.pagesQueries += 1;
          return jsonResponse({
            data: {
              repository: {
                issues: {
                  nodes: pageNodes,
                  pageInfo: { hasNextPage: false, endCursor: null },
                },
              },
            },
          });
        }

        if (req.query.includes("query FetchIssueComments")) {
          state.commentsQueries += 1;
          const { issueNumber } = valibot.parse(
            valibot.object({ issueNumber: valibot.number() }),
            req.variables,
          );
          const nodes = commentsByIssue.get(issueNumber) ?? [];
          return jsonResponse({
            data: {
              repository: {
                issue: {
                  comments: {
                    nodes,
                    pageInfo: { hasNextPage: false, endCursor: null },
                  },
                },
              },
            },
          });
        }
      }

      if (url === "https://github.com/login/oauth/access_token" && method === "POST") {
        const parsed: unknown = JSON.parse(typeof init?.body === "string" ? init.body : "{}");
        const bodyRecord = valibot.parse(
          valibot.record(valibot.string(), valibot.unknown()),
          parsed,
        );
        state.lastTokenExchangeBody = bodyRecord;
        return jsonResponse({ access_token: "ghu_freshOAuthToken" });
      }

      if (url === "https://api.github.com/user" && method === "GET") {
        if (state.userEndpointStatus === 401) {
          return jsonResponse({ message: "Bad credentials" }, 401);
        }
        if (state.userEndpointStatus === 500) {
          return jsonResponse({ message: "Internal error" }, 500);
        }
        return jsonResponse({
          login: "commenter",
          avatar_url: "https://avatars.githubusercontent.com/u/42?v=4",
          html_url: "https://github.com/commenter",
        });
      }

      const createCommentMatch =
        /^https:\/\/api\.github\.com\/repos\/example\/blog\/issues\/(\d+)\/comments$/.exec(url);
      if (createCommentMatch !== null && method === "POST") {
        if (state.createCommentStatus === 401) {
          return jsonResponse({ message: "Bad credentials" }, 401);
        }
        if (state.createCommentStatus === 500) {
          return jsonResponse({ message: "Server error" }, 500);
        }

        const issueNumber = Number(createCommentMatch[1]);
        const parsed: unknown = JSON.parse(typeof init?.body === "string" ? init.body : "{}");
        const payload = valibot.parse(valibot.object({ body: valibot.string() }), parsed);

        const createdId = nextCommentId;
        nextCommentId += 1;
        const createdAt = "2025-05-04T15:30:00Z";
        const newNode: StubCommentNode = {
          databaseId: createdId,
          id: `IC_${createdId}`,
          createdAt,
          body: payload.body,
          author: {
            login: "commenter",
            avatarUrl: "https://avatars.githubusercontent.com/u/42?v=4",
            url: "https://github.com/commenter",
          },
        };
        const existing = commentsByIssue.get(issueNumber) ?? [];
        commentsByIssue.set(issueNumber, [...existing, newNode]);

        return jsonResponse(
          {
            id: createdId,
            created_at: createdAt,
            body: payload.body,
            user: {
              login: "commenter",
              avatar_url: "https://avatars.githubusercontent.com/u/42?v=4",
              html_url: "https://github.com/commenter",
            },
          },
          201,
        );
      }

      return new Response(`Unhandled stub request: ${method} ${url}`, { status: 500 });
    },
  };

  return state;
}

interface StubDnsTxtRecord {
  readonly id: string;
  readonly name: string;
  readonly content: string;
  readonly ttl: number;
}

interface AcmeDnsFixtureState {
  acmeErrorMode: "none" | "orderInvalid";
  cloudflareCreateFailIndex: number | null;
  readonly createdDnsRecords: StubDnsTxtRecord[];
  readonly activeDnsRecords: Map<string, StubDnsTxtRecord>;
  readonly deletedDnsRecordIds: string[];
  readonly fetchFn: FetchFn;
}

const AcmeFlattenedJwsSchema = valibot.object({
  protected: valibot.string(),
  payload: valibot.string(),
  signature: valibot.string(),
});

const AcmeProtectedHeaderSchema = valibot.object({
  alg: valibot.string(),
  nonce: valibot.string(),
  url: valibot.string(),
  jwk: valibot.optional(
    valibot.object({
      kty: valibot.literal("EC"),
      crv: valibot.literal("P-384"),
      x: valibot.string(),
      y: valibot.string(),
    }),
  ),
  kid: valibot.optional(valibot.string()),
});

const AcmeNewOrderBodySchema = valibot.object({
  identifiers: valibot.array(
    valibot.object({
      type: valibot.literal("dns"),
      value: valibot.string(),
    }),
  ),
});

const AcmeFinalizeBodySchema = valibot.object({
  csr: valibot.string(),
});

const CloudflareTxtBodySchema = valibot.object({
  type: valibot.literal("TXT"),
  name: valibot.string(),
  content: valibot.string(),
  ttl: valibot.number(),
});

function decodeBase64UrlForTest(encoded: string): Uint8Array {
  const paddingLength = (4 - (encoded.length % 4)) % 4;
  const padded = `${encoded.replaceAll("-", "+").replaceAll("_", "/")}${"=".repeat(paddingLength)}`;
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

function createAcmeDnsFixture(): AcmeDnsFixtureState {
  let nonceSequence = 0;
  const validNonces = new Set<string>();
  const issueNonce = (): string => {
    nonceSequence += 1;
    const nonce = `test-nonce-${nonceSequence}`;
    validNonces.add(nonce);
    return nonce;
  };

  interface StubAuthorization {
    readonly id: string;
    readonly url: string;
    readonly challengeUrl: string;
    readonly baseDomain: string;
    readonly isWildcard: boolean;
    readonly token: string;
    status: "pending" | "valid";
  }

  let accountVerifyKey: CryptoKey | null = null;
  let accountThumbprint: string | null = null;
  let orderDomains: string[] = [];
  let authorizations: StubAuthorization[] = [];
  let orderStatus: "pending" | "ready" | "valid" | "invalid" = "pending";
  let dnsRecordSequence = 0;
  let dnsCreateAttempts = 0;

  const state: AcmeDnsFixtureState = {
    acmeErrorMode: "none",
    cloudflareCreateFailIndex: null,
    createdDnsRecords: [],
    activeDnsRecords: new Map<string, StubDnsTxtRecord>(),
    deletedDnsRecordIds: [],
    fetchFn: async (input, init) => {
      const url =
        typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const method = (init?.method ?? "GET").toUpperCase();
      const headers = new Headers(init?.headers);

      const cloudflareRecordsUrl = `https://api.cloudflare.com/client/v4/zones/${TEST_CLOUDFLARE_ZONE_ID}/dns_records`;
      if (url === cloudflareRecordsUrl && method === "POST") {
        expect(headers.get("Authorization")).toBe(`Bearer ${TEST_CLOUDFLARE_DNS_API_TOKEN}`);
        const attemptIndex = dnsCreateAttempts;
        dnsCreateAttempts += 1;
        if (state.cloudflareCreateFailIndex === attemptIndex) {
          return jsonResponse(
            {
              success: false,
              errors: [{ code: 10000, message: "Cloudflare DNS write error" }],
            },
            500,
          );
        }

        const parsedBody = valibot.parse(
          CloudflareTxtBodySchema,
          JSON.parse(typeof init?.body === "string" ? init.body : "{}"),
        );
        dnsRecordSequence += 1;
        const record: StubDnsTxtRecord = {
          id: `cf-txt-${dnsRecordSequence}`,
          name: parsedBody.name,
          content: parsedBody.content,
          ttl: parsedBody.ttl,
        };
        state.createdDnsRecords.push(record);
        state.activeDnsRecords.set(record.id, record);
        return jsonResponse({ success: true, result: { id: record.id } }, 200);
      }

      const cloudflareDeletePrefix = `${cloudflareRecordsUrl}/`;
      if (url.startsWith(cloudflareDeletePrefix) && method === "DELETE") {
        expect(headers.get("Authorization")).toBe(`Bearer ${TEST_CLOUDFLARE_DNS_API_TOKEN}`);
        const recordId = decodeURIComponent(url.slice(cloudflareDeletePrefix.length));
        state.activeDnsRecords.delete(recordId);
        state.deletedDnsRecordIds.push(recordId);
        return jsonResponse({ success: true, result: { id: recordId } }, 200);
      }

      if (url === TEST_ACME_DIRECTORY_URL && method === "GET") {
        return jsonResponse({
          newNonce: TEST_ACME_NEW_NONCE_URL,
          newAccount: TEST_ACME_NEW_ACCOUNT_URL,
          newOrder: TEST_ACME_NEW_ORDER_URL,
        });
      }

      if (url === TEST_ACME_NEW_NONCE_URL && method === "HEAD") {
        return new Response(null, {
          status: 200,
          headers: { "Replay-Nonce": issueNonce() },
        });
      }

      if (url.startsWith(TEST_ACME_ORIGIN) && method === "POST") {
        expect(headers.get("Content-Type")).toBe("application/jose+json");
        const jws = valibot.parse(
          AcmeFlattenedJwsSchema,
          JSON.parse(typeof init?.body === "string" ? init.body : "{}"),
        );
        const protectedHeader = valibot.parse(
          AcmeProtectedHeaderSchema,
          JSON.parse(textDecoder.decode(decodeBase64UrlForTest(jws.protected))),
        );
        expect(protectedHeader.alg).toBe("ES384");
        expect(protectedHeader.url).toBe(url);
        expect(validNonces.has(protectedHeader.nonce)).toBe(true);
        validNonces.delete(protectedHeader.nonce);

        if (url === TEST_ACME_NEW_ACCOUNT_URL) {
          const jwk = protectedHeader.jwk;
          expect(jwk).toBeDefined();
          if (jwk === undefined) {
            throw new Error("Expected jwk header on newAccount");
          }
          accountVerifyKey = await crypto.subtle.importKey(
            "jwk",
            jwk,
            { name: "ECDSA", namedCurve: "P-384" },
            true,
            ["verify"],
          );
          const thumbprintDigest = await crypto.subtle.digest(
            "SHA-256",
            textEncoder.encode(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })),
          );
          accountThumbprint = encodeBase64Url(new Uint8Array(thumbprintDigest));
        } else {
          expect(protectedHeader.kid).toBe(TEST_ACME_ACCOUNT_URL);
        }

        if (accountVerifyKey === null) {
          throw new Error("Missing verified ACME account key");
        }
        const isSignatureValid = await crypto.subtle.verify(
          { name: "ECDSA", hash: "SHA-384" },
          accountVerifyKey,
          decodeBase64UrlForTest(jws.signature),
          textEncoder.encode(`${jws.protected}.${jws.payload}`),
        );
        expect(isSignatureValid).toBe(true);

        const decodedPayload =
          jws.payload === "" ? null : textDecoder.decode(decodeBase64UrlForTest(jws.payload));

        const acmeJson = (
          payload: unknown,
          status: number = 200,
          extraHeaders: Readonly<Record<string, string>> = {},
        ): Response =>
          new Response(JSON.stringify(payload), {
            status,
            headers: {
              "Content-Type": "application/json",
              "Replay-Nonce": issueNonce(),
              ...extraHeaders,
            },
          });

        if (url === TEST_ACME_NEW_ACCOUNT_URL) {
          return acmeJson({ status: "valid" }, 200, { Location: TEST_ACME_ACCOUNT_URL });
        }

        if (url === TEST_ACME_NEW_ORDER_URL) {
          const orderReq = valibot.parse(
            AcmeNewOrderBodySchema,
            JSON.parse(decodedPayload ?? "{}"),
          );
          orderDomains = orderReq.identifiers.map((identifier) => identifier.value);
          authorizations = orderReq.identifiers.map((identifier, index) => {
            const id = String(index + 1);
            const isWildcard = identifier.value.startsWith("*.");
            const baseDomain = isWildcard
              ? identifier.value.slice(2).toLowerCase()
              : identifier.value.toLowerCase();
            return {
              id,
              url: `${TEST_ACME_ORIGIN}/acme/authz/${id}`,
              challengeUrl: `${TEST_ACME_ORIGIN}/acme/chall/${id}`,
              baseDomain,
              isWildcard,
              token: `dns01-token-${id}`,
              status: "pending",
            };
          });
          orderStatus = "pending";
          return acmeJson(
            {
              status: orderStatus,
              identifiers: orderDomains.map((value) => ({ type: "dns", value })),
              authorizations: authorizations.map((entry) => entry.url),
              finalize: TEST_ACME_FINALIZE_URL,
            },
            201,
            { Location: TEST_ACME_ORDER_URL },
          );
        }

        const matchedAuth = authorizations.find((entry) => entry.url === url);
        if (matchedAuth !== undefined) {
          expect(decodedPayload).toBeNull();
          return acmeJson({
            identifier: { type: "dns", value: matchedAuth.baseDomain },
            ...(matchedAuth.isWildcard ? { wildcard: true } : {}),
            status: matchedAuth.status,
            challenges: [
              {
                type: "dns-01",
                url: matchedAuth.challengeUrl,
                token: matchedAuth.token,
              },
            ],
          });
        }

        const matchedChallenge = authorizations.find((entry) => entry.challengeUrl === url);
        if (matchedChallenge !== undefined) {
          expect(decodedPayload).toBe("{}");
          if (accountThumbprint === null) {
            throw new Error("Missing ACME account thumbprint");
          }
          const expectedTxt = await computeDns01TxtValue(matchedChallenge.token, accountThumbprint);
          const expectedRecordName = `_acme-challenge.${matchedChallenge.baseDomain}`;
          const hasMatchingTxt = [...state.activeDnsRecords.values()].some(
            (record) => record.name === expectedRecordName && record.content === expectedTxt,
          );
          expect(hasMatchingTxt).toBe(true);
          matchedChallenge.status = "valid";
          if (authorizations.every((entry) => entry.status === "valid")) {
            orderStatus = state.acmeErrorMode === "orderInvalid" ? "invalid" : "ready";
          }
          return acmeJson({ status: "valid" }, 200);
        }

        if (url === TEST_ACME_ORDER_URL) {
          expect(decodedPayload).toBeNull();
          return acmeJson({
            status: orderStatus,
            identifiers: orderDomains.map((value) => ({ type: "dns", value })),
            authorizations: authorizations.map((entry) => entry.url),
            finalize: TEST_ACME_FINALIZE_URL,
            ...(orderStatus === "valid" ? { certificate: TEST_ACME_CERTIFICATE_URL } : {}),
            ...(orderStatus === "invalid"
              ? {
                  error: {
                    type: "urn:ietf:params:acme:error:dns",
                    detail: "DNS problem: NXDOMAIN looking up TXT",
                  },
                }
              : {}),
          });
        }

        if (url === TEST_ACME_FINALIZE_URL) {
          const finalizeReq = valibot.parse(
            AcmeFinalizeBodySchema,
            JSON.parse(decodedPayload ?? "{}"),
          );
          expect(finalizeReq.csr.length).toBeGreaterThan(0);
          orderStatus = "valid";
          return acmeJson({
            status: "valid",
            identifiers: orderDomains.map((value) => ({ type: "dns", value })),
            authorizations: authorizations.map((entry) => entry.url),
            finalize: TEST_ACME_FINALIZE_URL,
            certificate: TEST_ACME_CERTIFICATE_URL,
          });
        }

        if (url === TEST_ACME_CERTIFICATE_URL) {
          expect(decodedPayload).toBeNull();
          expect(headers.get("Accept")).toBe("application/pem-certificate-chain");
          return new Response(SAMPLE_CERT_CHAIN_PEM, {
            status: 200,
            headers: {
              "Content-Type": "application/pem-certificate-chain",
              "Replay-Nonce": issueNonce(),
            },
          });
        }
      }

      return new Response(`Unhandled ACME/DNS stub request: ${method} ${url}`, { status: 500 });
    },
  };

  return state;
}

const AcmeCertificateResponseTestSchema = valibot.object({
  domains: valibot.array(valibot.string()),
  certificate: valibot.string(),
  privateKey: valibot.string(),
});

type RuntimeTextBindingKey =
  | "SITE_DOMAIN"
  | "SITE_TITLE"
  | "SITE_DESCRIPTION"
  | "SITE_LANG"
  | "GITHUB_REPO"
  | "ACME_DIRECTORY_URL"
  | "ACME_ROOT_DOMAIN";

type RuntimeTextBindingOverrides = Partial<Record<RuntimeTextBindingKey, string>>;

// `bindings.text(...)` narrows text bindings in generated Worker types to the literal defaults
// from `cloudflare.config.ts`, while Cloudflare Dashboard text bindings can hold arbitrary strings.
function castTextBinding<K extends RuntimeTextBindingKey>(value: string): Cloudflare.Env[K] {
  return value as Cloudflare.Env[K];
}

function createTestEnv(
  overrides: Partial<Cloudflare.Env> = {},
  runtimeTextOverrides: RuntimeTextBindingOverrides = {},
): Cloudflare.Env {
  return {
    ASSETS: createAssetsFetcher(),
    SITE_DOMAIN: castTextBinding<"SITE_DOMAIN">(
      runtimeTextOverrides.SITE_DOMAIN ?? TEST_SITE_DOMAIN,
    ),
    SITE_TITLE: castTextBinding<"SITE_TITLE">(runtimeTextOverrides.SITE_TITLE ?? TEST_SITE_TITLE),
    SITE_DESCRIPTION: castTextBinding<"SITE_DESCRIPTION">(
      runtimeTextOverrides.SITE_DESCRIPTION ?? TEST_SITE_DESCRIPTION,
    ),
    SITE_LANG: castTextBinding<"SITE_LANG">(runtimeTextOverrides.SITE_LANG ?? TEST_SITE_LANG),
    GITHUB_REPO: castTextBinding<"GITHUB_REPO">(
      runtimeTextOverrides.GITHUB_REPO ?? TEST_GITHUB_REPO,
    ),
    GITHUB_TOKEN: "ghp_serverTestToken",
    GITHUB_APP_CLIENT_ID: TEST_CLIENT_ID,
    GITHUB_APP_CLIENT_SECRET: TEST_CLIENT_SECRET,
    SESSION_SECRET: TEST_SESSION_SECRET,
    ACME_DIRECTORY_URL: castTextBinding<"ACME_DIRECTORY_URL">(
      runtimeTextOverrides.ACME_DIRECTORY_URL ?? TEST_ACME_DIRECTORY_URL,
    ),
    ACME_ROOT_DOMAIN: castTextBinding<"ACME_ROOT_DOMAIN">(
      runtimeTextOverrides.ACME_ROOT_DOMAIN ?? TEST_ACME_ROOT_DOMAIN,
    ),
    ACME_API_TOKEN: TEST_ACME_API_TOKEN,
    ACME_ACCOUNT_PRIVATE_KEY: testAcmeAccountKeyPem,
    CLOUDFLARE_ZONE_ID: TEST_CLOUDFLARE_ZONE_ID,
    CLOUDFLARE_DNS_API_TOKEN: TEST_CLOUDFLARE_DNS_API_TOKEN,
    ...overrides,
  };
}

function createTestHarness(
  envOverrides: Partial<Cloudflare.Env> = {},
  runtimeTextOverrides: RuntimeTextBindingOverrides = {},
) {
  const cache = createMemoryCache();
  const github = createGitHubFixture();
  const acmeDns = createAcmeDnsFixture();
  const env = createTestEnv(envOverrides, runtimeTextOverrides);
  const inFlight = new Map<string, Promise<unknown>>();
  let nowMs = BASE_TIME_MS;

  const combinedFetchFn: FetchFn = (input, init) => {
    const url =
      typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    if (
      url.startsWith(TEST_ACME_ORIGIN) ||
      url.startsWith("https://api.cloudflare.com/client/v4/")
    ) {
      return acmeDns.fetchFn(input, init);
    }
    return github.fetchFn(input, init);
  };

  const app = createWorkerApp({
    cache,
    fetchFn: combinedFetchFn,
    now: () => nowMs,
    inFlight,
    sleep: async () => undefined,
  });

  const pendingTasks: Promise<unknown>[] = [];
  const executionCtx = {
    waitUntil(promise: Promise<unknown>): void {
      pendingTasks.push(promise);
    },
    passThroughOnException(): void {},
    props: {},
  };

  async function request(pathOrUrl: string, init?: RequestInit): Promise<Response> {
    const url = pathOrUrl.startsWith("http") ? pathOrUrl : `${TEST_SITE_ORIGIN}${pathOrUrl}`;
    return app.fetch(new Request(url, init), env, executionCtx);
  }

  return {
    app,
    cache,
    github,
    acmeDns,
    env,
    request,
    setNow: (ms: number) => {
      nowMs = ms;
    },
    flushWaitUntil: async () => {
      await Promise.all(pendingTasks.splice(0, pendingTasks.length));
    },
  };
}

function extractSetCookiePair(setCookieHeader: string): string {
  const semiIndex = setCookieHeader.indexOf(";");
  return semiIndex === -1 ? setCookieHeader : setCookieHeader.slice(0, semiIndex);
}

// ---------------------------------------------------------------------------
// Test Suites
// ---------------------------------------------------------------------------

describe("RSS feed and removed HTTP-01 challenge routes", () => {
  it("returns the 404 HTML shell for removed GET /.well-known/acme-challenge/:token paths", async () => {
    const harness = createTestHarness();

    const response = await harness.request("/.well-known/acme-challenge/anything");
    expect(response.status).toBe(404);
    expect(response.headers.get("Content-Type")).toBe("text/html; charset=utf-8");
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(await response.text()).toContain(`<title>Not Found - ${TEST_SITE_TITLE}</title>`);
  });

  it("serves valid RSS 2.0 XML on GET /rss.xml", async () => {
    const harness = createTestHarness();
    const response = await harness.request("/rss.xml");

    expect(response.status).toBe(200);
    expect(response.headers.get("Content-Type")).toBe("application/rss+xml; charset=utf-8");
    expect(response.headers.get("Cache-Control")).toBe("public, max-age=300");

    const xml = await response.text();
    expect(xml).toContain('<?xml version="1.0" encoding="UTF-8"?>');
    expect(xml).toContain('<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">');
    expect(xml).toContain(`<link>${TEST_SITE_ORIGIN}/2025/second-post</link>`);
    expect(xml).toContain(`<link>${TEST_SITE_ORIGIN}/2025/hello-workers</link>`);
    expect(xml).toContain("<lastBuildDate>Tue, 10 Jun 2025 00:00:00 GMT</lastBuildDate>");
  });

  it("avoids SWR double-staleness on /rss.xml when both posts and rss caches are stale", async () => {
    const harness = createTestHarness();

    // Seed both posts and rss caches at BASE_TIME_MS.
    const initialRssRes = await harness.request("/rss.xml");
    expect(initialRssRes.status).toBe(200);
    const initialXml = await initialRssRes.text();
    expect(initialXml).toContain(`<link>${TEST_SITE_ORIGIN}/2025/second-post</link>`);
    expect(initialXml).not.toContain("/2025/fresh-swr-post");
    expect(harness.github.postsQueries).toBe(1);

    // Verify posts cache was also populated at BASE_TIME_MS.
    const initialPostsRes = await harness.request("/api/posts");
    expect(initialPostsRes.status).toBe(200);
    expect(harness.github.postsQueries).toBe(1);

    // Publish a new post upstream on GitHub while both caches age into the SWR stale window.
    harness.github.postNodes.push({
      number: 103,
      title: "Fresh SWR Post",
      body: serializePostIssueBody(
        { date: "2025-07-01", slug: "fresh-swr-post", legacy_comments: [] },
        "Published after initial cache fill.",
      ),
      labels: { nodes: [{ name: "post" }] },
    });

    const staleTimeMs = BASE_TIME_MS + 350_000;
    harness.setNow(staleTimeMs);

    // Requesting /rss.xml inside the SWR window serves stale XML immediately and refreshes from GitHub.
    const staleRssRes = await harness.request("/rss.xml");
    expect(staleRssRes.status).toBe(200);
    const staleXml = await staleRssRes.text();
    expect(staleXml).not.toContain("/2025/fresh-swr-post");

    await harness.flushWaitUntil();
    expect(harness.github.postsQueries).toBe(2);

    // Confirm both rss and posts cache entries were rewritten with fresh data and the new timestamp.
    const cachedRssEntry = await harness.cache.match(
      new Request(
        rssCacheKey(harness.env.GITHUB_REPO, {
          origin: TEST_SITE_ORIGIN,
          title: TEST_SITE_TITLE,
          description: TEST_SITE_DESCRIPTION,
        }),
      ),
    );
    expect(cachedRssEntry?.headers.get(CACHED_AT_HEADER)).toBe(String(staleTimeMs));
    const cachedRssXml = await cachedRssEntry?.text();
    expect(cachedRssXml).toContain(`<link>${TEST_SITE_ORIGIN}/2025/fresh-swr-post</link>`);

    const cachedPostsEntry = await harness.cache.match(
      new Request(postsCacheKey(harness.env.GITHUB_REPO)),
    );
    expect(cachedPostsEntry?.headers.get(CACHED_AT_HEADER)).toBe(String(staleTimeMs));

    // Subsequent requests to /rss.xml and /api/posts serve the fresh post directly from cache.
    harness.setNow(staleTimeMs + 1_000);
    const freshRssRes = await harness.request("/rss.xml");
    expect(freshRssRes.status).toBe(200);
    expect(await freshRssRes.text()).toContain(
      `<link>${TEST_SITE_ORIGIN}/2025/fresh-swr-post</link>`,
    );
    expect(harness.github.postsQueries).toBe(2);

    const freshPostsRes = await harness.request("/api/posts");
    expect(freshPostsRes.status).toBe(200);
    expect(await freshPostsRes.json()).toEqual([
      {
        issueNumber: 103,
        title: "Fresh SWR Post",
        date: "2025-07-01",
        year: "2025",
        slug: "fresh-swr-post",
      },
      {
        issueNumber: 102,
        title: "Second 2025 Post",
        date: "2025-06-10",
        year: "2025",
        slug: "second-post",
      },
      {
        issueNumber: 101,
        title: "Hello Cloudflare & Workers",
        date: "2025-05-01",
        year: "2025",
        slug: "hello-workers",
      },
      {
        issueNumber: 100,
        title: "Archive 2023 Post",
        date: "2023-11-20",
        year: "2023",
        slug: "archive-2023",
      },
    ] satisfies PostSummary[]);
    expect(harness.github.postsQueries).toBe(2);
  });
});

describe("Content JSON APIs (/api/pages, /api/posts, and catch-all)", () => {
  it("serves /api/pages sorted by weight, handles 200 vs 404, and isolates page cache from posts cache", async () => {
    const harness = createTestHarness();

    const listRes = await harness.request("/api/pages");
    expect(listRes.status).toBe(200);
    expect(await listRes.json()).toEqual([
      { slug: "about", title: "About", weight: 10 },
      { slug: "links", title: "Links", weight: 20 },
    ] satisfies PageSummary[]);
    expect(harness.github.pagesQueries).toBe(1);
    expect(harness.github.postsQueries).toBe(0);

    const aboutRes = await harness.request("/api/pages/about");
    expect(aboutRes.status).toBe(200);
    expect(await aboutRes.json()).toEqual({
      issueNumber: 201,
      title: "About",
      slug: "about",
      weight: 10,
      body: "About **Example**.",
    } satisfies PageDetail);
    expect(harness.github.pagesQueries).toBe(1);

    // Populate posts cache and then invalidate posts cache: pages cache remains warm and isolated.
    const postsRes = await harness.request("/api/posts");
    expect(postsRes.status).toBe(200);
    expect(harness.github.postsQueries).toBe(1);

    await invalidateCacheKey(harness.cache, postsCacheKey(harness.env.GITHUB_REPO));

    const pagesAfterPostsInvalidation = await harness.request("/api/pages");
    expect(pagesAfterPostsInvalidation.status).toBe(200);
    expect(harness.github.pagesQueries).toBe(1);

    const postsAfterInvalidation = await harness.request("/api/posts");
    expect(postsAfterInvalidation.status).toBe(200);
    expect(harness.github.postsQueries).toBe(2);

    const missingPage = await harness.request("/api/pages/does-not-exist");
    expect(missingPage.status).toBe(404);
    expect(await missingPage.json()).toEqual({ error: "Page not found" } satisfies ApiError);

    const reservedPage = await harness.request("/api/pages/2025");
    expect(reservedPage.status).toBe(404);
    expect(await reservedPage.json()).toEqual({ error: "Page not found" } satisfies ApiError);
  });

  it("filters /api/posts by year and slug and returns 404 on invalid year, empty year, and missing post", async () => {
    const harness = createTestHarness();

    const allRes = await harness.request("/api/posts");
    expect(allRes.status).toBe(200);
    expect(await allRes.json()).toEqual([
      {
        issueNumber: 102,
        title: "Second 2025 Post",
        date: "2025-06-10",
        year: "2025",
        slug: "second-post",
      },
      {
        issueNumber: 101,
        title: "Hello Cloudflare & Workers",
        date: "2025-05-01",
        year: "2025",
        slug: "hello-workers",
      },
      {
        issueNumber: 100,
        title: "Archive 2023 Post",
        date: "2023-11-20",
        year: "2023",
        slug: "archive-2023",
      },
    ] satisfies PostSummary[]);

    const year2025Res = await harness.request("/api/posts/2025");
    expect(year2025Res.status).toBe(200);
    expect(await year2025Res.json()).toEqual([
      {
        issueNumber: 102,
        title: "Second 2025 Post",
        date: "2025-06-10",
        year: "2025",
        slug: "second-post",
      },
      {
        issueNumber: 101,
        title: "Hello Cloudflare & Workers",
        date: "2025-05-01",
        year: "2025",
        slug: "hello-workers",
      },
    ] satisfies PostSummary[]);

    for (const invalidYear of ["abcd", "202", "2024"]) {
      const res = await harness.request(`/api/posts/${invalidYear}`);
      expect(res.status, `year=${invalidYear}`).toBe(404);
      expect(await res.json()).toEqual({ error: "Year archive not found" } satisfies ApiError);
    }

    const detailRes = await harness.request("/api/posts/2025/hello-workers");
    expect(detailRes.status).toBe(200);
    expect(await detailRes.json()).toEqual({
      issueNumber: 101,
      title: "Hello Cloudflare & Workers",
      date: "2025-05-01",
      year: "2025",
      slug: "hello-workers",
      body: "First post **body** with <!--more--> marker.",
    } satisfies PostDetail);

    const missingPost = await harness.request("/api/posts/2025/no-such-post");
    expect(missingPost.status).toBe(404);
    expect(await missingPost.json()).toEqual({ error: "Post not found" } satisfies ApiError);
  });

  it("returns 404 JSON (not HTML) for unknown /api routes across HTTP methods", async () => {
    const harness = createTestHarness();

    for (const [method, path] of [
      ["GET", "/api/nonexistent"],
      ["POST", "/api/nonexistent"],
      ["DELETE", "/api"],
    ] as const) {
      const res = await harness.request(path, { method });
      expect(res.status, `${method} ${path}`).toBe(404);
      expect(res.headers.get("Content-Type")).toContain("application/json");
      expect(await res.json()).toEqual({ error: "Not found" } satisfies ApiError);
    }
  });
});

describe("Comments read/write APIs and immediate cache invalidation", () => {
  const initialIssue101Comments: readonly CommentItem[] = [
    {
      id: "legacy-0",
      source: "legacy",
      user: {
        login: "legacy-alice",
        avatarUrl: "https://secure.gravatar.com/avatar/alice?d=retro",
        htmlUrl: "http://alice.example.com",
      },
      createdAt: "2025-05-01T12:00:00Z",
      body: "Earliest legacy comment",
    },
    {
      id: "github-9002",
      source: "github",
      user: {
        login: "ghost",
        avatarUrl: "https://avatars.githubusercontent.com/u/10137?v=4",
        htmlUrl: "https://github.com/ghost",
      },
      createdAt: "2025-05-02T09:00:00Z",
      body: "Comment from deleted user",
    },
    {
      id: "github-9001",
      source: "github",
      user: {
        login: "octocat",
        avatarUrl: "https://avatars.githubusercontent.com/u/583231?v=4",
        htmlUrl: "https://github.com/octocat",
      },
      createdAt: "2025-05-03T10:00:00Z",
      body: "GitHub comment from octocat",
    },
  ];

  it("returns merged ascending comments for a post issue and 404 for page, unknown, or non-numeric issue numbers", async () => {
    const harness = createTestHarness();

    const okRes = await harness.request("/api/comments/101");
    expect(okRes.status).toBe(200);
    expect(await okRes.json()).toEqual(initialIssue101Comments);

    for (const invalidIssue of ["201", "9999", "abc", "0", "-1"]) {
      const res = await harness.request(`/api/comments/${invalidIssue}`);
      expect(res.status, `issueNumber=${invalidIssue}`).toBe(404);
      expect(await res.json()).toEqual({ error: "Post not found" } satisfies ApiError);
    }
  });

  it("enforces auth, payload validation, and immediate cache invalidation on POST /api/comments/:issueNumber", async () => {
    const harness = createTestHarness();
    const validSession = await encryptSessionToken(
      "ghu_validUserToken",
      TEST_SESSION_SECRET,
      BASE_TIME_MS,
    );
    const sessionCookieHeader = `${SESSION_COOKIE_NAME}=${validSession}`;

    // 404 for non-post issue (page issue #201)
    const pagePostRes = await harness.request("/api/comments/201", {
      method: "POST",
      headers: {
        Cookie: sessionCookieHeader,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ body: "Should fail on page" }),
    });
    expect(pagePostRes.status).toBe(404);

    // 401 without cookie
    const noCookieRes = await harness.request("/api/comments/101", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ body: "Unauthenticated" }),
    });
    expect(noCookieRes.status).toBe(401);
    expect(noCookieRes.headers.getSetCookie()).toEqual([]);

    // 401 + cleared cookie on tampered cookie
    const tamperedCookieRes = await harness.request("/api/comments/101", {
      method: "POST",
      headers: {
        Cookie: `${SESSION_COOKIE_NAME}=tampered_cookie_value`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ body: "Tampered" }),
    });
    expect(tamperedCookieRes.status).toBe(401);
    expect(tamperedCookieRes.headers.getSetCookie()).toContain(
      "comment_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
    );

    // 400 on blank body and unknown extra JSON field
    const blankBodyRes = await harness.request("/api/comments/101", {
      method: "POST",
      headers: {
        Cookie: sessionCookieHeader,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ body: "   \n\t  " }),
    });
    expect(blankBodyRes.status).toBe(400);

    const extraFieldRes = await harness.request("/api/comments/101", {
      method: "POST",
      headers: {
        Cookie: sessionCookieHeader,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ body: "Valid text", extra: "forbidden" }),
    });
    expect(extraFieldRes.status).toBe(400);

    const malformedJsonRes = await harness.request("/api/comments/101", {
      method: "POST",
      headers: {
        Cookie: sessionCookieHeader,
        "Content-Type": "application/json",
      },
      body: "{not-valid-json",
    });
    expect(malformedJsonRes.status).toBe(400);
    expect(malformedJsonRes.headers.get("Cache-Control")).toBe("no-store");
    expect(await malformedJsonRes.json()).toEqual({ error: expect.stringMatching(/.+/) });

    // 401 + cleared cookie when GitHub rejects visitor access token
    harness.github.createCommentStatus = 401;
    const gh401Res = await harness.request("/api/comments/101", {
      method: "POST",
      headers: {
        Cookie: sessionCookieHeader,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ body: "Token revoked" }),
    });
    expect(gh401Res.status).toBe(401);
    expect(gh401Res.headers.getSetCookie()).toContain(
      "comment_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
    );

    // Warm the comments cache with GET, then POST a new comment and verify immediate cache invalidation!
    harness.github.createCommentStatus = 201;
    const beforeGet = await harness.request("/api/comments/101");
    expect(beforeGet.status).toBe(200);
    expect(await beforeGet.json()).toEqual(initialIssue101Comments);
    expect(harness.github.commentsQueries).toBe(1);

    // Second GET hits 60s TTL cache without querying GitHub again
    const cachedGet = await harness.request("/api/comments/101");
    expect(cachedGet.status).toBe(200);
    expect(harness.github.commentsQueries).toBe(1);

    const createRes = await harness.request("/api/comments/101", {
      method: "POST",
      headers: {
        Cookie: sessionCookieHeader,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ body: "  Brand new comment!  " }),
    });
    expect(createRes.status).toBe(201);
    const expectedCreated: CommentItem = {
      id: "github-9100",
      source: "github",
      user: {
        login: "commenter",
        avatarUrl: "https://avatars.githubusercontent.com/u/42?v=4",
        htmlUrl: "https://github.com/commenter",
      },
      createdAt: "2025-05-04T15:30:00Z",
      body: "Brand new comment!",
    };
    expect(await createRes.json()).toEqual(expectedCreated);

    // Immediately re-fetching at the exact same timestamp must bypass stale cache and see the new comment
    const afterGet = await harness.request("/api/comments/101");
    expect(afterGet.status).toBe(200);
    expect(harness.github.commentsQueries).toBe(2);
    expect(await afterGet.json()).toEqual([...initialIssue101Comments, expectedCreated]);
  });
});

describe("GitHub App comment OAuth flow", () => {
  it("validates return_to on login and completes full login -> callback -> me -> logout lifecycle", async () => {
    const harness = createTestHarness();

    // Missing and unsafe return_to values rejected with 400
    for (const badPath of [
      "/api/comments/auth/login",
      "/api/comments/auth/login?return_to=//evil.com",
      "/api/comments/auth/login?return_to=https://evil.com",
      "/api/comments/auth/login?return_to=/%5Cevil",
    ]) {
      const badRes = await harness.request(badPath);
      expect(badRes.status, badPath).toBe(400);
      expect(await badRes.json()).toEqual({
        error: "Invalid return_to parameter",
      } satisfies ApiError);
    }

    // Valid login issues 302 to GitHub authorize without scope and sets hardened state cookie
    const returnTo = "/2025/hello-workers?tab=comments#discussion";
    const loginRes = await harness.request(
      `/api/comments/auth/login?return_to=${encodeURIComponent(returnTo)}`,
    );
    expect(loginRes.status).toBe(302);
    expect(loginRes.headers.get("Cache-Control")).toBe("no-store");

    const authorizeLocation = loginRes.headers.get("Location");
    expect(authorizeLocation).not.toBeNull();
    const authorizeUrl = new URL(authorizeLocation ?? "");
    expect(`${authorizeUrl.origin}${authorizeUrl.pathname}`).toBe(
      "https://github.com/login/oauth/authorize",
    );
    expect(authorizeUrl.searchParams.get("client_id")).toBe(TEST_CLIENT_ID);
    expect(authorizeUrl.searchParams.get("redirect_uri")).toBe(
      `${TEST_SITE_ORIGIN}/api/comments/auth/callback`,
    );
    expect(authorizeUrl.searchParams.has("scope")).toBe(false);
    const stateParam = authorizeUrl.searchParams.get("state");
    expect(stateParam).toBeTruthy();

    const loginCookies = loginRes.headers.getSetCookie();
    expect(loginCookies.length).toBe(1);
    const stateSetCookie = loginCookies[0] ?? "";
    expect(stateSetCookie).toContain(`${OAUTH_STATE_COOKIE_NAME}=`);
    expect(stateSetCookie).toContain("HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600");
    const stateCookiePair = extractSetCookiePair(stateSetCookie);

    // Callback with mismatched state returns 400 and clears state cookie
    const mismatchRes = await harness.request(
      `/api/comments/auth/callback?code=oauth-code-123&state=wrong-state`,
      { headers: { Cookie: stateCookiePair } },
    );
    expect(mismatchRes.status).toBe(400);
    expect(mismatchRes.headers.getSetCookie()).toContain(
      "comment_oauth_state=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
    );

    // Valid callback redirects to returnTo, clears state cookie, and sets encrypted session cookie
    const callbackRes = await harness.request(
      `/api/comments/auth/callback?code=oauth-code-123&state=${encodeURIComponent(stateParam ?? "")}`,
      { headers: { Cookie: stateCookiePair } },
    );
    expect(callbackRes.status).toBe(302);
    expect(callbackRes.headers.get("Location")).toBe(returnTo);
    expect(callbackRes.headers.get("Cache-Control")).toBe("no-store");
    expect(harness.github.lastTokenExchangeBody).toEqual({
      client_id: TEST_CLIENT_ID,
      client_secret: TEST_CLIENT_SECRET,
      code: "oauth-code-123",
      redirect_uri: `${TEST_SITE_ORIGIN}/api/comments/auth/callback`,
    });

    const callbackCookies = callbackRes.headers.getSetCookie();
    expect(callbackCookies).toContain(
      "comment_oauth_state=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
    );
    const sessionSetCookie = callbackCookies.find((header) =>
      header.startsWith(`${SESSION_COOKIE_NAME}=`),
    );
    expect(sessionSetCookie).toBeDefined();
    expect(sessionSetCookie).toContain("HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=2592000");
    const sessionCookiePair = extractSetCookiePair(sessionSetCookie ?? "");

    // /me without cookie -> unauthenticated
    const unauthMe = await harness.request("/api/comments/auth/me");
    expect(unauthMe.status).toBe(200);
    expect(await unauthMe.json()).toEqual({
      authenticated: false,
      user: null,
    } satisfies AuthMeResponse);

    // /me with tampered cookie -> unauthenticated + clears session cookie
    const tamperedMe = await harness.request("/api/comments/auth/me", {
      headers: { Cookie: `${SESSION_COOKIE_NAME}=invalid-tampered-cookie` },
    });
    expect(tamperedMe.status).toBe(200);
    expect(await tamperedMe.json()).toEqual({
      authenticated: false,
      user: null,
    } satisfies AuthMeResponse);
    expect(tamperedMe.headers.getSetCookie()).toContain(
      "comment_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
    );

    // /me with valid session cookie -> authenticated
    const authMe = await harness.request("/api/comments/auth/me", {
      headers: { Cookie: sessionCookiePair },
    });
    expect(authMe.status).toBe(200);
    expect(await authMe.json()).toEqual({
      authenticated: true,
      user: {
        login: "commenter",
        avatarUrl: "https://avatars.githubusercontent.com/u/42?v=4",
        htmlUrl: "https://github.com/commenter",
      },
    } satisfies AuthMeResponse);

    // /me on GitHub 500 -> 502 WITHOUT clearing session cookie
    harness.github.userEndpointStatus = 500;
    const gh500Me = await harness.request("/api/comments/auth/me", {
      headers: { Cookie: sessionCookiePair },
    });
    expect(gh500Me.status).toBe(502);
    expect(gh500Me.headers.getSetCookie()).toEqual([]);

    // /me on GitHub 401 -> 200 unauthenticated + clears session cookie
    harness.github.userEndpointStatus = 401;
    const gh401Me = await harness.request("/api/comments/auth/me", {
      headers: { Cookie: sessionCookiePair },
    });
    expect(gh401Me.status).toBe(200);
    expect(await gh401Me.json()).toEqual({
      authenticated: false,
      user: null,
    } satisfies AuthMeResponse);
    expect(gh401Me.headers.getSetCookie()).toContain(
      "comment_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
    );

    // Logout -> 204 + clears session cookie
    const logoutRes = await harness.request("/api/comments/auth/logout", { method: "POST" });
    expect(logoutRes.status).toBe(204);
    expect(logoutRes.headers.get("Cache-Control")).toBe("no-store");
    expect(logoutRes.headers.getSetCookie()).toContain(
      "comment_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
    );
  });
});

describe("HTML shell document routes, feature isolation, and non-redirect invariants", () => {
  it("renders metadata-injected HTML with real 200/404 status codes across home, year, post, page, and 404 routes", async () => {
    const harness = createTestHarness();
    const initialTransformCount = htmlRewriterHandle?.getTransformCount() ?? 0;

    // GET /
    const homeRes = await harness.request("/");
    expect(homeRes.status).toBe(200);
    expect(homeRes.headers.get("Content-Type")).toBe("text/html; charset=utf-8");
    expect(homeRes.headers.get("Cache-Control")).toBe("no-cache");
    const homeHtml = await homeRes.text();
    expect(homeHtml).toContain(`<html lang="${TEST_SITE_LANG}">`);
    expect(homeHtml).toContain(`<title>${TEST_SITE_TITLE}</title>`);
    expect(homeHtml).toContain('<meta property="og:site_name" content="Example&#39;s Blog" />');
    expect(homeHtml).toContain(
      '<link rel="alternate" type="application/rss+xml" title="Example&#39;s Blog" href="/rss.xml" />',
    );
    expect(homeHtml).toContain(`<link rel="canonical" href="${TEST_SITE_ORIGIN}" />`);
    expect(homeHtml).toContain('<meta property="og:type" content="website" />');
    if (htmlRewriterHandle?.isInstalled) {
      expect(htmlRewriterHandle.getTransformCount()).toBeGreaterThan(initialTransformCount);
    }

    // GET /2025 (year with posts -> 200)
    const year2025Res = await harness.request("/2025");
    expect(year2025Res.status).toBe(200);
    const year2025Html = await year2025Res.text();
    expect(year2025Html).toContain(`<title>Posts in 2025 - ${TEST_SITE_TITLE}</title>`);
    expect(year2025Html).toContain(`<link rel="canonical" href="${TEST_SITE_ORIGIN}/2025" />`);

    // GET /2024 (year with zero posts -> real 404, no canonical/og:url, still injects og:site_name & html lang)
    const year2024Res = await harness.request("/2024");
    expect(year2024Res.status).toBe(404);
    expect(year2024Res.headers.get("Cache-Control")).toBe("no-store");
    const year2024Html = await year2024Res.text();
    expect(year2024Html).toContain(`<html lang="${TEST_SITE_LANG}">`);
    expect(year2024Html).toContain('<meta property="og:site_name" content="Example&#39;s Blog" />');
    expect(year2024Html).toContain(`<title>Not Found - ${TEST_SITE_TITLE}</title>`);
    expect(year2024Html).not.toContain('rel="canonical"');
    expect(year2024Html).not.toContain('property="og:url"');

    // GET /2025/hello-workers (existing post -> 200 with escaped title, og:type="article", stripped description)
    const postRes = await harness.request("/2025/hello-workers");
    expect(postRes.status).toBe(200);
    const postHtml = await postRes.text();
    expect(postHtml).toContain(
      `<title>Hello Cloudflare &amp; Workers - ${TEST_SITE_TITLE}</title>`,
    );
    expect(postHtml).toContain('<meta property="og:type" content="article" />');
    expect(postHtml).toContain(
      `<link rel="canonical" href="${TEST_SITE_ORIGIN}/2025/hello-workers" />`,
    );
    expect(postHtml).toContain(
      '<meta name="description" content="First post body with marker." />',
    );

    // GET /2025/missing-slug -> real 404
    const missingPostRes = await harness.request("/2025/missing-slug");
    expect(missingPostRes.status).toBe(404);
    expect(await missingPostRes.text()).toContain(`<title>Not Found - ${TEST_SITE_TITLE}</title>`);

    // GET /about -> 200
    const aboutRes = await harness.request("/about");
    expect(aboutRes.status).toBe(200);
    const aboutHtml = await aboutRes.text();
    expect(aboutHtml).toContain(`<title>About - ${TEST_SITE_TITLE}</title>`);
    expect(aboutHtml).toContain('<meta property="og:type" content="website" />');
    expect(aboutHtml).toContain(`<link rel="canonical" href="${TEST_SITE_ORIGIN}/about" />`);

    // GET /unknown-slug -> real 404
    const unknownSlugRes = await harness.request("/unknown-slug");
    expect(unknownSlugRes.status).toBe(404);
    expect(await unknownSlugRes.text()).toContain(`<title>Not Found - ${TEST_SITE_TITLE}</title>`);
  });

  it("propagates runtime SITE_* and ACME_ROOT_DOMAIN Worker var overrides across HTML, RSS, OAuth, and ACME endpoints", async () => {
    const harness = createTestHarness(
      {},
      {
        SITE_DOMAIN: "staging.example.net",
        SITE_TITLE: "Staging Journal",
        SITE_DESCRIPTION: "Preview deployment",
        SITE_LANG: "en-US",
        ACME_ROOT_DOMAIN: "certs.example.net",
      },
    );

    const homeHtml = await (await harness.request("https://staging.example.net/")).text();
    expect(homeHtml).toContain('<html lang="en-US">');
    expect(homeHtml).toContain("<title>Staging Journal</title>");
    expect(homeHtml).toContain('<meta name="description" content="Preview deployment" />');
    expect(homeHtml).toContain('<meta property="og:site_name" content="Staging Journal" />');
    expect(homeHtml).toContain(
      '<link rel="alternate" type="application/rss+xml" title="Staging Journal" href="/rss.xml" />',
    );
    expect(homeHtml).toContain('<link rel="canonical" href="https://staging.example.net" />');

    const rssXml = await (await harness.request("https://staging.example.net/rss.xml")).text();
    expect(rssXml).toContain("<title>Staging Journal</title>");
    expect(rssXml).toContain("<description>Preview deployment</description>");
    expect(rssXml).toContain("<link>https://staging.example.net</link>");
    expect(rssXml).toContain("<link>https://staging.example.net/2025/second-post</link>");

    const loginRes = await harness.request(
      "https://staging.example.net/api/comments/auth/login?return_to=%2Fabout",
    );
    expect(loginRes.status).toBe(302);
    const authorizeUrl = new URL(loginRes.headers.get("Location") ?? "");
    expect(authorizeUrl.searchParams.get("redirect_uri")).toBe(
      "https://staging.example.net/api/comments/auth/callback",
    );

    const rejectedAcme = await harness.request(
      "https://staging.example.net/api/acme?domain=staging.example.net",
      {
        method: "POST",
        headers: { Authorization: `Bearer ${TEST_ACME_API_TOKEN}` },
      },
    );
    expect(rejectedAcme.status).toBe(400);

    const allowedAcme = await harness.request(
      "https://staging.example.net/api/acme?domain=certs.example.net&domain=*.certs.example.net",
      {
        method: "POST",
        headers: { Authorization: `Bearer ${TEST_ACME_API_TOKEN}` },
      },
    );
    expect(allowedAcme.status).toBe(200);
    const acmeBody = valibot.parse(
      AcmeCertificateResponseTestSchema,
      await allowedAcme.json(),
    ) satisfies AcmeCertificateResponse;
    expect(acmeBody.domains).toEqual(["certs.example.net", "*.certs.example.net"]);
  });

  it("never issues 301/302 redirects on trailing slashes or alternate hostnames", async () => {
    const harness = createTestHarness();

    const trailingSlashPage = await harness.request("/about/");
    expect(trailingSlashPage.status).toBe(404);
    expect(trailingSlashPage.headers.get("Location")).toBeNull();
    expect(await trailingSlashPage.text()).toContain(
      `<title>Not Found - ${TEST_SITE_TITLE}</title>`,
    );

    const trailingSlashPost = await harness.request("/2025/hello-workers/");
    expect(trailingSlashPost.status).toBe(404);
    expect(trailingSlashPost.headers.get("Location")).toBeNull();

    const wwwHome = await harness.request(`https://www.${TEST_SITE_DOMAIN}/`);
    expect(wwwHome.status).toBe(200);
    expect(wwwHome.headers.get("Location")).toBeNull();
    expect(await wwwHome.text()).toContain(`<link rel="canonical" href="${TEST_SITE_ORIGIN}" />`);

    const wwwAbout = await harness.request(`https://www.${TEST_SITE_DOMAIN}/about`);
    expect(wwwAbout.status).toBe(200);
    expect(wwwAbout.headers.get("Location")).toBeNull();
  });

  it("returns 500 JSON for /api/* and 500 text/plain for non-API routes on unhandled errors without leaking secrets", async () => {
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const secretToken = "ghp_DO_NOT_LEAK_ON_500";
    const failingAssets: Fetcher = {
      async fetch(): Promise<Response> {
        return new Response("Assets unavailable", { status: 500 });
      },
      connect(): never {
        throw new Error("connect not implemented in failing ASSETS stub");
      },
    };
    const harness = createTestHarness({
      GITHUB_TOKEN: secretToken,
      ASSETS: failingAssets,
    });
    harness.github.postsEndpointStatus = 500;

    const apiErrorRes = await harness.request("/api/posts");
    expect(apiErrorRes.status).toBe(500);
    expect(apiErrorRes.headers.get("Content-Type")).toContain("application/json");
    expect(apiErrorRes.headers.get("Cache-Control")).toBe("no-store");
    expect(await apiErrorRes.json()).toEqual({ error: "Internal server error" } satisfies ApiError);

    const htmlErrorRes = await harness.request("/");
    expect(htmlErrorRes.status).toBe(500);
    expect(htmlErrorRes.headers.get("Content-Type")).toBe("text/plain; charset=utf-8");
    expect(htmlErrorRes.headers.get("Cache-Control")).toBe("no-store");
    const textBody = await htmlErrorRes.text();
    expect(textBody).toBe("Internal server error");
    expect(textBody).not.toContain(secretToken);
    expect(errorSpy).toHaveBeenCalledTimes(2);
    for (const [logged] of errorSpy.mock.calls) {
      expect(String(logged)).not.toContain(secretToken);
    }
  });

  it("isolates blog content, RSS, and comment routes when all ACME and Cloudflare bindings are empty", async () => {
    const harness = createTestHarness(
      {
        ACME_API_TOKEN: "",
        ACME_ACCOUNT_PRIVATE_KEY: "",
        CLOUDFLARE_ZONE_ID: "",
        CLOUDFLARE_DNS_API_TOKEN: "",
      },
      { ACME_DIRECTORY_URL: "", ACME_ROOT_DOMAIN: "" },
    );

    const postsRes = await harness.request("/api/posts");
    expect(postsRes.status).toBe(200);

    const pagesRes = await harness.request("/api/pages");
    expect(pagesRes.status).toBe(200);

    const rssRes = await harness.request("/rss.xml");
    expect(rssRes.status).toBe(200);
    expect(await rssRes.text()).toContain(`<link>${TEST_SITE_ORIGIN}/2025/second-post</link>`);

    const commentsRes = await harness.request("/api/comments/101");
    expect(commentsRes.status).toBe(200);

    const authMeRes = await harness.request("/api/comments/auth/me");
    expect(authMeRes.status).toBe(200);
    expect(await authMeRes.json()).toEqual({
      authenticated: false,
      user: null,
    } satisfies AuthMeResponse);

    const homeRes = await harness.request("/");
    expect(homeRes.status).toBe(200);
  });

  it("isolates POST /api/acme when all blog, site metadata, and comment GitHub/session bindings are empty", async () => {
    const harness = createTestHarness(
      {
        GITHUB_TOKEN: "",
        GITHUB_APP_CLIENT_ID: "",
        GITHUB_APP_CLIENT_SECRET: "",
        SESSION_SECRET: "",
      },
      {
        SITE_DOMAIN: "",
        SITE_TITLE: "",
        SITE_DESCRIPTION: "",
        SITE_LANG: "",
        GITHUB_REPO: "",
      },
    );

    const res = await harness.request(`/api/acme?domain=${TEST_ACME_ROOT_DOMAIN}`, {
      method: "POST",
      headers: { Authorization: `Bearer ${TEST_ACME_API_TOKEN}` },
    });
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    const body = valibot.parse(
      AcmeCertificateResponseTestSchema,
      await res.json(),
    ) satisfies AcmeCertificateResponse;
    expect(body.domains).toEqual([TEST_ACME_ROOT_DOMAIN]);
    expect(body.certificate).toBe(SAMPLE_CERT_CHAIN_PEM);
    expect(harness.acmeDns.createdDnsRecords.length).toBe(1);
    expect(harness.acmeDns.activeDnsRecords.size).toBe(0);
  });
});

describe("ACME v2 DNS-01 certificate issuance API (POST /api/acme)", () => {
  it("returns 404 JSON on GET /api/acme", async () => {
    const harness = createTestHarness();

    const res = await harness.request(`/api/acme?domain=${TEST_ACME_ROOT_DOMAIN}`, {
      method: "GET",
      headers: { Authorization: `Bearer ${TEST_ACME_API_TOKEN}` },
    });
    expect(res.status).toBe(404);
    expect(res.headers.get("Content-Type")).toContain("application/json");
    expect(await res.json()).toEqual({ error: "Not found" } satisfies ApiError);
  });

  it("returns 401 with WWW-Authenticate: Bearer and no-store before query parsing on missing or invalid auth", async () => {
    const harness = createTestHarness();

    const authHeaders: readonly (Record<string, string> | undefined)[] = [
      undefined,
      { Authorization: `Basic ${TEST_ACME_API_TOKEN}` },
      { Authorization: "Bearer " },
      { Authorization: "Bearer wrong-acme-token-0123456789abcdef0123" },
      { Authorization: `Bearer ${TEST_ACME_API_TOKEN} extra` },
    ];

    for (const headers of authHeaders) {
      const res = await harness.request("/api/acme?unknown=1&domain=evil.com", {
        method: "POST",
        ...(headers !== undefined ? { headers } : {}),
      });
      expect(res.status).toBe(401);
      expect(res.headers.get("WWW-Authenticate")).toBe("Bearer");
      expect(res.headers.get("Cache-Control")).toBe("no-store");
      expect(await res.json()).toEqual({ error: "Unauthorized" } satisfies ApiError);
    }
  });

  it("returns 400 JSON with Cache-Control: no-store for invalid domain query parameters", async () => {
    const harness = createTestHarness();
    const invalidPaths = [
      "/api/acme",
      `/api/acme?domain=${TEST_ACME_ROOT_DOMAIN},a.${TEST_ACME_ROOT_DOMAIN}`,
      `/api/acme?domain=${TEST_ACME_ROOT_DOMAIN}&extra=1`,
      "/api/acme?domain=example.com",
      `/api/acme?domain=not${TEST_ACME_ROOT_DOMAIN}`,
      `/api/acme?domain=${TEST_ACME_ROOT_DOMAIN}&domain=${TEST_ACME_ROOT_DOMAIN.toUpperCase()}`,
    ];

    for (const path of invalidPaths) {
      const res = await harness.request(path, {
        method: "POST",
        headers: { Authorization: `Bearer ${TEST_ACME_API_TOKEN}` },
      });
      expect(res.status, path).toBe(400);
      expect(res.headers.get("Cache-Control")).toBe("no-store");
      expect(await res.json()).toEqual({ error: expect.stringMatching(/.+/) });
    }
  });

  it("issues a P-384 certificate bundle over DNS-01 for apex and wildcard domains and deletes all TXT records", async () => {
    const harness = createTestHarness();

    const res = await harness.request(
      `/api/acme?domain=${TEST_ACME_ROOT_DOMAIN}&domain=*.${TEST_ACME_ROOT_DOMAIN}`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${TEST_ACME_API_TOKEN}` },
      },
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store");

    const body = valibot.parse(
      AcmeCertificateResponseTestSchema,
      await res.json(),
    ) satisfies AcmeCertificateResponse;

    expect(body.domains).toEqual([TEST_ACME_ROOT_DOMAIN, `*.${TEST_ACME_ROOT_DOMAIN}`]);
    expect(body.certificate).toBe(SAMPLE_CERT_CHAIN_PEM);
    expect(body.privateKey.startsWith("-----BEGIN PRIVATE KEY-----\n")).toBe(true);
    expect(body.privateKey.endsWith("\n-----END PRIVATE KEY-----\n")).toBe(true);

    // Verify returned privateKey is a valid ECDSA P-384 PKCS#8 key.
    const importedLeafKey = await importAcmeAccountKey(body.privateKey);
    expect(importedLeafKey.publicJwk.crv).toBe("P-384");
    expect(importedLeafKey.publicJwk.kty).toBe("EC");

    // Verify both DNS-01 TXT records were created for _acme-challenge.<root> and subsequently deleted.
    expect(harness.acmeDns.createdDnsRecords.length).toBe(2);
    expect(harness.acmeDns.createdDnsRecords.map((record) => record.name)).toEqual([
      `_acme-challenge.${TEST_ACME_ROOT_DOMAIN}`,
      `_acme-challenge.${TEST_ACME_ROOT_DOMAIN}`,
    ]);
    expect(harness.acmeDns.deletedDnsRecordIds).toEqual(
      harness.acmeDns.createdDnsRecords.map((record) => record.id),
    );
    expect(harness.acmeDns.activeDnsRecords.size).toBe(0);
  });

  it("returns 502 with no-store, cleans up TXT records, and never leaks secrets on upstream ACME CA or Cloudflare DNS errors", async () => {
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);

    // 1. Upstream ACME CA error (order becomes invalid after both TXT records are created)
    const acmeErrorHarness = createTestHarness();
    acmeErrorHarness.acmeDns.acmeErrorMode = "orderInvalid";
    const acmeErrorRes = await acmeErrorHarness.request(
      `/api/acme?domain=${TEST_ACME_ROOT_DOMAIN}&domain=*.${TEST_ACME_ROOT_DOMAIN}`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${TEST_ACME_API_TOKEN}` },
      },
    );
    expect(acmeErrorRes.status).toBe(502);
    expect(acmeErrorRes.headers.get("Cache-Control")).toBe("no-store");
    const acmeErrorText = await acmeErrorRes.text();
    expect(JSON.parse(acmeErrorText)).toEqual({
      error: "ACME certificate issuance failed",
    } satisfies ApiError);
    expect(acmeErrorHarness.acmeDns.createdDnsRecords.length).toBe(2);
    expect(acmeErrorHarness.acmeDns.deletedDnsRecordIds).toEqual(
      acmeErrorHarness.acmeDns.createdDnsRecords.map((record) => record.id),
    );
    expect(acmeErrorHarness.acmeDns.activeDnsRecords.size).toBe(0);

    // 2. Upstream Cloudflare DNS API error (second TXT creation fails after first TXT record was created)
    const dnsErrorHarness = createTestHarness();
    dnsErrorHarness.acmeDns.cloudflareCreateFailIndex = 1;
    const dnsErrorRes = await dnsErrorHarness.request(
      `/api/acme?domain=${TEST_ACME_ROOT_DOMAIN}&domain=*.${TEST_ACME_ROOT_DOMAIN}`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${TEST_ACME_API_TOKEN}` },
      },
    );
    expect(dnsErrorRes.status).toBe(502);
    expect(dnsErrorRes.headers.get("Cache-Control")).toBe("no-store");
    const dnsErrorText = await dnsErrorRes.text();
    expect(JSON.parse(dnsErrorText)).toEqual({
      error: "Cloudflare DNS API error during ACME issuance",
    } satisfies ApiError);
    expect(dnsErrorHarness.acmeDns.createdDnsRecords.length).toBe(1);
    expect(dnsErrorHarness.acmeDns.deletedDnsRecordIds).toEqual(
      dnsErrorHarness.acmeDns.createdDnsRecords.map((record) => record.id),
    );
    expect(dnsErrorHarness.acmeDns.activeDnsRecords.size).toBe(0);

    // Neither HTTP responses nor structured logs may contain secrets.
    expect(errorSpy).toHaveBeenCalledTimes(2);
    const secrets = [
      TEST_ACME_API_TOKEN,
      TEST_CLOUDFLARE_DNS_API_TOKEN,
      testAcmeAccountKeyPem.trim(),
    ];
    for (const secret of secrets) {
      expect(acmeErrorText).not.toContain(secret);
      expect(dnsErrorText).not.toContain(secret);
      for (const [logged] of errorSpy.mock.calls) {
        expect(String(logged)).not.toContain(secret);
      }
    }
  });
});
