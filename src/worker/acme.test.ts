/**
 * Unit and in-process protocol tests for the ACME v2 (RFC 8555) DNS-01 certificate issuance service (`src/worker/acme.ts`).
 *
 * # Coverage
 * - `verifyAcmeBearerAuth`: lazy fail-fast enforcement for `< 32`-char `ACME_API_TOKEN`, exact `"Bearer "` scheme validation, whitespace rejection, wrong-token rejection, and constant-time matching.
 * - `parseAcmeDomainsQuery`: apex, subdomain, multi-level subdomain, wildcard, case normalization, multi-domain ordering, 20-domain (unbounded) support, and rejection of unknown query params, missing/empty values, comma lists, duplicates, suffix spoofing, invalid wildcards, underscores, invalid dots/hyphens/spaces, non-ASCII lookalikes, 64-char labels, and >237-char base domains (ensuring `_acme-challenge.<baseDomain>` stays <= 253 chars).
 * - `issueAcmeCertificate`: full in-process RFC 8555 + Cloudflare DNS API state machine with real Web Crypto ECDSA P-384 JWS signature verification (`crypto.subtle.verify`), real DER CSR SAN and signature verification, RFC 8555 §7.1.4 wildcard authorizations (`wildcard: true` without `*.` in `identifier.value`), apex+wildcard dual TXT creation & cleanup, deduplication of authorization URLs / identical `(baseDomain, txtValue)` DNS writes / challenge trigger URLs, `badNonce` retry and retry-limit failure, already-`valid` authorization + `ready` order fast path, `Retry-After` clamping & polling timeout, order `identifiers` reconciliation, pre-finalize `"valid"` / `"processing"` and empty-`pending` rejection, unrequested in-zone and out-of-scope authorization rejection (including already-`valid` authorizations), strict PEM chain validation, sanitized network/body-read `AcmeUpstreamError` wrapping without secret leakage, order `"invalid"` cleanup, partial Cloudflare DNS create failure cleanup, `finally` DNS delete failure structured logging without secret leakage, and lazy `Cloudflare.Env` binding validation.
 */

import * as valibot from "valibot";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ACME_ROOT_DOMAIN,
  AcmeUpstreamError,
  issueAcmeCertificate,
  parseAcmeDomainsQuery,
  verifyAcmeBearerAuth,
} from "./acme.ts";
import { computeDns01TxtValue, encodeBase64Url, importAcmeAccountKey } from "./acme-crypto.ts";
import type { FetchFn } from "./github.ts";

const TEST_ACME_API_TOKEN = "acme-bearer-secret-token-0123456789abcdef";
const TEST_CLOUDFLARE_ZONE_ID = "0123456789abcdef0123456789abcdef";
const TEST_CLOUDFLARE_DNS_API_TOKEN = "cf-dns-secret-token-never-log-me-9876543210";
const TEST_ACME_ORIGIN = "https://acme-v02.api.letsencrypt.org";
const TEST_ACME_DIRECTORY_URL = "https://acme-v02.api.letsencrypt.org/directory";
const TEST_ACME_NEW_NONCE_URL = `${TEST_ACME_ORIGIN}/acme/new-nonce`;
const TEST_ACME_NEW_ACCOUNT_URL = `${TEST_ACME_ORIGIN}/acme/new-acct`;
const TEST_ACME_ACCOUNT_URL = `${TEST_ACME_ORIGIN}/acme/acct/42`;
const TEST_ACME_NEW_ORDER_URL = `${TEST_ACME_ORIGIN}/acme/new-order`;
const TEST_ACME_ORDER_URL = `${TEST_ACME_ORIGIN}/acme/order/42/100`;
const TEST_ACME_FINALIZE_URL = `${TEST_ACME_ORIGIN}/acme/finalize/42/100`;
const TEST_ACME_CERTIFICATE_URL = `${TEST_ACME_ORIGIN}/acme/cert/42/100`;

const SAMPLE_CERT_CHAIN_CRLF = [
  "-----BEGIN CERTIFICATE-----",
  "MIIBTESTLEAFDATA000000000000000000000000000000000000000000000000",
  "-----END CERTIFICATE-----",
  "",
  "-----BEGIN CERTIFICATE-----",
  "MIIBTESTINTERMEDIATEDATA0000000000000000000000000000000000000000",
  "-----END CERTIFICATE-----",
  "",
].join("\r\n");

const SAMPLE_CERT_CHAIN_LF = `${SAMPLE_CERT_CHAIN_CRLF.replaceAll("\r\n", "\n").trim()}\n`;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

afterEach(() => {
  vi.restoreAllMocks();
});

// ---------------------------------------------------------------------------
// Test Crypto, Base64url, and ASN.1 DER Verification Helpers (Pure Web Crypto)
// ---------------------------------------------------------------------------

function encodeStandardBase64ForTest(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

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

function formatPkcs8PemForTest(pkcs8Der: Uint8Array): string {
  const base64 = encodeStandardBase64ForTest(pkcs8Der);
  const lines: string[] = [];
  for (let offset = 0; offset < base64.length; offset += 64) {
    lines.push(base64.slice(offset, offset + 64));
  }
  return `-----BEGIN PRIVATE KEY-----\n${lines.join("\n")}\n-----END PRIVATE KEY-----\n`;
}

async function generateP384AccountKeyPem(): Promise<string> {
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
  return formatPkcs8PemForTest(new Uint8Array(pkcs8Buffer));
}

type DerElement = {
  readonly tag: number;
  readonly content: Uint8Array;
  readonly raw: Uint8Array;
  readonly nextOffset: number;
};

function readDerElement(bytes: Uint8Array, offset: number): DerElement {
  const tag = bytes[offset];
  const lengthByte = bytes[offset + 1];
  if (tag === undefined || lengthByte === undefined) {
    throw new Error(`Truncated DER TLV at offset ${offset}`);
  }

  let length: number;
  let headerLength: number;
  if ((lengthByte & 0x80) === 0) {
    length = lengthByte;
    headerLength = 2;
  } else {
    const octetCount = lengthByte & 0x7f;
    length = 0;
    for (let index = 0; index < octetCount; index += 1) {
      const octet = bytes[offset + 2 + index];
      if (octet === undefined) {
        throw new Error(`Truncated DER length octets at offset ${offset}`);
      }
      length = length * 256 + octet;
    }
    headerLength = 2 + octetCount;
  }

  const contentStart = offset + headerLength;
  const contentEnd = contentStart + length;
  if (contentEnd > bytes.length) {
    throw new Error(`DER element exceeds buffer bounds at offset ${offset}`);
  }

  return {
    tag,
    content: bytes.subarray(contentStart, contentEnd),
    raw: bytes.subarray(offset, contentEnd),
    nextOffset: contentEnd,
  };
}

function readDerChildren(container: Uint8Array): readonly DerElement[] {
  const children: DerElement[] = [];
  let offset = 0;
  while (offset < container.length) {
    const element = readDerElement(container, offset);
    children.push(element);
    offset = element.nextOffset;
  }
  return children;
}

function decodeDerPositiveIntegerFixed48(integerBytes: Uint8Array): Uint8Array {
  const unsigned =
    integerBytes.length > 1 && integerBytes[0] === 0x00 ? integerBytes.subarray(1) : integerBytes;
  const fixed = new Uint8Array(48);
  fixed.set(unsigned, 48 - unsigned.length);
  return fixed;
}

async function verifyAndExtractCsrInfo(csrDerBase64Url: string): Promise<{
  readonly domains: readonly string[];
  readonly publicJwk: {
    readonly crv: string | undefined;
    readonly kty: string | undefined;
    readonly x: string | undefined;
    readonly y: string | undefined;
  };
}> {
  const csrDer = decodeBase64UrlForTest(csrDerBase64Url);
  const root = readDerElement(csrDer, 0);
  const [certificationRequestInfo, _signatureAlgorithm, signatureBitString] = readDerChildren(
    root.content,
  );
  if (!certificationRequestInfo || !signatureBitString) {
    throw new Error("Malformed CSR top-level sequence");
  }

  const [_version, _subject, subjectPublicKeyInfo, attributes] = readDerChildren(
    certificationRequestInfo.content,
  );
  if (!subjectPublicKeyInfo || !attributes) {
    throw new Error("Malformed CertificationRequestInfo");
  }

  const publicKey = await crypto.subtle.importKey(
    "spki",
    subjectPublicKeyInfo.raw,
    { name: "ECDSA", namedCurve: "P-384" },
    true,
    ["verify"],
  );

  // Verify CSR ECDSA P-384 self-signature
  const derSignature = signatureBitString.content.subarray(1);
  const signatureSequence = readDerElement(derSignature, 0);
  const [rElement, sElement] = readDerChildren(signatureSequence.content);
  if (!rElement || !sElement) {
    throw new Error("Malformed CSR ECDSA signature sequence");
  }
  const p1363Signature = new Uint8Array(96);
  p1363Signature.set(decodeDerPositiveIntegerFixed48(rElement.content), 0);
  p1363Signature.set(decodeDerPositiveIntegerFixed48(sElement.content), 48);

  const isSignatureValid = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-384" },
    publicKey,
    p1363Signature,
    certificationRequestInfo.raw,
  );
  if (!isSignatureValid) {
    throw new Error("CSR self-signature verification failed");
  }

  // Extract SAN dNSName entries from attributes -> extensionRequest -> subjectAltName
  const [extensionRequest] = readDerChildren(attributes.content);
  if (!extensionRequest) {
    throw new Error("Missing CSR extensionRequest attribute");
  }
  const [_attributeOid, attributeSet] = readDerChildren(extensionRequest.content);
  if (!attributeSet) {
    throw new Error("Missing CSR extensionRequest value set");
  }
  const [extensionsSequence] = readDerChildren(attributeSet.content);
  if (!extensionsSequence) {
    throw new Error("Missing CSR extensions sequence");
  }
  const [sanExtension] = readDerChildren(extensionsSequence.content);
  if (!sanExtension) {
    throw new Error("Missing CSR subjectAltName extension");
  }
  const [_sanOid, sanOctetString] = readDerChildren(sanExtension.content);
  if (!sanOctetString) {
    throw new Error("Missing CSR subjectAltName octet string");
  }
  const generalNames = readDerElement(sanOctetString.content, 0);
  const domains = readDerChildren(generalNames.content).map((entry) => {
    if (entry.tag !== 0x82) {
      throw new Error(`Expected dNSName tag 0x82, got 0x${entry.tag.toString(16)}`);
    }
    return textDecoder.decode(entry.content);
  });

  const exportedJwk = await crypto.subtle.exportKey("jwk", publicKey);
  if (exportedJwk instanceof ArrayBuffer) {
    throw new Error("Expected JWK export for CSR SPKI public key");
  }

  return {
    domains,
    publicJwk: {
      crv: exportedJwk.crv,
      kty: exportedJwk.kty,
      x: exportedJwk.x,
      y: exportedJwk.y,
    },
  };
}

// ---------------------------------------------------------------------------
// Stateful In-Process ACME v2 + Cloudflare DNS API Mock Fixture
// ---------------------------------------------------------------------------

const FlattenedJwsSchema = valibot.object({
  protected: valibot.string(),
  payload: valibot.string(),
  signature: valibot.string(),
});

const EcP384JwkSchema = valibot.object({
  kty: valibot.literal("EC"),
  crv: valibot.literal("P-384"),
  x: valibot.string(),
  y: valibot.string(),
});

const JwsProtectedHeaderSchema = valibot.object({
  alg: valibot.string(),
  nonce: valibot.string(),
  url: valibot.string(),
  jwk: valibot.optional(EcP384JwkSchema),
  kid: valibot.optional(valibot.string()),
});

const NewOrderPayloadSchema = valibot.object({
  identifiers: valibot.array(
    valibot.object({
      type: valibot.literal("dns"),
      value: valibot.string(),
    }),
  ),
});

const FinalizePayloadSchema = valibot.object({
  csr: valibot.string(),
});

const CloudflareCreateTxtBodySchema = valibot.object({
  type: valibot.literal("TXT"),
  name: valibot.string(),
  content: valibot.string(),
  ttl: valibot.number(),
});

interface MockDnsRecord {
  readonly id: string;
  readonly type: "TXT";
  readonly name: string;
  readonly content: string;
  readonly ttl: number;
}

interface VerifiedJwsRecord {
  readonly url: string;
  readonly headerKind: "jwk" | "kid";
  readonly nonce: string;
  readonly isPostAsGet: boolean;
  readonly decodedPayload: string | null;
}

interface PollStepConfig {
  readonly status: "pending" | "ready" | "processing" | "valid" | "invalid";
  readonly retryAfter: string | null;
  readonly errorDetail: string | null;
}

interface MockAcmeAndDnsOptions {
  readonly badNonceTargetUrl: string | null;
  readonly badNonceFailureCount: number;
  readonly networkRejectTargetUrl: string | null;
  readonly hasPreValidatedAuthorizations: boolean;
  readonly initialOrderStatus: "pending" | "ready" | "processing" | "valid" | "invalid";
  readonly hasEmptyOrderAuthorizations: boolean;
  readonly shouldDuplicateAuthorizationUrls: boolean;
  readonly sharedChallengeToken: string | null;
  readonly shouldShareChallengeUrl: boolean;
  readonly preFinalizePollSteps: readonly PollStepConfig[];
  readonly finalizeResponseStatus: "processing" | "valid" | "invalid";
  readonly finalizeRetryAfter: string | null;
  readonly postFinalizePollSteps: readonly PollStepConfig[];
  readonly overrideOrderIdentifiers:
    | readonly {
        readonly type: "dns";
        readonly value: string;
      }[]
    | null;
  readonly overrideAuthorizationIdentifierValue: string | null;
  readonly overrideAuthorizationWildcard: boolean | null;
  readonly cloudflareCreateFailIndex: number | null;
  readonly cloudflareCreateFailMode: "http500" | "apiError" | "networkReject";
  readonly cloudflareDeleteFailMode: "none" | "http500" | "apiError" | "networkReject";
  readonly certificatePemResponse: string;
  readonly shouldFailCertificateBodyRead: boolean;
}

interface MockAcmeAndDnsState {
  readonly fetchFn: FetchFn;
  readonly verifiedJwsRequests: VerifiedJwsRecord[];
  readonly createdDnsRecords: MockDnsRecord[];
  readonly activeDnsRecords: Map<string, MockDnsRecord>;
  readonly deletedDnsRecordIds: string[];
  readonly challengedAuthorizationIds: string[];
  readonly observedEvents: string[];
  csrDomains: readonly string[] | null;
  csrPublicJwk: {
    readonly crv: string | undefined;
    readonly kty: string | undefined;
    readonly x: string | undefined;
    readonly y: string | undefined;
  } | null;
  newNonceRequests: number;
  certificateAcceptHeader: string | null;
}

function createStubAssetsFetcher(): Fetcher {
  return {
    async fetch(): Promise<Response> {
      return new Response("Not found", { status: 404 });
    },
    connect(): never {
      throw new Error("connect not implemented in test ASSETS stub");
    },
  };
}

// `bindings.text(...)` narrows `ACME_DIRECTORY_URL` to its default literal in generated Worker types,
// while Cloudflare Dashboard text bindings can still be overridden to arbitrary strings at runtime.
function withRuntimeDirectoryUrl(env: Cloudflare.Env, directoryUrl: string): Cloudflare.Env {
  return {
    ...env,
    ACME_DIRECTORY_URL: directoryUrl as Cloudflare.Env["ACME_DIRECTORY_URL"],
  };
}

function createTestEnv(
  accountPrivateKeyPem: string,
  overrides: Partial<Cloudflare.Env> = {},
): Cloudflare.Env {
  return {
    ASSETS: createStubAssetsFetcher(),
    GITHUB_REPO: "EAimTY/eaimty.com",
    GITHUB_TOKEN: "ghp_test_token_unused",
    GITHUB_APP_CLIENT_ID: "Iv1.testClientId",
    GITHUB_APP_CLIENT_SECRET: "test-client-secret",
    SESSION_SECRET: "test-session-secret-0123456789abcdef",
    ACME_DIRECTORY_URL: TEST_ACME_DIRECTORY_URL,
    ACME_API_TOKEN: TEST_ACME_API_TOKEN,
    ACME_ACCOUNT_PRIVATE_KEY: accountPrivateKeyPem,
    CLOUDFLARE_ZONE_ID: TEST_CLOUDFLARE_ZONE_ID,
    CLOUDFLARE_DNS_API_TOKEN: TEST_CLOUDFLARE_DNS_API_TOKEN,
    ...overrides,
  };
}

function resolveRequestUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") {
    return input;
  }
  if (input instanceof URL) {
    return input.toString();
  }
  return input.url;
}

function createMockAcmeAndDnsFixture(
  overrides: Partial<MockAcmeAndDnsOptions> = {},
): MockAcmeAndDnsState {
  const config: MockAcmeAndDnsOptions = {
    badNonceTargetUrl: overrides.badNonceTargetUrl ?? null,
    badNonceFailureCount: overrides.badNonceFailureCount ?? 0,
    networkRejectTargetUrl: overrides.networkRejectTargetUrl ?? null,
    hasPreValidatedAuthorizations: overrides.hasPreValidatedAuthorizations ?? false,
    initialOrderStatus: overrides.initialOrderStatus ?? "pending",
    hasEmptyOrderAuthorizations: overrides.hasEmptyOrderAuthorizations ?? false,
    shouldDuplicateAuthorizationUrls: overrides.shouldDuplicateAuthorizationUrls ?? false,
    sharedChallengeToken: overrides.sharedChallengeToken ?? null,
    shouldShareChallengeUrl: overrides.shouldShareChallengeUrl ?? false,
    preFinalizePollSteps: overrides.preFinalizePollSteps ?? [],
    finalizeResponseStatus: overrides.finalizeResponseStatus ?? "valid",
    finalizeRetryAfter: overrides.finalizeRetryAfter ?? null,
    postFinalizePollSteps: overrides.postFinalizePollSteps ?? [],
    overrideOrderIdentifiers: overrides.overrideOrderIdentifiers ?? null,
    overrideAuthorizationIdentifierValue: overrides.overrideAuthorizationIdentifierValue ?? null,
    overrideAuthorizationWildcard: overrides.overrideAuthorizationWildcard ?? null,
    cloudflareCreateFailIndex: overrides.cloudflareCreateFailIndex ?? null,
    cloudflareCreateFailMode: overrides.cloudflareCreateFailMode ?? "http500",
    cloudflareDeleteFailMode: overrides.cloudflareDeleteFailMode ?? "none",
    certificatePemResponse: overrides.certificatePemResponse ?? SAMPLE_CERT_CHAIN_CRLF,
    shouldFailCertificateBodyRead: overrides.shouldFailCertificateBodyRead ?? false,
  };

  let nonceSequence = 0;
  const activeNonces = new Set<string>();
  const issueNonce = (): string => {
    nonceSequence += 1;
    const nonce = `replay-nonce-${String(nonceSequence).padStart(4, "0")}`;
    activeNonces.add(nonce);
    return nonce;
  };

  let badNonceRemaining = config.badNonceFailureCount;
  let accountVerifyKey: CryptoKey | null = null;
  let accountThumbprint: string | null = null;

  interface MockAuthorization {
    readonly id: string;
    readonly url: string;
    readonly challengeUrl: string;
    readonly identifierValue: string;
    readonly isWildcard: boolean;
    readonly baseDomain: string;
    readonly token: string;
    status: "pending" | "valid" | "invalid";
  }

  let orderIdentifiers: readonly { readonly type: "dns"; readonly value: string }[] = [];
  let orderAuthorizationUrls: string[] = [];
  let authorizations: MockAuthorization[] = [];
  let orderStatus: "pending" | "ready" | "processing" | "valid" | "invalid" =
    config.initialOrderStatus;
  let orderErrorDetail: string | null = null;
  let hasFinalized = false;
  let preFinalizePollIndex = 0;
  let postFinalizePollIndex = 0;
  let nextDnsRecordSequence = 0;
  let cloudflareCreateAttempts = 0;

  const state: MockAcmeAndDnsState = {
    verifiedJwsRequests: [],
    createdDnsRecords: [],
    activeDnsRecords: new Map<string, MockDnsRecord>(),
    deletedDnsRecordIds: [],
    challengedAuthorizationIds: [],
    observedEvents: [],
    csrDomains: null,
    csrPublicJwk: null,
    newNonceRequests: 0,
    certificateAcceptHeader: null,
    fetchFn: async (input, init) => {
      const url = resolveRequestUrl(input);
      const method = (init?.method ?? "GET").toUpperCase();
      const headers = new Headers(init?.headers);

      if (config.networkRejectTargetUrl === url) {
        throw new Error(`Simulated ACME socket failure for ${url}`);
      }

      // ---------------------------------------------------------------------
      // Cloudflare DNS API endpoints
      // ---------------------------------------------------------------------
      const cloudflareCreateUrl = `https://api.cloudflare.com/client/v4/zones/${TEST_CLOUDFLARE_ZONE_ID}/dns_records`;
      if (url === cloudflareCreateUrl && method === "POST") {
        expect(headers.get("Authorization")).toBe(`Bearer ${TEST_CLOUDFLARE_DNS_API_TOKEN}`);
        expect(headers.get("Content-Type")).toBe("application/json");

        const attemptIndex = cloudflareCreateAttempts;
        cloudflareCreateAttempts += 1;
        state.observedEvents.push(`cf:create:${attemptIndex}`);

        if (config.cloudflareCreateFailIndex === attemptIndex) {
          if (config.cloudflareCreateFailMode === "networkReject") {
            throw new Error(`Simulated DNS create socket failure for ${url}`);
          }
          if (config.cloudflareCreateFailMode === "http500") {
            return new Response(
              JSON.stringify({
                success: false,
                errors: [{ code: 10000, message: "Cloudflare internal failure" }],
              }),
              { status: 500, headers: { "Content-Type": "application/json" } },
            );
          }
          return new Response(
            JSON.stringify({
              success: false,
              errors: [{ code: 81057, message: "DNS record creation denied" }],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }

        const rawBody = typeof init?.body === "string" ? init.body : "";
        const parsedBody = valibot.parse(CloudflareCreateTxtBodySchema, JSON.parse(rawBody));
        const hasDuplicateRecord = Array.from(state.activeDnsRecords.values()).some(
          (existing) =>
            existing.name === parsedBody.name && existing.content === parsedBody.content,
        );
        if (hasDuplicateRecord) {
          return new Response(
            JSON.stringify({
              success: false,
              errors: [{ code: 81058, message: "An identical record already exists" }],
            }),
            { status: 400, headers: { "Content-Type": "application/json" } },
          );
        }

        nextDnsRecordSequence += 1;
        const record: MockDnsRecord = {
          id: `cf-txt-record-${nextDnsRecordSequence}`,
          type: parsedBody.type,
          name: parsedBody.name,
          content: parsedBody.content,
          ttl: parsedBody.ttl,
        };
        state.createdDnsRecords.push(record);
        state.activeDnsRecords.set(record.id, record);

        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            messages: [],
            result: record,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      const cloudflareDeletePrefix = `${cloudflareCreateUrl}/`;
      if (url.startsWith(cloudflareDeletePrefix) && method === "DELETE") {
        expect(headers.get("Authorization")).toBe(`Bearer ${TEST_CLOUDFLARE_DNS_API_TOKEN}`);
        const recordId = decodeURIComponent(url.slice(cloudflareDeletePrefix.length));
        state.observedEvents.push(`cf:delete:${recordId}`);

        if (config.cloudflareDeleteFailMode === "networkReject") {
          throw new Error(`Simulated DNS delete socket failure for ${url}`);
        }
        if (config.cloudflareDeleteFailMode === "http500") {
          return new Response(
            JSON.stringify({
              success: false,
              errors: [{ code: 500, message: "Cleanup service unavailable" }],
            }),
            { status: 500, headers: { "Content-Type": "application/json" } },
          );
        }
        if (config.cloudflareDeleteFailMode === "apiError") {
          return new Response(
            JSON.stringify({
              success: false,
              errors: [{ code: 81044, message: "Record deletion rejected" }],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }

        state.activeDnsRecords.delete(recordId);
        state.deletedDnsRecordIds.push(recordId);

        return new Response(
          JSON.stringify({
            success: true,
            errors: [],
            messages: [],
            result: { id: recordId },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      // ---------------------------------------------------------------------
      // ACME Directory & Nonce Endpoints
      // ---------------------------------------------------------------------
      if (url === TEST_ACME_DIRECTORY_URL && method === "GET") {
        state.observedEvents.push("acme:directory");
        return new Response(
          JSON.stringify({
            newNonce: TEST_ACME_NEW_NONCE_URL,
            newAccount: TEST_ACME_NEW_ACCOUNT_URL,
            newOrder: TEST_ACME_NEW_ORDER_URL,
            revokeCert: `${TEST_ACME_ORIGIN}/acme/revoke-cert`,
            meta: {
              website: "https://letsencrypt.org",
              termsOfService: "https://letsencrypt.org/documents/LE-SA.pdf",
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      if (url === TEST_ACME_NEW_NONCE_URL && method === "HEAD") {
        state.newNonceRequests += 1;
        state.observedEvents.push("acme:newNonce");
        return new Response(null, {
          status: 200,
          headers: {
            "Replay-Nonce": issueNonce(),
            "Cache-Control": "no-store",
          },
        });
      }

      // ---------------------------------------------------------------------
      // ACME Signed JWS POST Endpoints
      // ---------------------------------------------------------------------
      if (url.startsWith(TEST_ACME_ORIGIN) && method === "POST") {
        expect(headers.get("Content-Type")).toBe("application/jose+json");

        const rawBody = typeof init?.body === "string" ? init.body : "";
        const jws = valibot.parse(FlattenedJwsSchema, JSON.parse(rawBody));
        const protectedJsonText = textDecoder.decode(decodeBase64UrlForTest(jws.protected));
        const protectedHeader = valibot.parse(
          JwsProtectedHeaderSchema,
          JSON.parse(protectedJsonText),
        );

        expect(protectedHeader.alg).toBe("ES384");
        expect(protectedHeader.url).toBe(url);

        // Enforce strict one-time Replay-Nonce consumption
        expect(activeNonces.has(protectedHeader.nonce)).toBe(true);
        activeNonces.delete(protectedHeader.nonce);

        let headerKind: "jwk" | "kid";
        if (url === TEST_ACME_NEW_ACCOUNT_URL) {
          expect(protectedHeader.jwk).toBeDefined();
          expect(protectedHeader.kid).toBeUndefined();
          const jwk = protectedHeader.jwk;
          if (jwk === undefined) {
            throw new Error("Expected jwk on newAccount");
          }
          headerKind = "jwk";
          accountVerifyKey = await crypto.subtle.importKey(
            "jwk",
            jwk,
            { name: "ECDSA", namedCurve: "P-384" },
            true,
            ["verify"],
          );
          const canonicalThumbprintJson = JSON.stringify({
            crv: jwk.crv,
            kty: jwk.kty,
            x: jwk.x,
            y: jwk.y,
          });
          const thumbprintDigest = await crypto.subtle.digest(
            "SHA-256",
            textEncoder.encode(canonicalThumbprintJson),
          );
          accountThumbprint = encodeBase64Url(new Uint8Array(thumbprintDigest));
        } else {
          expect(protectedHeader.kid).toBe(TEST_ACME_ACCOUNT_URL);
          expect(protectedHeader.jwk).toBeUndefined();
          headerKind = "kid";
        }

        if (accountVerifyKey === null) {
          throw new Error("Account public key not registered before subsequent ACME request");
        }

        const signatureBytes = decodeBase64UrlForTest(jws.signature);
        expect(signatureBytes.length).toBe(96);
        const signingInput = textEncoder.encode(`${jws.protected}.${jws.payload}`);
        const isSignatureValid = await crypto.subtle.verify(
          { name: "ECDSA", hash: "SHA-384" },
          accountVerifyKey,
          signatureBytes,
          signingInput,
        );
        expect(isSignatureValid).toBe(true);

        const isPostAsGet = jws.payload === "";
        const decodedPayload = isPostAsGet
          ? null
          : textDecoder.decode(decodeBase64UrlForTest(jws.payload));

        state.verifiedJwsRequests.push({
          url,
          headerKind,
          nonce: protectedHeader.nonce,
          isPostAsGet,
          decodedPayload,
        });

        // Simulate badNonce rejection on target URL
        if (config.badNonceTargetUrl === url && badNonceRemaining > 0) {
          badNonceRemaining -= 1;
          state.observedEvents.push(`acme:badNonce:${url}`);
          return new Response(
            JSON.stringify({
              type: "urn:ietf:params:acme:error:badNonce",
              detail: "JWS has an invalid anti-replay nonce",
              status: 400,
            }),
            {
              status: 400,
              headers: {
                "Content-Type": "application/problem+json",
                "Replay-Nonce": issueNonce(),
              },
            },
          );
        }

        const acmeJsonResponse = (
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
          state.observedEvents.push("acme:newAccount");
          expect(decodedPayload).toBe(JSON.stringify({ termsOfServiceAgreed: true }));
          return acmeJsonResponse({ status: "valid" }, 200, {
            Location: TEST_ACME_ACCOUNT_URL,
          });
        }

        if (url === TEST_ACME_NEW_ORDER_URL) {
          state.observedEvents.push("acme:newOrder");
          const parsedOrderReq = valibot.parse(
            NewOrderPayloadSchema,
            JSON.parse(decodedPayload ?? ""),
          );
          orderIdentifiers = config.overrideOrderIdentifiers ?? parsedOrderReq.identifiers;
          authorizations = parsedOrderReq.identifiers.map((identifier, index) => {
            const authId = String(index + 1);
            const isRequestedWildcard = identifier.value.startsWith("*.");
            const defaultBaseDomain = isRequestedWildcard
              ? identifier.value.slice(2).toLowerCase()
              : identifier.value.toLowerCase();
            const identifierValue =
              config.overrideAuthorizationIdentifierValue ?? defaultBaseDomain;
            const isWildcard =
              config.overrideAuthorizationWildcard ??
              (config.overrideAuthorizationIdentifierValue === null ? isRequestedWildcard : false);
            const baseDomain = identifierValue.toLowerCase().replace(/^\*\./, "");
            return {
              id: authId,
              url: `${TEST_ACME_ORIGIN}/acme/authz/${authId}`,
              challengeUrl: config.shouldShareChallengeUrl
                ? `${TEST_ACME_ORIGIN}/acme/chall/shared/dns01`
                : `${TEST_ACME_ORIGIN}/acme/chall/${authId}/dns01`,
              identifierValue,
              isWildcard,
              baseDomain,
              token:
                config.sharedChallengeToken ?? `acme-dns01-token-${authId}-secret-challenge-value`,
              status: config.hasPreValidatedAuthorizations ? "valid" : "pending",
            };
          });
          orderAuthorizationUrls = config.hasEmptyOrderAuthorizations
            ? []
            : config.shouldDuplicateAuthorizationUrls
              ? authorizations.flatMap((entry) => [entry.url, entry.url])
              : authorizations.map((entry) => entry.url);

          return acmeJsonResponse(
            {
              status: orderStatus,
              identifiers: orderIdentifiers,
              authorizations: orderAuthorizationUrls,
              finalize: TEST_ACME_FINALIZE_URL,
              ...(orderStatus === "valid" ? { certificate: TEST_ACME_CERTIFICATE_URL } : {}),
            },
            201,
            { Location: TEST_ACME_ORDER_URL },
          );
        }

        const matchedAuth = authorizations.find((entry) => entry.url === url);
        if (matchedAuth !== undefined) {
          state.observedEvents.push(`acme:authz:${matchedAuth.id}`);
          expect(isPostAsGet).toBe(true);
          return acmeJsonResponse({
            identifier: { type: "dns", value: matchedAuth.identifierValue },
            ...(matchedAuth.isWildcard ? { wildcard: true } : {}),
            status: matchedAuth.status,
            challenges: [
              {
                type: "http-01",
                url: `${TEST_ACME_ORIGIN}/acme/chall/${matchedAuth.id}/http01`,
                token: `http-token-${matchedAuth.id}`,
                status: matchedAuth.status,
              },
              {
                type: "dns-01",
                url: matchedAuth.challengeUrl,
                token: matchedAuth.token,
                status: matchedAuth.status,
              },
            ],
          });
        }

        const matchedChallengeAuths = authorizations.filter((entry) => entry.challengeUrl === url);
        const primaryChallengeAuth = matchedChallengeAuths[0];
        if (primaryChallengeAuth !== undefined) {
          state.observedEvents.push(`acme:challenge:${primaryChallengeAuth.id}`);
          expect(decodedPayload).toBe("{}");
          if (accountThumbprint === null) {
            throw new Error("Missing account thumbprint during challenge verification");
          }
          const expectedTxt = await computeDns01TxtValue(
            primaryChallengeAuth.token,
            accountThumbprint,
          );
          const expectedName = `_acme-challenge.${primaryChallengeAuth.baseDomain}`;
          const hasMatchingTxt = Array.from(state.activeDnsRecords.values()).some(
            (record) => record.name === expectedName && record.content === expectedTxt,
          );
          expect(hasMatchingTxt).toBe(true);

          for (const matchedChallengeAuth of matchedChallengeAuths) {
            matchedChallengeAuth.status = "valid";
          }
          state.challengedAuthorizationIds.push(primaryChallengeAuth.id);

          if (
            config.preFinalizePollSteps.length === 0 &&
            authorizations.every((entry) => entry.status === "valid")
          ) {
            orderStatus = "ready";
          }

          return acmeJsonResponse({
            type: "dns-01",
            url: primaryChallengeAuth.challengeUrl,
            token: primaryChallengeAuth.token,
            status: "processing",
          });
        }

        if (url === TEST_ACME_ORDER_URL) {
          state.observedEvents.push(`acme:pollOrder:${hasFinalized ? "post" : "pre"}`);
          expect(isPostAsGet).toBe(true);

          let retryAfterHeader: string | null = null;
          if (!hasFinalized && config.preFinalizePollSteps.length > 0) {
            const step =
              config.preFinalizePollSteps[
                Math.min(preFinalizePollIndex, config.preFinalizePollSteps.length - 1)
              ];
            preFinalizePollIndex += 1;
            if (step !== undefined) {
              orderStatus = step.status;
              retryAfterHeader = step.retryAfter;
              orderErrorDetail = step.errorDetail;
            }
          } else if (hasFinalized && config.postFinalizePollSteps.length > 0) {
            const step =
              config.postFinalizePollSteps[
                Math.min(postFinalizePollIndex, config.postFinalizePollSteps.length - 1)
              ];
            postFinalizePollIndex += 1;
            if (step !== undefined) {
              orderStatus = step.status;
              retryAfterHeader = step.retryAfter;
              orderErrorDetail = step.errorDetail;
            }
          }

          const extraHeaders: Record<string, string> =
            retryAfterHeader === null ? {} : { "Retry-After": retryAfterHeader };

          return acmeJsonResponse(
            {
              status: orderStatus,
              identifiers: orderIdentifiers,
              authorizations: orderAuthorizationUrls,
              finalize: TEST_ACME_FINALIZE_URL,
              ...(orderStatus === "valid" ? { certificate: TEST_ACME_CERTIFICATE_URL } : {}),
              ...(orderStatus === "invalid" && orderErrorDetail !== null
                ? {
                    error: {
                      type: "urn:ietf:params:acme:error:dns",
                      detail: orderErrorDetail,
                    },
                  }
                : {}),
            },
            200,
            extraHeaders,
          );
        }

        if (url === TEST_ACME_FINALIZE_URL) {
          state.observedEvents.push("acme:finalize");
          hasFinalized = true;
          const parsedFinalize = valibot.parse(
            FinalizePayloadSchema,
            JSON.parse(decodedPayload ?? ""),
          );
          const csrInfo = await verifyAndExtractCsrInfo(parsedFinalize.csr);
          state.csrDomains = csrInfo.domains;
          state.csrPublicJwk = csrInfo.publicJwk;

          orderStatus = config.finalizeResponseStatus;
          const extraHeaders: Record<string, string> =
            config.finalizeRetryAfter === null ? {} : { "Retry-After": config.finalizeRetryAfter };

          return acmeJsonResponse(
            {
              status: orderStatus,
              identifiers: orderIdentifiers,
              authorizations: orderAuthorizationUrls,
              finalize: TEST_ACME_FINALIZE_URL,
              ...(orderStatus === "valid" ? { certificate: TEST_ACME_CERTIFICATE_URL } : {}),
              ...(orderStatus === "invalid"
                ? {
                    error: {
                      type: "urn:ietf:params:acme:error:badCSR",
                      detail: "CSR rejected by mock CA",
                    },
                  }
                : {}),
            },
            200,
            extraHeaders,
          );
        }

        if (url === TEST_ACME_CERTIFICATE_URL) {
          state.observedEvents.push("acme:certificate");
          expect(isPostAsGet).toBe(true);
          state.certificateAcceptHeader = headers.get("Accept");
          if (config.shouldFailCertificateBodyRead) {
            const brokenStream = new ReadableStream<Uint8Array>({
              start(controller) {
                controller.error(new Error("Simulated certificate body stream reset"));
              },
            });
            return new Response(brokenStream, {
              status: 200,
              headers: {
                "Content-Type": "application/pem-certificate-chain",
                "Replay-Nonce": issueNonce(),
              },
            });
          }
          return new Response(config.certificatePemResponse, {
            status: 200,
            headers: {
              "Content-Type": "application/pem-certificate-chain",
              "Replay-Nonce": issueNonce(),
            },
          });
        }
      }

      throw new Error(`Unhandled mock fetch request: ${method} ${url}`);
    },
  };

  return state;
}

// ---------------------------------------------------------------------------
// 1. verifyAcmeBearerAuth
// ---------------------------------------------------------------------------

describe("verifyAcmeBearerAuth", () => {
  it("fails fast when configured ACME_API_TOKEN is empty or shorter than 32 characters", () => {
    expect(() => verifyAcmeBearerAuth(undefined, "")).toThrow(
      "ACME_API_TOKEN must be at least 32 characters",
    );
    expect(() => verifyAcmeBearerAuth(`Bearer ${"a".repeat(31)}`, "a".repeat(31))).toThrow(
      "ACME_API_TOKEN must be at least 32 characters",
    );
  });

  it("accepts an exact matching Bearer token with >= 32 characters", () => {
    const minLengthToken = "x".repeat(32);
    expect(verifyAcmeBearerAuth(`Bearer ${minLengthToken}`, minLengthToken)).toBe(true);
    expect(verifyAcmeBearerAuth(`Bearer ${TEST_ACME_API_TOKEN}`, TEST_ACME_API_TOKEN)).toBe(true);
  });

  it("rejects missing, malformed, wrong-scheme, whitespace-containing, and mismatched Authorization headers", () => {
    const rejectedHeaders: readonly (string | undefined)[] = [
      undefined,
      "",
      "Bearer",
      "Bearer ",
      `Basic ${TEST_ACME_API_TOKEN}`,
      `bearer ${TEST_ACME_API_TOKEN}`,
      `BEARER ${TEST_ACME_API_TOKEN}`,
      `Bearer${TEST_ACME_API_TOKEN}`,
      `Bearer  ${TEST_ACME_API_TOKEN}`,
      `Bearer ${TEST_ACME_API_TOKEN} `,
      `Bearer ${TEST_ACME_API_TOKEN}\textra`,
      `Bearer ${TEST_ACME_API_TOKEN}\nextra`,
      `Bearer ${TEST_ACME_API_TOKEN.slice(0, -1)}X`,
      `Bearer ${TEST_ACME_API_TOKEN}extra`,
      `Bearer ${TEST_ACME_API_TOKEN.slice(0, -1)}`,
    ];

    for (const header of rejectedHeaders) {
      expect(verifyAcmeBearerAuth(header, TEST_ACME_API_TOKEN)).toBe(false);
    }
  });
});

// ---------------------------------------------------------------------------
// 2. parseAcmeDomainsQuery
// ---------------------------------------------------------------------------

describe("parseAcmeDomainsQuery", () => {
  it("accepts apex, subdomains, wildcards, case normalization, ordered lists, and 20+ domains with no artificial upper bound", () => {
    expect(parseAcmeDomainsQuery(new URL("https://eaimty.com/api/acme?domain=eaimty.com"))).toEqual(
      { ok: true, domains: ["eaimty.com"] },
    );

    expect(
      parseAcmeDomainsQuery(new URL("https://eaimty.com/api/acme?domain=sub.eaimty.com")),
    ).toEqual({ ok: true, domains: ["sub.eaimty.com"] });

    expect(
      parseAcmeDomainsQuery(new URL("https://eaimty.com/api/acme?domain=a.b.c.eaimty.com")),
    ).toEqual({ ok: true, domains: ["a.b.c.eaimty.com"] });

    expect(
      parseAcmeDomainsQuery(new URL("https://eaimty.com/api/acme?domain=*.eaimty.com")),
    ).toEqual({ ok: true, domains: ["*.eaimty.com"] });

    expect(
      parseAcmeDomainsQuery(new URL("https://eaimty.com/api/acme?domain=*.sub.eaimty.com")),
    ).toEqual({ ok: true, domains: ["*.sub.eaimty.com"] });

    expect(
      parseAcmeDomainsQuery(
        new URL(
          "https://eaimty.com/api/acme?domain=SUB.EAIMTY.COM&domain=*.API.EAIMTY.COM&domain=eaimty.com",
        ),
      ),
    ).toEqual({ ok: true, domains: ["sub.eaimty.com", "*.api.eaimty.com", "eaimty.com"] });

    // Max valid 63-character label and exact 237-character base domain (_acme-challenge.<base> === 253)
    const maxLabel = "a".repeat(63);
    expect(
      parseAcmeDomainsQuery(new URL(`https://eaimty.com/api/acme?domain=${maxLabel}.eaimty.com`)),
    ).toEqual({ ok: true, domains: [`${maxLabel}.eaimty.com`] });

    // 63 + 1 + 63 + 1 + 63 + 1 + 34 + 1 + 10 ("eaimty.com") = 237 characters exactly
    const maxLengthBaseDomain = `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(34)}.${ACME_ROOT_DOMAIN}`;
    expect(maxLengthBaseDomain.length).toBe(237);
    expect(`_acme-challenge.${maxLengthBaseDomain}`.length).toBe(253);
    expect(
      parseAcmeDomainsQuery(new URL(`https://eaimty.com/api/acme?domain=${maxLengthBaseDomain}`)),
    ).toEqual({ ok: true, domains: [maxLengthBaseDomain] });
    expect(
      parseAcmeDomainsQuery(new URL(`https://eaimty.com/api/acme?domain=*.${maxLengthBaseDomain}`)),
    ).toEqual({ ok: true, domains: [`*.${maxLengthBaseDomain}`] });

    // 20 domains proving no artificial cap and exact order preservation
    const twentyDomains = [
      "eaimty.com",
      "*.eaimty.com",
      ...Array.from({ length: 18 }, (_, index) => `svc-${index + 1}.eaimty.com`),
    ];
    const queryUrl = new URL("https://eaimty.com/api/acme");
    for (const domain of twentyDomains) {
      queryUrl.searchParams.append("domain", domain);
    }
    expect(parseAcmeDomainsQuery(queryUrl)).toEqual({ ok: true, domains: twentyDomains });
  });

  it("rejects unknown query parameters, missing/empty values, comma lists, duplicates, spoofing, invalid wildcards, and invalid DNS labels/lengths", () => {
    expect(parseAcmeDomainsQuery(new URL("https://eaimty.com/api/acme"))).toEqual({
      ok: false,
      error: "At least one domain query parameter is required",
    });

    expect(
      parseAcmeDomainsQuery(new URL("https://eaimty.com/api/acme?domains=eaimty.com")),
    ).toEqual({
      ok: false,
      error: "Only the domain query parameter is supported",
    });

    expect(
      parseAcmeDomainsQuery(new URL("https://eaimty.com/api/acme?domain=eaimty.com&extra=1")),
    ).toEqual({
      ok: false,
      error: "Only the domain query parameter is supported",
    });

    expect(
      parseAcmeDomainsQuery(
        new URL("https://eaimty.com/api/acme?domain=eaimty.com&domain=EAIMTY.COM"),
      ),
    ).toEqual({
      ok: false,
      error: "Duplicate domain: eaimty.com",
    });

    expect(
      parseAcmeDomainsQuery(
        new URL("https://eaimty.com/api/acme?domain=*.sub.eaimty.com&domain=*.SUB.EAIMTY.COM"),
      ),
    ).toEqual({
      ok: false,
      error: "Duplicate domain: *.sub.eaimty.com",
    });

    expect(parseAcmeDomainsQuery(new URL("https://eaimty.com/api/acme?domain="))).toEqual({
      ok: false,
      error: "Domain query parameter must not be empty",
    });

    // 63 + 1 + 63 + 1 + 63 + 1 + 35 + 1 + 10 = 238 characters (_acme-challenge.<base> === 254 > 253)
    const tooLongBaseDomain = `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(35)}.${ACME_ROOT_DOMAIN}`;
    expect(tooLongBaseDomain.length).toBe(238);
    expect(`_acme-challenge.${tooLongBaseDomain}`.length).toBe(254);

    const invalidDomainInputs: readonly string[] = [
      "",
      "eaimty.com,a.eaimty.com",
      "evileaimty.com",
      "not-eaimty.com",
      "eaimty.com.evil.com",
      "*.evileaimty.com",
      "*",
      "*.",
      "*.com",
      "*.*.eaimty.com",
      "foo*.eaimty.com",
      "sub.*.eaimty.com",
      "_acme-challenge.eaimty.com",
      ".eaimty.com",
      "eaimty.com.",
      "a..eaimty.com",
      "-sub.eaimty.com",
      "sub-.eaimty.com",
      " eaimty.com",
      "eaimty.com ",
      "sub domain.eaimty.com",
      "\u212A.eaimty.com",
      "café.eaimty.com",
      `${"a".repeat(64)}.eaimty.com`,
      tooLongBaseDomain,
    ];

    for (const invalidDomain of invalidDomainInputs) {
      const url = new URL("https://eaimty.com/api/acme");
      url.searchParams.append("domain", invalidDomain);
      const parsed = parseAcmeDomainsQuery(url);
      expect(parsed.ok, `expected rejection for "${invalidDomain}"`).toBe(false);
    }
  });
});

// ---------------------------------------------------------------------------
// 3. issueAcmeCertificate
// ---------------------------------------------------------------------------

describe("issueAcmeCertificate", () => {
  it("completes full RFC 8555 DNS-01 issuance for apex + wildcard with ES384 JWS verification, dual TXT creation, CSR validation, PEM normalization, and full cleanup", async () => {
    const accountKeyPem = await generateP384AccountKeyPem();
    const env = createTestEnv(accountKeyPem);
    const fixture = createMockAcmeAndDnsFixture();
    const sleepCalls: number[] = [];

    const result = await issueAcmeCertificate(env, ["eaimty.com", "*.eaimty.com"], {
      fetchFn: fixture.fetchFn,
      sleep: async (ms) => {
        sleepCalls.push(ms);
        fixture.observedEvents.push(`sleep:${ms}`);
      },
      propagationDelayMs: 5_000,
    });

    // Returned certificate bundle and PEM normalization (CRLF -> LF with single trailing \n)
    expect(result.domains).toEqual(["eaimty.com", "*.eaimty.com"]);
    expect(result.certificate).toBe(SAMPLE_CERT_CHAIN_LF);
    expect(result.certificate).not.toContain("\r");
    expect(result.certificate.endsWith("\n")).toBe(true);
    expect(result.certificate.endsWith("\n\n")).toBe(false);

    // Returned private key is valid PKCS#8 P-384 PEM matching the CSR's public key
    const importedIssuedKey = await importAcmeAccountKey(result.privateKey);
    expect(fixture.csrDomains).toEqual(["eaimty.com", "*.eaimty.com"]);
    expect(fixture.csrPublicJwk).toEqual(importedIssuedKey.publicJwk);

    // Nonce chaining & JWS header/payload invariants
    expect(fixture.newNonceRequests).toBe(1);
    expect(fixture.verifiedJwsRequests[0]?.url).toBe(TEST_ACME_NEW_ACCOUNT_URL);
    expect(fixture.verifiedJwsRequests[0]?.headerKind).toBe("jwk");
    for (const request of fixture.verifiedJwsRequests.slice(1)) {
      expect(request.headerKind).toBe("kid");
    }
    const postAsGetRequests = fixture.verifiedJwsRequests.filter(
      (request) =>
        request.url.includes("/acme/authz/") ||
        request.url === TEST_ACME_ORDER_URL ||
        request.url === TEST_ACME_CERTIFICATE_URL,
    );
    expect(postAsGetRequests.length).toBeGreaterThanOrEqual(4);
    for (const request of postAsGetRequests) {
      expect(request.isPostAsGet).toBe(true);
    }
    expect(fixture.certificateAcceptHeader).toBe("application/pem-certificate-chain");

    // Two distinct TXT records created on _acme-challenge.eaimty.com before propagation sleep
    expect(fixture.createdDnsRecords.length).toBe(2);
    expect(fixture.createdDnsRecords[0]?.name).toBe("_acme-challenge.eaimty.com");
    expect(fixture.createdDnsRecords[1]?.name).toBe("_acme-challenge.eaimty.com");
    expect(fixture.createdDnsRecords[0]?.id).not.toBe(fixture.createdDnsRecords[1]?.id);
    expect(fixture.createdDnsRecords[0]?.content).not.toBe(fixture.createdDnsRecords[1]?.content);
    expect(fixture.createdDnsRecords[0]?.ttl).toBe(60);
    expect(fixture.createdDnsRecords[1]?.ttl).toBe(60);

    // Propagation sleep happened once AFTER both DNS creates and BEFORE challenges were triggered
    expect(sleepCalls).toEqual([5_000]);
    const sleepIndex = fixture.observedEvents.indexOf("sleep:5000");
    expect(sleepIndex).toBeGreaterThan(fixture.observedEvents.indexOf("cf:create:1"));
    expect(sleepIndex).toBeLessThan(fixture.observedEvents.indexOf("acme:challenge:1"));

    // Both TXT records deleted by distinct IDs in finally
    expect(fixture.deletedDnsRecordIds.sort()).toEqual(
      fixture.createdDnsRecords.map((record) => record.id).sort(),
    );
    expect(fixture.activeDnsRecords.size).toBe(0);
  });

  it("retries up to 2 times on HTTP 400 urn:ietf:params:acme:error:badNonce and fails when retries are exhausted", async () => {
    const accountKeyPem = await generateP384AccountKeyPem();
    const env = createTestEnv(accountKeyPem);

    // 2 consecutive badNonce errors on newOrder should recover on attempt 3 (2nd retry)
    const retryFixture = createMockAcmeAndDnsFixture({
      badNonceTargetUrl: TEST_ACME_NEW_ORDER_URL,
      badNonceFailureCount: 2,
    });

    const result = await issueAcmeCertificate(env, ["eaimty.com"], {
      fetchFn: retryFixture.fetchFn,
      sleep: async () => undefined,
    });
    expect(result.domains).toEqual(["eaimty.com"]);
    expect(
      retryFixture.verifiedJwsRequests.filter((entry) => entry.url === TEST_ACME_NEW_ORDER_URL)
        .length,
    ).toBe(3);
    expect(retryFixture.activeDnsRecords.size).toBe(0);

    // 3 consecutive badNonce errors exceed the 2-retry limit and throw AcmeUpstreamError
    const exhaustedFixture = createMockAcmeAndDnsFixture({
      badNonceTargetUrl: TEST_ACME_NEW_ORDER_URL,
      badNonceFailureCount: 3,
    });

    await expect(
      issueAcmeCertificate(env, ["eaimty.com"], {
        fetchFn: exhaustedFixture.fetchFn,
        sleep: async () => undefined,
      }),
    ).rejects.toSatisfy(
      (error: unknown) =>
        error instanceof AcmeUpstreamError &&
        error.service === "acme" &&
        error.status === 400 &&
        error.message.includes("badNonce"),
    );
  });

  it("skips Cloudflare DNS creation and propagation sleep when authorizations are already valid and order is already ready", async () => {
    const accountKeyPem = await generateP384AccountKeyPem();
    const env = createTestEnv(accountKeyPem);
    const fixture = createMockAcmeAndDnsFixture({
      hasPreValidatedAuthorizations: true,
      initialOrderStatus: "ready",
    });
    const sleepCalls: number[] = [];

    const result = await issueAcmeCertificate(env, ["eaimty.com"], {
      fetchFn: fixture.fetchFn,
      sleep: async (ms) => {
        sleepCalls.push(ms);
      },
    });

    expect(result.domains).toEqual(["eaimty.com"]);
    expect(result.certificate).toBe(SAMPLE_CERT_CHAIN_LF);
    expect(fixture.createdDnsRecords.length).toBe(0);
    expect(fixture.deletedDnsRecordIds.length).toBe(0);
    expect(fixture.challengedAuthorizationIds.length).toBe(0);
    expect(sleepCalls).toEqual([]);
  });

  it("respects integer Retry-After clamping to [1, 10] seconds across pre-finalize and post-finalize polling", async () => {
    const accountKeyPem = await generateP384AccountKeyPem();
    const env = createTestEnv(accountKeyPem);
    const fixture = createMockAcmeAndDnsFixture({
      preFinalizePollSteps: [
        { status: "pending", retryAfter: "0", errorDetail: null },
        { status: "pending", retryAfter: "60", errorDetail: null },
        { status: "ready", retryAfter: null, errorDetail: null },
      ],
      finalizeResponseStatus: "processing",
      finalizeRetryAfter: "Wed, 21 Oct 2026 07:28:00 GMT",
      postFinalizePollSteps: [
        { status: "processing", retryAfter: "3", errorDetail: null },
        { status: "valid", retryAfter: null, errorDetail: null },
      ],
    });
    const sleepCalls: number[] = [];

    const result = await issueAcmeCertificate(env, ["eaimty.com"], {
      fetchFn: fixture.fetchFn,
      sleep: async (ms) => {
        sleepCalls.push(ms);
      },
      propagationDelayMs: 5_000,
      pollIntervalMs: 2_500,
      maxPollAttempts: 10,
    });

    expect(result.certificate).toBe(SAMPLE_CERT_CHAIN_LF);
    expect(sleepCalls).toEqual([
      5_000, // propagationDelayMs
      1_000, // Retry-After: 0 clamped to 1s
      10_000, // Retry-After: 60 clamped to 10s
      2_500, // HTTP-date Retry-After falls back to pollIntervalMs
      3_000, // Retry-After: 3
    ]);
    expect(fixture.activeDnsRecords.size).toBe(0);
  });

  it("throws AcmeUpstreamError when an order is already valid before CSR finalization", async () => {
    const accountKeyPem = await generateP384AccountKeyPem();
    const env = createTestEnv(accountKeyPem);
    const fixture = createMockAcmeAndDnsFixture({
      hasPreValidatedAuthorizations: true,
      initialOrderStatus: "valid",
    });

    await expect(
      issueAcmeCertificate(env, ["eaimty.com"], {
        fetchFn: fixture.fetchFn,
        sleep: async () => undefined,
      }),
    ).rejects.toSatisfy(
      (error: unknown) =>
        error instanceof AcmeUpstreamError &&
        error.service === "acme" &&
        error.message.includes("valid before CSR finalization"),
    );
  });

  it("throws AcmeUpstreamError with ACME error detail and cleans up all created DNS TXT records when order validation turns invalid", async () => {
    const accountKeyPem = await generateP384AccountKeyPem();
    const env = createTestEnv(accountKeyPem);
    const fixture = createMockAcmeAndDnsFixture({
      preFinalizePollSteps: [
        {
          status: "invalid",
          retryAfter: null,
          errorDetail: "DNS problem: NXDOMAIN looking up TXT for _acme-challenge.eaimty.com",
        },
      ],
    });

    await expect(
      issueAcmeCertificate(env, ["eaimty.com", "*.eaimty.com"], {
        fetchFn: fixture.fetchFn,
        sleep: async () => undefined,
      }),
    ).rejects.toSatisfy(
      (error: unknown) =>
        error instanceof AcmeUpstreamError &&
        error.service === "acme" &&
        error.message.includes("NXDOMAIN"),
    );

    expect(fixture.createdDnsRecords.length).toBe(2);
    expect(fixture.deletedDnsRecordIds.sort()).toEqual(
      fixture.createdDnsRecords.map((record) => record.id).sort(),
    );
    expect(fixture.activeDnsRecords.size).toBe(0);
  });

  it("throws AcmeUpstreamError (504) and cleans up DNS TXT records when pre-finalize polling exceeds maxPollAttempts", async () => {
    const accountKeyPem = await generateP384AccountKeyPem();
    const env = createTestEnv(accountKeyPem);
    const fixture = createMockAcmeAndDnsFixture({
      preFinalizePollSteps: [{ status: "pending", retryAfter: "1", errorDetail: null }],
    });

    await expect(
      issueAcmeCertificate(env, ["eaimty.com"], {
        fetchFn: fixture.fetchFn,
        sleep: async () => undefined,
        maxPollAttempts: 3,
      }),
    ).rejects.toSatisfy(
      (error: unknown) =>
        error instanceof AcmeUpstreamError &&
        error.service === "acme" &&
        error.status === 504 &&
        error.message.includes("3 poll attempts"),
    );

    expect(fixture.createdDnsRecords.length).toBe(1);
    expect(fixture.deletedDnsRecordIds).toEqual([fixture.createdDnsRecords[0]?.id]);
    expect(fixture.activeDnsRecords.size).toBe(0);
  });

  it("throws AcmeUpstreamError (service: cloudflare_dns) and deletes the first TXT record when a later TXT creation fails", async () => {
    const accountKeyPem = await generateP384AccountKeyPem();
    const env = createTestEnv(accountKeyPem);

    for (const failMode of ["http500", "apiError"] as const) {
      const fixture = createMockAcmeAndDnsFixture({
        cloudflareCreateFailIndex: 1,
        cloudflareCreateFailMode: failMode,
      });

      await expect(
        issueAcmeCertificate(env, ["eaimty.com", "*.eaimty.com"], {
          fetchFn: fixture.fetchFn,
          sleep: async () => undefined,
        }),
      ).rejects.toSatisfy(
        (error: unknown) =>
          error instanceof AcmeUpstreamError &&
          error.service === "cloudflare_dns" &&
          error.status === (failMode === "http500" ? 500 : 502),
      );

      expect(fixture.createdDnsRecords.length).toBe(1);
      expect(fixture.deletedDnsRecordIds).toEqual([fixture.createdDnsRecords[0]?.id]);
      expect(fixture.activeDnsRecords.size).toBe(0);
    }
  });

  it("logs structured JSON without leaking secrets and still returns the issued certificate when DNS cleanup fails in finally", async () => {
    const accountKeyPem = await generateP384AccountKeyPem();
    const env = createTestEnv(accountKeyPem);

    for (const deleteFailMode of ["http500", "networkReject"] as const) {
      const errorLogs: string[] = [];
      const consoleErrorSpy = vi
        .spyOn(console, "error")
        .mockImplementation((...args: unknown[]) => {
          errorLogs.push(args.map(String).join(" "));
        });

      const fixture = createMockAcmeAndDnsFixture({
        cloudflareDeleteFailMode: deleteFailMode,
      });

      const result = await issueAcmeCertificate(env, ["eaimty.com"], {
        fetchFn: fixture.fetchFn,
        sleep: async () => undefined,
      });

      expect(result.domains).toEqual(["eaimty.com"]);
      expect(result.certificate).toBe(SAMPLE_CERT_CHAIN_LF);
      expect(consoleErrorSpy).toHaveBeenCalledTimes(1);

      const rawLog = errorLogs[0] ?? "";
      expect(rawLog).not.toContain(TEST_CLOUDFLARE_DNS_API_TOKEN);
      expect(rawLog).not.toContain(TEST_CLOUDFLARE_ZONE_ID);
      expect(rawLog).not.toContain(accountKeyPem);

      const parsedLog = valibot.parse(
        valibot.object({
          event: valibot.literal("acme_dns_cleanup_failed"),
          recordId: valibot.string(),
          errorName: valibot.string(),
          message: valibot.string(),
        }),
        JSON.parse(rawLog),
      );
      expect(parsedLog.recordId).toBe(fixture.createdDnsRecords[0]?.id);

      consoleErrorSpy.mockRestore();
    }
  });

  it("rejects out-of-scope ACME authorization identifiers before touching Cloudflare DNS", async () => {
    const accountKeyPem = await generateP384AccountKeyPem();
    const env = createTestEnv(accountKeyPem);
    const fixture = createMockAcmeAndDnsFixture({
      overrideAuthorizationIdentifierValue: "evil.example.com",
    });

    await expect(
      issueAcmeCertificate(env, ["eaimty.com"], {
        fetchFn: fixture.fetchFn,
        sleep: async () => undefined,
      }),
    ).rejects.toSatisfy(
      (error: unknown) =>
        error instanceof AcmeUpstreamError &&
        error.service === "acme" &&
        error.message.includes("outside allowed domain"),
    );

    expect(fixture.createdDnsRecords.length).toBe(0);
    expect(fixture.deletedDnsRecordIds.length).toBe(0);
  });

  it("wraps Cloudflare DNS creation network rejections in sanitized AcmeUpstreamError without leaking CLOUDFLARE_ZONE_ID and cleans up prior records", async () => {
    const accountKeyPem = await generateP384AccountKeyPem();
    const env = createTestEnv(accountKeyPem);
    const fixture = createMockAcmeAndDnsFixture({
      cloudflareCreateFailIndex: 1,
      cloudflareCreateFailMode: "networkReject",
    });

    let caught: unknown;
    try {
      await issueAcmeCertificate(env, ["eaimty.com", "*.eaimty.com"], {
        fetchFn: fixture.fetchFn,
        sleep: async () => undefined,
      });
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(AcmeUpstreamError);
    if (caught instanceof AcmeUpstreamError) {
      expect(caught.service).toBe("cloudflare_dns");
      expect(caught.status).toBe(502);
      expect(caught.message).toBe("Cloudflare DNS TXT record creation network request failed");
      expect(caught.message).not.toContain(TEST_CLOUDFLARE_ZONE_ID);
      expect(caught.message).not.toContain(TEST_CLOUDFLARE_DNS_API_TOKEN);
    }

    expect(fixture.createdDnsRecords.length).toBe(1);
    expect(fixture.deletedDnsRecordIds).toEqual([fixture.createdDnsRecords[0]?.id]);
    expect(fixture.activeDnsRecords.size).toBe(0);
  });

  it("wraps ACME network rejections and certificate body read failures in sanitized AcmeUpstreamError", async () => {
    const accountKeyPem = await generateP384AccountKeyPem();
    const env = createTestEnv(accountKeyPem);

    const networkRejectTargets: readonly {
      readonly label: string;
      readonly url: string;
      readonly expectedMessage: string;
      readonly shouldExpectCleanup: boolean;
    }[] = [
      {
        label: "fetchDirectory",
        url: TEST_ACME_DIRECTORY_URL,
        expectedMessage: "ACME directory network request failed",
        shouldExpectCleanup: false,
      },
      {
        label: "newNonce",
        url: TEST_ACME_NEW_NONCE_URL,
        expectedMessage: "ACME newNonce network request failed",
        shouldExpectCleanup: false,
      },
      {
        label: "sendSignedAcmeRequest (finalize)",
        url: TEST_ACME_FINALIZE_URL,
        expectedMessage: "ACME order finalization network request failed",
        shouldExpectCleanup: true,
      },
    ];

    for (const target of networkRejectTargets) {
      const fixture = createMockAcmeAndDnsFixture({
        networkRejectTargetUrl: target.url,
      });

      await expect(
        issueAcmeCertificate(env, ["eaimty.com"], {
          fetchFn: fixture.fetchFn,
          sleep: async () => undefined,
        }),
        `expected rejection for ${target.label}`,
      ).rejects.toSatisfy(
        (error: unknown) =>
          error instanceof AcmeUpstreamError &&
          error.service === "acme" &&
          error.status === 502 &&
          error.message === target.expectedMessage,
      );

      if (target.shouldExpectCleanup) {
        expect(fixture.createdDnsRecords.length).toBe(1);
        expect(fixture.deletedDnsRecordIds).toEqual([fixture.createdDnsRecords[0]?.id]);
      }
      expect(fixture.activeDnsRecords.size).toBe(0);
    }

    const bodyReadFixture = createMockAcmeAndDnsFixture({
      shouldFailCertificateBodyRead: true,
    });

    await expect(
      issueAcmeCertificate(env, ["eaimty.com"], {
        fetchFn: bodyReadFixture.fetchFn,
        sleep: async () => undefined,
      }),
    ).rejects.toSatisfy(
      (error: unknown) =>
        error instanceof AcmeUpstreamError &&
        error.service === "acme" &&
        error.status === 502 &&
        error.message === "ACME certificate response read failed",
    );

    expect(bodyReadFixture.createdDnsRecords.length).toBe(1);
    expect(bodyReadFixture.deletedDnsRecordIds).toEqual([bodyReadFixture.createdDnsRecords[0]?.id]);
    expect(bodyReadFixture.activeDnsRecords.size).toBe(0);
  });

  it("rejects mismatched order identifiers, empty pending orders, pre-finalize processing orders, and unrequested or invalid wildcard authorizations before touching Cloudflare DNS", async () => {
    const accountKeyPem = await generateP384AccountKeyPem();
    const env = createTestEnv(accountKeyPem);

    // 1. Mismatched order.identifiers (extra or substituted identifier)
    const mismatchedOrderFixture = createMockAcmeAndDnsFixture({
      overrideOrderIdentifiers: [
        { type: "dns", value: "staging.eaimty.com" },
        { type: "dns", value: "prod.eaimty.com" },
      ],
    });
    await expect(
      issueAcmeCertificate(env, ["staging.eaimty.com"], {
        fetchFn: mismatchedOrderFixture.fetchFn,
        sleep: async () => undefined,
      }),
    ).rejects.toSatisfy(
      (error: unknown) =>
        error instanceof AcmeUpstreamError &&
        error.service === "acme" &&
        error.status === 502 &&
        error.message === "ACME order identifiers do not match requested domains",
    );
    expect(mismatchedOrderFixture.createdDnsRecords.length).toBe(0);

    // 2. Pending order with empty authorizations array
    const emptyAuthzFixture = createMockAcmeAndDnsFixture({
      initialOrderStatus: "pending",
      hasEmptyOrderAuthorizations: true,
    });
    await expect(
      issueAcmeCertificate(env, ["eaimty.com"], {
        fetchFn: emptyAuthzFixture.fetchFn,
        sleep: async () => undefined,
      }),
    ).rejects.toSatisfy(
      (error: unknown) =>
        error instanceof AcmeUpstreamError &&
        error.service === "acme" &&
        error.status === 502 &&
        error.message.includes("no authorizations"),
    );
    expect(emptyAuthzFixture.createdDnsRecords.length).toBe(0);

    // 3a. Initial pre-finalize processing order
    const initialProcessingFixture = createMockAcmeAndDnsFixture({
      initialOrderStatus: "processing",
    });
    await expect(
      issueAcmeCertificate(env, ["eaimty.com"], {
        fetchFn: initialProcessingFixture.fetchFn,
        sleep: async () => undefined,
      }),
    ).rejects.toSatisfy(
      (error: unknown) =>
        error instanceof AcmeUpstreamError &&
        error.service === "acme" &&
        error.status === 502 &&
        error.message.includes("processing before CSR finalization"),
    );
    expect(initialProcessingFixture.createdDnsRecords.length).toBe(0);

    // 3b. Polled pre-finalize processing order (cleans up created DNS record)
    const polledProcessingFixture = createMockAcmeAndDnsFixture({
      preFinalizePollSteps: [{ status: "processing", retryAfter: null, errorDetail: null }],
    });
    await expect(
      issueAcmeCertificate(env, ["eaimty.com"], {
        fetchFn: polledProcessingFixture.fetchFn,
        sleep: async () => undefined,
      }),
    ).rejects.toSatisfy(
      (error: unknown) =>
        error instanceof AcmeUpstreamError &&
        error.service === "acme" &&
        error.status === 502 &&
        error.message.includes("processing before CSR finalization"),
    );
    expect(polledProcessingFixture.createdDnsRecords.length).toBe(1);
    expect(polledProcessingFixture.activeDnsRecords.size).toBe(0);

    // 4. Unrequested in-zone subdomain authorization (both pending and pre-validated valid)
    for (const hasPreValidatedAuthorizations of [false, true]) {
      const unrequestedSubdomainFixture = createMockAcmeAndDnsFixture({
        hasPreValidatedAuthorizations,
        initialOrderStatus: hasPreValidatedAuthorizations ? "ready" : "pending",
        overrideAuthorizationIdentifierValue: "prod.eaimty.com",
      });

      await expect(
        issueAcmeCertificate(env, ["staging.eaimty.com"], {
          fetchFn: unrequestedSubdomainFixture.fetchFn,
          sleep: async () => undefined,
        }),
      ).rejects.toSatisfy(
        (error: unknown) =>
          error instanceof AcmeUpstreamError &&
          error.service === "acme" &&
          error.status === 502 &&
          error.message.includes("prod.eaimty.com"),
      );
      expect(unrequestedSubdomainFixture.createdDnsRecords.length).toBe(0);
    }

    // 5. Invalid RFC 8555 §7.1.4 wildcard authorization carrying "*." inside identifier.value
    const invalidWildcardAuthzFixture = createMockAcmeAndDnsFixture({
      overrideAuthorizationIdentifierValue: "*.eaimty.com",
      overrideAuthorizationWildcard: true,
    });
    await expect(
      issueAcmeCertificate(env, ["*.eaimty.com"], {
        fetchFn: invalidWildcardAuthzFixture.fetchFn,
        sleep: async () => undefined,
      }),
    ).rejects.toSatisfy(
      (error: unknown) =>
        error instanceof AcmeUpstreamError &&
        error.service === "acme" &&
        error.status === 502 &&
        error.message.includes("wildcard"),
    );
    expect(invalidWildcardAuthzFixture.createdDnsRecords.length).toBe(0);
  });

  it("deduplicates repeated authorization URLs and identical (baseDomain, txtValue) Cloudflare DNS writes without colliding", async () => {
    const accountKeyPem = await generateP384AccountKeyPem();
    const env = createTestEnv(accountKeyPem);

    // Duplicate authorization URL in order.authorizations -> only fetched, written, and challenged once
    const duplicateAuthzUrlFixture = createMockAcmeAndDnsFixture({
      shouldDuplicateAuthorizationUrls: true,
    });
    const dupUrlResult = await issueAcmeCertificate(env, ["eaimty.com"], {
      fetchFn: duplicateAuthzUrlFixture.fetchFn,
      sleep: async () => undefined,
    });
    expect(dupUrlResult.certificate).toBe(SAMPLE_CERT_CHAIN_LF);
    expect(
      duplicateAuthzUrlFixture.observedEvents.filter((event) => event === "acme:authz:1").length,
    ).toBe(1);
    expect(duplicateAuthzUrlFixture.createdDnsRecords.length).toBe(1);
    expect(duplicateAuthzUrlFixture.challengedAuthorizationIds).toEqual(["1"]);
    expect(duplicateAuthzUrlFixture.activeDnsRecords.size).toBe(0);

    // Shared challenge token across apex + wildcard -> identical (baseDomain, txtValue) written once to CF DNS,
    // while both distinct challenge URLs are still triggered
    const sharedTokenFixture = createMockAcmeAndDnsFixture({
      sharedChallengeToken: "shared-acme-dns01-token-value-for-both-authorizations",
    });
    const sharedTokenResult = await issueAcmeCertificate(env, ["eaimty.com", "*.eaimty.com"], {
      fetchFn: sharedTokenFixture.fetchFn,
      sleep: async () => undefined,
    });
    expect(sharedTokenResult.certificate).toBe(SAMPLE_CERT_CHAIN_LF);
    expect(sharedTokenFixture.createdDnsRecords.length).toBe(1);
    expect(sharedTokenFixture.challengedAuthorizationIds).toEqual(["1", "2"]);
    expect(sharedTokenFixture.deletedDnsRecordIds).toEqual([
      sharedTokenFixture.createdDnsRecords[0]?.id,
    ]);
    expect(sharedTokenFixture.activeDnsRecords.size).toBe(0);

    // Distinct authorizations sharing the exact same challenge URL -> challenge URL triggered only once
    const sharedChallengeUrlFixture = createMockAcmeAndDnsFixture({
      sharedChallengeToken: "shared-acme-dns01-token-for-shared-challenge-url",
      shouldShareChallengeUrl: true,
    });
    const sharedChallengeUrlResult = await issueAcmeCertificate(
      env,
      ["eaimty.com", "*.eaimty.com"],
      {
        fetchFn: sharedChallengeUrlFixture.fetchFn,
        sleep: async () => undefined,
      },
    );
    expect(sharedChallengeUrlResult.certificate).toBe(SAMPLE_CERT_CHAIN_LF);
    expect(sharedChallengeUrlFixture.createdDnsRecords.length).toBe(1);
    expect(sharedChallengeUrlFixture.challengedAuthorizationIds).toEqual(["1"]);
    expect(sharedChallengeUrlFixture.activeDnsRecords.size).toBe(0);
  });

  it("rejects truncated, empty, non-base64, and garbage-wrapped PEM certificate chains", async () => {
    const accountKeyPem = await generateP384AccountKeyPem();
    const env = createTestEnv(accountKeyPem);

    const invalidPemResponses: readonly { readonly label: string; readonly pem: string }[] = [
      {
        label: "truncated second certificate in chain",
        pem: [
          "-----BEGIN CERTIFICATE-----",
          "MIIBTESTLEAFDATA000000000000000000000000000000000000000000000000",
          "-----END CERTIFICATE-----",
          "",
          "-----BEGIN CERTIFICATE-----",
          "MIIBTESTINTERMEDIATEDATA0000",
        ].join("\n"),
      },
      {
        label: "empty certificate block",
        pem: ["-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"].join("\n"),
      },
      {
        label: "leading garbage before PEM block",
        pem: [
          "unexpected header",
          "-----BEGIN CERTIFICATE-----",
          "MIIBTESTLEAFDATA000000000000000000000000000000000000000000000000",
          "-----END CERTIFICATE-----",
        ].join("\n"),
      },
      {
        label: "trailing garbage after PEM block",
        pem: [
          "-----BEGIN CERTIFICATE-----",
          "MIIBTESTLEAFDATA000000000000000000000000000000000000000000000000",
          "-----END CERTIFICATE-----",
          "trailing garbage",
        ].join("\n"),
      },
      {
        label: "non-base64 line inside certificate block",
        pem: [
          "-----BEGIN CERTIFICATE-----",
          "not valid base64!!!",
          "-----END CERTIFICATE-----",
        ].join("\n"),
      },
    ];

    for (const invalidCase of invalidPemResponses) {
      const fixture = createMockAcmeAndDnsFixture({
        certificatePemResponse: invalidCase.pem,
      });

      await expect(
        issueAcmeCertificate(env, ["eaimty.com"], {
          fetchFn: fixture.fetchFn,
          sleep: async () => undefined,
        }),
        `expected PEM rejection for ${invalidCase.label}`,
      ).rejects.toSatisfy(
        (error: unknown) =>
          error instanceof AcmeUpstreamError &&
          error.service === "acme" &&
          error.status === 502 &&
          error.message.includes("valid PEM certificate chain"),
      );
      expect(fixture.activeDnsRecords.size).toBe(0);
    }
  });

  it("fails fast on invalid lazy Cloudflare.Env bindings and empty domains without issuing network requests or leaking secrets", async () => {
    const accountKeyPem = await generateP384AccountKeyPem();
    let fetchCallCount = 0;
    const countingFetch: FetchFn = async () => {
      fetchCallCount += 1;
      throw new Error("fetchFn must not be called when config validation fails");
    };

    const invalidCases: readonly {
      readonly label: string;
      readonly env: Cloudflare.Env;
      readonly domains: readonly string[];
      readonly secretToHide: string;
    }[] = [
      {
        label: "empty domains",
        env: createTestEnv(accountKeyPem),
        domains: [],
        secretToHide: TEST_CLOUDFLARE_DNS_API_TOKEN,
      },
      {
        label: "http ACME_DIRECTORY_URL",
        env: withRuntimeDirectoryUrl(
          createTestEnv(accountKeyPem),
          "http://acme-v02.api.letsencrypt.org/directory",
        ),
        domains: ["eaimty.com"],
        secretToHide: "",
      },
      {
        label: "empty ACME_DIRECTORY_URL",
        env: withRuntimeDirectoryUrl(createTestEnv(accountKeyPem), ""),
        domains: ["eaimty.com"],
        secretToHide: "",
      },
      {
        label: "invalid CLOUDFLARE_ZONE_ID",
        env: createTestEnv(accountKeyPem, { CLOUDFLARE_ZONE_ID: "not-a-valid-32-char-zone-id!" }),
        domains: ["eaimty.com"],
        secretToHide: "not-a-valid-32-char-zone-id!",
      },
      {
        label: "empty CLOUDFLARE_DNS_API_TOKEN",
        env: createTestEnv(accountKeyPem, { CLOUDFLARE_DNS_API_TOKEN: "" }),
        domains: ["eaimty.com"],
        secretToHide: "",
      },
      {
        label: "whitespace in CLOUDFLARE_DNS_API_TOKEN",
        env: createTestEnv(accountKeyPem, {
          CLOUDFLARE_DNS_API_TOKEN: "secret-token with-space-12345",
        }),
        domains: ["eaimty.com"],
        secretToHide: "secret-token with-space-12345",
      },
      {
        label: "control character in CLOUDFLARE_DNS_API_TOKEN",
        env: createTestEnv(accountKeyPem, {
          CLOUDFLARE_DNS_API_TOKEN: "secret-token\r\nInjected: yes",
        }),
        domains: ["eaimty.com"],
        secretToHide: "secret-token",
      },
      {
        label: "invalid ACME_ACCOUNT_PRIVATE_KEY",
        env: createTestEnv("not-a-pem-secret-material-xyz"),
        domains: ["eaimty.com"],
        secretToHide: "not-a-pem-secret-material-xyz",
      },
    ];

    for (const testCase of invalidCases) {
      let caught: unknown;
      try {
        await issueAcmeCertificate(testCase.env, testCase.domains, {
          fetchFn: countingFetch,
          sleep: async () => undefined,
        });
      } catch (err) {
        caught = err;
      }

      expect(caught, `expected rejection for ${testCase.label}`).toBeInstanceOf(Error);
      expect(caught, `expected non-upstream Error for ${testCase.label}`).not.toBeInstanceOf(
        AcmeUpstreamError,
      );
      if (caught instanceof Error && testCase.secretToHide.length > 0) {
        expect(caught.message, `secret leaked for ${testCase.label}`).not.toContain(
          testCase.secretToHide,
        );
      }
    }

    expect(fetchCallCount).toBe(0);
  });
});
