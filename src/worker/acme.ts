/**
 * ACME v2 (RFC 8555) certificate issuance client over DNS-01 using the Cloudflare DNS API, together with constant-time Bearer token verification and domain query validation restricted to `eaimty.com`.
 *
 * # Protocol Contracts
 * - `verifyAcmeBearerAuth` enforces a lazy fail-fast minimum length (>= 32 characters) on the operator-configured `ACME_API_TOKEN`, requires an exact `"Bearer "` prefix followed by a single non-empty non-whitespace token, and compares tokens in constant time via `isConstantTimeEqual`.
 * - `parseAcmeDomainsQuery` accepts only repeated `domain` query parameters (rejecting any unknown parameter key, empty values, comma-delimited lists, duplicates after ASCII lowercasing, labels outside RFC 1123 LDH syntax, base domains longer than 237 characters so `_acme-challenge.<baseDomain>` stays within the 253-character RFC 1035 DNS name limit, and any domain outside `eaimty.com` or `*.eaimty.com` / subdomains thereof) with no artificial upper bound on domain count.
 * - `issueAcmeCertificate` runs the full RFC 8555 DNS-01 lifecycle using ECDSA P-384 (`ES384`) from `acme-crypto.ts`:
 *   1. Lazily validates `Cloudflare.Env` bindings (`ACME_DIRECTORY_URL`, `CLOUDFLARE_ZONE_ID`, `CLOUDFLARE_DNS_API_TOKEN`, `ACME_ACCOUNT_PRIVATE_KEY`) and non-empty `domains`.
 *   2. Discovers `newNonce`, `newAccount`, and `newOrder` via `GET ACME_DIRECTORY_URL`.
 *   3. Executes all ACME JWS `POST` requests strictly sequentially so `Replay-Nonce` headers chain cleanly across requests without races, fetching `HEAD newNonce` whenever no cached nonce is available and automatically retrying up to 2 times on HTTP 400 `urn:ietf:params:acme:error:badNonce`.
 *   4. Registers or looks up the ACME account (`POST newAccount` with `jwk`), creates the order (`POST newOrder` with `kid`), reconciles `order.identifiers` strictly against the requested `domains` set, rejects pre-finalization `"valid"` / `"processing"` / `"invalid"` orders and `"pending"` orders with no authorizations, fetches every deduplicated authorization sequentially, reconstructs each authorization's effective domain per RFC 8555 §7.1.4 (including `wildcard: true`) and enforces both zone scope and exact requested-domain membership before touching Cloudflare DNS, creates deduplicated Cloudflare `_acme-challenge.<baseDomain>` TXT records (`ttl: 60`) per distinct `(baseDomain, txtValue)` pair for pending `dns-01` challenges, sleeps `propagationDelayMs` once if any challenges were pending, triggers deduplicated pending challenges sequentially with `"{}"`, and polls `orderUrl` until `"ready"` (clamping integer `Retry-After` headers to `[1, 10]` seconds, otherwise `pollIntervalMs`, capped at `maxPollAttempts`).
 *   5. Generates a fresh ECDSA P-384 key pair and PKCS#10 DER CSR, posts `{ csr }` to `order.finalize`, polls `orderUrl` until `"valid"` with a certificate URL, downloads the PEM chain via POST-as-GET with `Accept: application/pem-certificate-chain`, and strictly validates and normalizes the PEM certificate chain to LF with a single trailing newline.
 *
 * # Trust Boundaries
 * - Untrusted external inputs (HTTP query parameters, `Authorization` headers, ACME CA directory/order/authorization/problem/PEM responses, and Cloudflare DNS API responses) are validated once at their boundaries using Valibot `object` schemas (allowing extra CA metadata fields) or narrow predicates with zero `any` and zero `as`.
 * - Every order response's `identifiers` set and every fetched authorization's reconstructed effective domain (including already-`"valid"` authorizations) are reconciled against the requested `domains` and re-checked against `ACME_ROOT_DOMAIN` before creating any Cloudflare DNS TXT record.
 * - Operator-configured `Cloudflare.Env` bindings are validated lazily only when `issueAcmeCertificate` or `verifyAcmeBearerAuth` is invoked so unrelated Worker routes remain isolated; all upstream network and body-read rejections are wrapped in sanitized `AcmeUpstreamError` instances so error messages and logs never include secret material.
 *
 * # DNS Cleanup Invariants
 * - Every created Cloudflare DNS TXT record ID is appended to `createdRecordIds` immediately upon creation so partial failures still track earlier records.
 * - A `finally` block always attempts to delete every created TXT record via `Promise.allSettled`, logging structured JSON errors via `console.error` (never including API tokens) on deletion failures without throwing or masking the primary result or error.
 *
 * # Error Semantics
 * - Standard `Error`: local configuration or caller contract failures (short `ACME_API_TOKEN`, invalid `ACME_DIRECTORY_URL`, `CLOUDFLARE_ZONE_ID`, `CLOUDFLARE_DNS_API_TOKEN`, or `ACME_ACCOUNT_PRIVATE_KEY`, or empty `domains`).
 * - `AcmeUpstreamError`: upstream ACME CA (`service: "acme"`) or Cloudflare DNS API (`service: "cloudflare_dns"`) network/HTTP/body-read failures, malformed responses, order/identifier/authorization mismatches or failures, pre-finalization `"valid"` / `"processing"` orders, empty `"pending"` orders, or polling timeouts, carrying an HTTP `status` code and never leaking secrets.
 */

import * as valibot from "valibot";
import { type AcmeCertificateResponse, HttpsUrlSchema } from "../shared/index.ts";
import {
  type AcmeAccountKey,
  type AcmeJwsHeaderTarget,
  computeDns01TxtValue,
  generateP384CsrAndPrivateKeyPem,
  importAcmeAccountKey,
  signAcmeJws,
} from "./acme-crypto.ts";
import type { FetchFn } from "./github.ts";
import { isConstantTimeEqual } from "./session.ts";

export const ACME_ROOT_DOMAIN = "eaimty.com";

const CLOUDFLARE_API_ORIGIN = "https://api.cloudflare.com/client/v4";
const ACME_USER_AGENT = "eaimty.com";
const ACME_BAD_NONCE_ERROR_TYPE = "urn:ietf:params:acme:error:badNonce";
const BEARER_PREFIX = "Bearer ";

const ACME_CHALLENGE_LABEL_PREFIX = "_acme-challenge.";
const MIN_ACME_API_TOKEN_LENGTH = 32;
const MAX_DNS_NAME_LENGTH = 253;
const MAX_ACME_BASE_DOMAIN_LENGTH = MAX_DNS_NAME_LENGTH - ACME_CHALLENGE_LABEL_PREFIX.length;
const MAX_BAD_NONCE_RETRIES = 2;
const DNS_TXT_TTL_SECONDS = 60;
const MIN_RETRY_AFTER_SECONDS = 1;
const MAX_RETRY_AFTER_SECONDS = 10;

const DEFAULT_PROPAGATION_DELAY_MS = 5_000;
const DEFAULT_POLL_INTERVAL_MS = 2_000;
const DEFAULT_MAX_POLL_ATTEMPTS = 25;

const CERTIFICATE_PEM_BEGIN = "-----BEGIN CERTIFICATE-----";
const CERTIFICATE_PEM_END = "-----END CERTIFICATE-----";

const NON_WHITESPACE_TOKEN_PATTERN = /^\S+$/;
const ASCII_DOMAIN_CHARACTERS_PATTERN = /^[A-Za-z0-9.*-]+$/;
const DNS_LABEL_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const CLOUDFLARE_ZONE_ID_PATTERN = /^[a-f0-9]{32}$/i;
const RETRY_AFTER_INTEGER_PATTERN = /^\d+$/;
const PEM_BASE64_LINE_PATTERN = /^[A-Za-z0-9+/=]+$/;
const STANDARD_BASE64_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;

const NonEmptyStringSchema = valibot.pipe(valibot.string(), valibot.minLength(1));

const AcmeDnsIdentifierSchema = valibot.object({
  type: valibot.literal("dns"),
  value: NonEmptyStringSchema,
});

const AcmeDirectorySchema = valibot.object({
  newNonce: HttpsUrlSchema,
  newAccount: HttpsUrlSchema,
  newOrder: HttpsUrlSchema,
});

const AcmeProblemSchema = valibot.object({
  type: valibot.optional(valibot.string()),
  detail: valibot.optional(valibot.string()),
  title: valibot.optional(valibot.string()),
});

const AcmeOrderStatusSchema = valibot.picklist([
  "pending",
  "ready",
  "processing",
  "valid",
  "invalid",
]);

const AcmeOrderSchema = valibot.object({
  status: AcmeOrderStatusSchema,
  identifiers: valibot.array(AcmeDnsIdentifierSchema),
  authorizations: valibot.array(HttpsUrlSchema),
  finalize: HttpsUrlSchema,
  certificate: valibot.nullish(HttpsUrlSchema),
  error: valibot.nullish(AcmeProblemSchema),
});

const AcmeChallengeSchema = valibot.object({
  type: NonEmptyStringSchema,
  url: HttpsUrlSchema,
  token: valibot.nullish(valibot.string()),
});

const AcmeAuthorizationStatusSchema = valibot.picklist([
  "pending",
  "valid",
  "invalid",
  "deactivated",
  "expired",
  "revoked",
]);

const AcmeAuthorizationSchema = valibot.object({
  identifier: AcmeDnsIdentifierSchema,
  wildcard: valibot.optional(valibot.boolean()),
  status: AcmeAuthorizationStatusSchema,
  challenges: valibot.array(AcmeChallengeSchema),
});

const CloudflareApiErrorItemSchema = valibot.object({
  code: valibot.optional(valibot.number()),
  message: valibot.string(),
});

const CloudflareDnsCreateSuccessSchema = valibot.object({
  success: valibot.literal(true),
  result: valibot.object({
    id: NonEmptyStringSchema,
  }),
});

const CloudflareDnsDeleteSuccessSchema = valibot.object({
  success: valibot.literal(true),
});

const CloudflareApiErrorResponseSchema = valibot.object({
  success: valibot.literal(false),
  errors: valibot.optional(valibot.array(CloudflareApiErrorItemSchema)),
});

type AcmeDirectory = valibot.InferOutput<typeof AcmeDirectorySchema>;
type AcmeProblem = valibot.InferOutput<typeof AcmeProblemSchema>;
type AcmeOrder = valibot.InferOutput<typeof AcmeOrderSchema>;
type AcmeAuthorization = valibot.InferOutput<typeof AcmeAuthorizationSchema>;

export type AcmeDomainsParseResult =
  | { readonly ok: true; readonly domains: readonly string[] }
  | { readonly ok: false; readonly error: string };

export type AcmeUpstreamService = "acme" | "cloudflare_dns";

export class AcmeUpstreamError extends Error {
  readonly status: number;
  readonly service: AcmeUpstreamService;

  constructor(message: string, status: number, service: AcmeUpstreamService) {
    super(message);
    this.name = "AcmeUpstreamError";
    this.status = status;
    this.service = service;
  }
}

export interface AcmeIssueOptions {
  readonly fetchFn: FetchFn;
  readonly sleep: (ms: number) => Promise<void>;
  readonly propagationDelayMs: number;
  readonly pollIntervalMs: number;
  readonly maxPollAttempts: number;
}

interface ResolvedAcmeConfig {
  readonly directoryUrl: string;
  readonly zoneId: string;
  readonly dnsApiToken: string;
  readonly accountKey: AcmeAccountKey;
}

interface SignedAcmeRequestParams {
  readonly url: string;
  readonly target: AcmeJwsHeaderTarget;
  readonly payload: string | null;
  readonly expectedStatuses: readonly number[];
  readonly actionLabel: string;
  readonly acceptHeader: string | null;
}

const defaultFetch: FetchFn = (input, init) => globalThis.fetch(input, init);

const defaultSleep = (ms: number): Promise<void> =>
  new Promise((resolve) => {
    setTimeout(resolve, ms);
  });

function resolveIssueOptions(overrides?: Partial<AcmeIssueOptions>): AcmeIssueOptions {
  return {
    fetchFn: overrides?.fetchFn ?? defaultFetch,
    sleep: overrides?.sleep ?? defaultSleep,
    propagationDelayMs: overrides?.propagationDelayMs ?? DEFAULT_PROPAGATION_DELAY_MS,
    pollIntervalMs: overrides?.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS,
    maxPollAttempts: overrides?.maxPollAttempts ?? DEFAULT_MAX_POLL_ATTEMPTS,
  };
}

function hasWhitespaceOrControlCharacter(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const codeUnit = value.charCodeAt(index);
    if (codeUnit <= 0x20 || (codeUnit >= 0x7f && codeUnit <= 0x9f)) {
      return true;
    }
  }
  return /\s/.test(value);
}

function isAllowedAcmeBaseDomain(baseDomain: string): boolean {
  if (baseDomain.length === 0 || baseDomain.length > MAX_ACME_BASE_DOMAIN_LENGTH) {
    return false;
  }

  if (baseDomain !== ACME_ROOT_DOMAIN && !baseDomain.endsWith(`.${ACME_ROOT_DOMAIN}`)) {
    return false;
  }

  const labels = baseDomain.split(".");
  for (const label of labels) {
    if (!DNS_LABEL_PATTERN.test(label)) {
      return false;
    }
  }

  return true;
}

function cancelResponseBody(response: Response): void {
  if (response.body !== null) {
    void response.body.cancel().catch(() => undefined);
  }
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

function formatAcmeProblemSuffix(problem: AcmeProblem | null | undefined): string {
  if (problem === null || problem === undefined) {
    return "";
  }
  const parts: string[] = [];
  if (problem.type !== undefined && problem.type.length > 0) {
    parts.push(problem.type);
  }
  if (problem.detail !== undefined && problem.detail.length > 0) {
    parts.push(problem.detail);
  } else if (problem.title !== undefined && problem.title.length > 0) {
    parts.push(problem.title);
  }
  return parts.length > 0 ? `: ${parts.join(" - ")}` : "";
}

function formatCloudflareErrorSuffix(payload: unknown): string {
  const parsed = valibot.safeParse(CloudflareApiErrorResponseSchema, payload);
  if (!parsed.success || parsed.output.errors === undefined || parsed.output.errors.length === 0) {
    return "";
  }
  const messages = parsed.output.errors
    .map((entry) => (entry.code !== undefined ? `[${entry.code}] ${entry.message}` : entry.message))
    .join("; ");
  return messages.length > 0 ? `: ${messages}` : "";
}

async function tryReadJsonText(response: Response): Promise<unknown> {
  let rawText: string;
  try {
    rawText = await response.text();
  } catch {
    return null;
  }

  if (rawText.length === 0) {
    return null;
  }

  try {
    return JSON.parse(rawText);
  } catch {
    return null;
  }
}

async function readAcmeProblemFromResponse(response: Response): Promise<AcmeProblem | null> {
  const rawJson = await tryReadJsonText(response);
  if (rawJson === null) {
    return null;
  }
  const parsed = valibot.safeParse(AcmeProblemSchema, rawJson);
  return parsed.success ? parsed.output : null;
}

async function parseJsonResponseOrThrow(
  response: Response,
  contextLabel: string,
  service: AcmeUpstreamService,
): Promise<unknown> {
  try {
    return await response.json();
  } catch {
    throw new AcmeUpstreamError(`${contextLabel} returned invalid JSON`, 502, service);
  }
}

function parseHttpsLocationHeader(response: Response, actionLabel: string): string {
  const locationHeader = response.headers.get("Location");
  const parsed = valibot.safeParse(HttpsUrlSchema, locationHeader);
  if (!parsed.success) {
    cancelResponseBody(response);
    throw new AcmeUpstreamError(
      `ACME ${actionLabel} response missing valid HTTPS Location header`,
      502,
      "acme",
    );
  }
  return parsed.output;
}

function resolvePollDelayMs(
  retryAfterHeader: string | null,
  defaultPollIntervalMs: number,
): number {
  if (retryAfterHeader === null) {
    return defaultPollIntervalMs;
  }

  const trimmed = retryAfterHeader.trim();
  if (!RETRY_AFTER_INTEGER_PATTERN.test(trimmed)) {
    return defaultPollIntervalMs;
  }

  const seconds = Number(trimmed);
  const clampedSeconds = Math.min(
    MAX_RETRY_AFTER_SECONDS,
    Math.max(MIN_RETRY_AFTER_SECONDS, seconds),
  );
  return clampedSeconds * 1000;
}

function assertOrderIdentifiersMatch(
  order: AcmeOrder,
  requestedDomainSet: ReadonlySet<string>,
): void {
  const returnedIdentifiers = new Set(
    order.identifiers.map((identifier) => identifier.value.toLowerCase()),
  );
  if (
    order.identifiers.length !== requestedDomainSet.size ||
    returnedIdentifiers.size !== requestedDomainSet.size
  ) {
    throw new AcmeUpstreamError(
      "ACME order identifiers do not match requested domains",
      502,
      "acme",
    );
  }

  for (const requestedDomain of requestedDomainSet) {
    if (!returnedIdentifiers.has(requestedDomain)) {
      throw new AcmeUpstreamError(
        "ACME order identifiers do not match requested domains",
        502,
        "acme",
      );
    }
  }
}

function resolveAuthorizationDomain(
  authorization: AcmeAuthorization,
  requestedDomainSet: ReadonlySet<string>,
): { readonly effectiveDomain: string; readonly baseDomain: string } {
  const rawIdentifier = authorization.identifier.value.toLowerCase();
  if (!ASCII_DOMAIN_CHARACTERS_PATTERN.test(rawIdentifier)) {
    throw new AcmeUpstreamError(
      `ACME authorization identifier "${authorization.identifier.value}" is invalid`,
      502,
      "acme",
    );
  }

  if (authorization.wildcard === true && rawIdentifier.startsWith("*.")) {
    throw new AcmeUpstreamError(
      `ACME authorization identifier "${authorization.identifier.value}" must not include "*." when wildcard is true`,
      502,
      "acme",
    );
  }

  const effectiveDomain = authorization.wildcard === true ? `*.${rawIdentifier}` : rawIdentifier;
  const baseDomain = effectiveDomain.startsWith("*.") ? effectiveDomain.slice(2) : effectiveDomain;

  if (!isAllowedAcmeBaseDomain(baseDomain)) {
    throw new AcmeUpstreamError(
      `ACME authorization identifier "${effectiveDomain}" is outside allowed domain ${ACME_ROOT_DOMAIN}`,
      502,
      "acme",
    );
  }

  if (!requestedDomainSet.has(effectiveDomain)) {
    throw new AcmeUpstreamError(
      `ACME authorization identifier "${effectiveDomain}" does not match any requested domain`,
      502,
      "acme",
    );
  }

  return { effectiveDomain, baseDomain };
}

function normalizeCertificateChainPem(rawPem: string): string {
  const normalizedLineEndings = rawPem.replaceAll("\r\n", "\n").replaceAll("\r", "\n");
  const trimmed = normalizedLineEndings.trim();
  if (trimmed.length === 0) {
    throw new AcmeUpstreamError(
      "ACME certificate response did not contain a valid PEM certificate chain",
      502,
      "acme",
    );
  }

  const lines = trimmed.split("\n");
  let isInsideCertificate = false;
  let certificateCount = 0;
  let currentBase64Payload = "";

  for (const line of lines) {
    if (!isInsideCertificate) {
      if (line.length === 0) {
        continue;
      }
      if (line === CERTIFICATE_PEM_BEGIN) {
        isInsideCertificate = true;
        currentBase64Payload = "";
        continue;
      }
      throw new AcmeUpstreamError(
        "ACME certificate response did not contain a valid PEM certificate chain",
        502,
        "acme",
      );
    }

    if (line === CERTIFICATE_PEM_END) {
      if (
        currentBase64Payload.length === 0 ||
        currentBase64Payload.length % 4 !== 0 ||
        !STANDARD_BASE64_PATTERN.test(currentBase64Payload)
      ) {
        throw new AcmeUpstreamError(
          "ACME certificate response did not contain a valid PEM certificate chain",
          502,
          "acme",
        );
      }
      isInsideCertificate = false;
      certificateCount += 1;
      currentBase64Payload = "";
      continue;
    }

    if (!PEM_BASE64_LINE_PATTERN.test(line)) {
      throw new AcmeUpstreamError(
        "ACME certificate response did not contain a valid PEM certificate chain",
        502,
        "acme",
      );
    }
    currentBase64Payload += line;
  }

  if (isInsideCertificate || certificateCount === 0) {
    throw new AcmeUpstreamError(
      "ACME certificate response did not contain a valid PEM certificate chain",
      502,
      "acme",
    );
  }

  return `${trimmed}\n`;
}

async function resolveAcmeConfig(env: Cloudflare.Env): Promise<ResolvedAcmeConfig> {
  const directoryUrlResult = valibot.safeParse(HttpsUrlSchema, env.ACME_DIRECTORY_URL);
  if (!directoryUrlResult.success) {
    throw new Error("Invalid ACME_DIRECTORY_URL binding: expected a valid https:// URL");
  }

  if (!CLOUDFLARE_ZONE_ID_PATTERN.test(env.CLOUDFLARE_ZONE_ID)) {
    throw new Error(
      "Invalid CLOUDFLARE_ZONE_ID binding: expected a 32-character hexadecimal zone ID",
    );
  }

  if (
    env.CLOUDFLARE_DNS_API_TOKEN.length === 0 ||
    hasWhitespaceOrControlCharacter(env.CLOUDFLARE_DNS_API_TOKEN)
  ) {
    throw new Error(
      "Invalid CLOUDFLARE_DNS_API_TOKEN binding: must be non-empty and contain no whitespace or control characters",
    );
  }

  const accountKey = await importAcmeAccountKey(env.ACME_ACCOUNT_PRIVATE_KEY);

  return {
    directoryUrl: directoryUrlResult.output,
    zoneId: env.CLOUDFLARE_ZONE_ID,
    dnsApiToken: env.CLOUDFLARE_DNS_API_TOKEN,
    accountKey,
  };
}

async function createCloudflareDnsTxtRecord(
  zoneId: string,
  dnsApiToken: string,
  baseDomain: string,
  txtValue: string,
  fetchFn: FetchFn,
): Promise<string> {
  const endpoint = `${CLOUDFLARE_API_ORIGIN}/zones/${encodeURIComponent(zoneId)}/dns_records`;
  let response: Response;
  try {
    response = await fetchFn(endpoint, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${dnsApiToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        type: "TXT",
        name: `${ACME_CHALLENGE_LABEL_PREFIX}${baseDomain}`,
        content: txtValue,
        ttl: DNS_TXT_TTL_SECONDS,
      }),
    });
  } catch {
    throw new AcmeUpstreamError(
      "Cloudflare DNS TXT record creation network request failed",
      502,
      "cloudflare_dns",
    );
  }

  if (!response.ok) {
    const errorPayload = await tryReadJsonText(response);
    throw new AcmeUpstreamError(
      `Cloudflare DNS TXT record creation failed with HTTP ${response.status}${formatCloudflareErrorSuffix(errorPayload)}`,
      response.status,
      "cloudflare_dns",
    );
  }

  const rawPayload = await parseJsonResponseOrThrow(
    response,
    "Cloudflare DNS TXT record creation response",
    "cloudflare_dns",
  );

  const successResult = valibot.safeParse(CloudflareDnsCreateSuccessSchema, rawPayload);
  if (successResult.success) {
    return successResult.output.result.id;
  }

  const errorResult = valibot.safeParse(CloudflareApiErrorResponseSchema, rawPayload);
  if (errorResult.success) {
    throw new AcmeUpstreamError(
      `Cloudflare DNS TXT record creation failed${formatCloudflareErrorSuffix(rawPayload)}`,
      502,
      "cloudflare_dns",
    );
  }

  throw new AcmeUpstreamError(
    `Cloudflare DNS TXT record creation response validation failed (${formatValidationIssues(successResult.issues)})`,
    502,
    "cloudflare_dns",
  );
}

async function deleteCloudflareDnsRecord(
  zoneId: string,
  dnsApiToken: string,
  recordId: string,
  fetchFn: FetchFn,
): Promise<void> {
  const endpoint = `${CLOUDFLARE_API_ORIGIN}/zones/${encodeURIComponent(zoneId)}/dns_records/${encodeURIComponent(recordId)}`;
  let response: Response;
  try {
    response = await fetchFn(endpoint, {
      method: "DELETE",
      headers: {
        Authorization: `Bearer ${dnsApiToken}`,
      },
    });
  } catch {
    throw new AcmeUpstreamError(
      "Cloudflare DNS TXT record deletion network request failed",
      502,
      "cloudflare_dns",
    );
  }

  const rawPayload = await tryReadJsonText(response);
  if (!response.ok) {
    throw new AcmeUpstreamError(
      `Cloudflare DNS TXT record deletion failed with HTTP ${response.status}${formatCloudflareErrorSuffix(rawPayload)}`,
      response.status,
      "cloudflare_dns",
    );
  }

  const parsedSuccess = valibot.safeParse(CloudflareDnsDeleteSuccessSchema, rawPayload);
  if (!parsedSuccess.success) {
    throw new AcmeUpstreamError(
      `Cloudflare DNS TXT record deletion returned an error response${formatCloudflareErrorSuffix(rawPayload)}`,
      502,
      "cloudflare_dns",
    );
  }
}

function logDnsCleanupError(recordId: string, reason: unknown): void {
  const errorName = reason instanceof Error ? reason.name : "UnknownError";
  const message = reason instanceof Error ? reason.message : "Failed to delete DNS TXT record";
  console.error(
    JSON.stringify({
      event: "acme_dns_cleanup_failed",
      recordId,
      errorName,
      message,
    }),
  );
}

export function verifyAcmeBearerAuth(
  authorizationHeader: string | undefined,
  configuredToken: string,
): boolean {
  if (configuredToken.length < MIN_ACME_API_TOKEN_LENGTH) {
    throw new Error("ACME_API_TOKEN must be at least 32 characters");
  }

  if (authorizationHeader === undefined || !authorizationHeader.startsWith(BEARER_PREFIX)) {
    return false;
  }

  const candidateToken = authorizationHeader.slice(BEARER_PREFIX.length);
  if (!NON_WHITESPACE_TOKEN_PATTERN.test(candidateToken)) {
    return false;
  }

  return isConstantTimeEqual(candidateToken, configuredToken);
}

export function parseAcmeDomainsQuery(url: URL): AcmeDomainsParseResult {
  for (const key of url.searchParams.keys()) {
    if (key !== "domain") {
      return { ok: false, error: "Only the domain query parameter is supported" };
    }
  }

  const rawDomains = url.searchParams.getAll("domain");
  if (rawDomains.length === 0) {
    return { ok: false, error: "At least one domain query parameter is required" };
  }

  const domains: string[] = [];
  const seenDomains = new Set<string>();

  for (const rawDomain of rawDomains) {
    if (rawDomain.length === 0) {
      return { ok: false, error: "Domain query parameter must not be empty" };
    }

    if (!ASCII_DOMAIN_CHARACTERS_PATTERN.test(rawDomain)) {
      return { ok: false, error: `Invalid domain: ${rawDomain}` };
    }

    const normalized = rawDomain.toLowerCase();
    const isWildcard = normalized.startsWith("*.");
    const baseDomain = isWildcard ? normalized.slice(2) : normalized;

    if (!isAllowedAcmeBaseDomain(baseDomain)) {
      return {
        ok: false,
        error: `Domain must be ${ACME_ROOT_DOMAIN} or a valid subdomain of ${ACME_ROOT_DOMAIN}`,
      };
    }

    if (seenDomains.has(normalized)) {
      return { ok: false, error: `Duplicate domain: ${normalized}` };
    }

    seenDomains.add(normalized);
    domains.push(normalized);
  }

  return { ok: true, domains };
}

export async function issueAcmeCertificate(
  env: Cloudflare.Env,
  domains: readonly string[],
  overrides?: Partial<AcmeIssueOptions>,
): Promise<AcmeCertificateResponse> {
  if (domains.length === 0) {
    throw new Error("ACME certificate issuance requires at least one domain");
  }

  const config = await resolveAcmeConfig(env);
  const options = resolveIssueOptions(overrides);
  const requestedDomainSet = new Set(domains.map((domain) => domain.toLowerCase()));

  let currentNonce: string | null = null;

  const captureReplayNonce = (response: Response): void => {
    const headerValue = response.headers.get("Replay-Nonce");
    if (headerValue !== null) {
      const trimmed = headerValue.trim();
      if (trimmed.length > 0) {
        currentNonce = trimmed;
      }
    }
  };

  const fetchDirectory = async (): Promise<AcmeDirectory> => {
    let response: Response;
    try {
      response = await options.fetchFn(config.directoryUrl, {
        method: "GET",
        headers: {
          Accept: "application/json",
          "User-Agent": ACME_USER_AGENT,
        },
      });
    } catch {
      throw new AcmeUpstreamError("ACME directory network request failed", 502, "acme");
    }
    captureReplayNonce(response);

    if (!response.ok) {
      const problem = await readAcmeProblemFromResponse(response);
      throw new AcmeUpstreamError(
        `ACME directory request failed with HTTP ${response.status}${formatAcmeProblemSuffix(problem)}`,
        response.status,
        "acme",
      );
    }

    const rawPayload = await parseJsonResponseOrThrow(response, "ACME directory response", "acme");
    const parsed = valibot.safeParse(AcmeDirectorySchema, rawPayload);
    if (!parsed.success) {
      throw new AcmeUpstreamError(
        `ACME directory response validation failed (${formatValidationIssues(parsed.issues)})`,
        502,
        "acme",
      );
    }

    return parsed.output;
  };

  const directory = await fetchDirectory();

  const takeNonce = async (): Promise<string> => {
    if (currentNonce !== null) {
      const nonce = currentNonce;
      currentNonce = null;
      return nonce;
    }

    let response: Response;
    try {
      response = await options.fetchFn(directory.newNonce, {
        method: "HEAD",
        headers: {
          "User-Agent": ACME_USER_AGENT,
        },
      });
    } catch {
      throw new AcmeUpstreamError("ACME newNonce network request failed", 502, "acme");
    }
    captureReplayNonce(response);
    cancelResponseBody(response);

    if (!response.ok) {
      throw new AcmeUpstreamError(
        `ACME newNonce request failed with HTTP ${response.status}`,
        response.status,
        "acme",
      );
    }

    if (currentNonce === null) {
      throw new AcmeUpstreamError(
        "ACME newNonce response missing Replay-Nonce header",
        502,
        "acme",
      );
    }

    const nonce = currentNonce;
    currentNonce = null;
    return nonce;
  };

  const sendSignedAcmeRequest = async (params: SignedAcmeRequestParams): Promise<Response> => {
    for (let attempt = 0; attempt <= MAX_BAD_NONCE_RETRIES; attempt += 1) {
      const nonce = await takeNonce();
      const body = await signAcmeJws({
        accountKey: config.accountKey,
        target: params.target,
        nonce,
        url: params.url,
        payload: params.payload,
      });

      const headers: Record<string, string> =
        params.acceptHeader === null
          ? {
              "Content-Type": "application/jose+json",
              "User-Agent": ACME_USER_AGENT,
            }
          : {
              "Content-Type": "application/jose+json",
              "User-Agent": ACME_USER_AGENT,
              Accept: params.acceptHeader,
            };

      let response: Response;
      try {
        response = await options.fetchFn(params.url, {
          method: "POST",
          headers,
          body,
        });
      } catch {
        throw new AcmeUpstreamError(
          `ACME ${params.actionLabel} network request failed`,
          502,
          "acme",
        );
      }
      captureReplayNonce(response);

      if (params.expectedStatuses.includes(response.status)) {
        return response;
      }

      const problem = await readAcmeProblemFromResponse(response);
      if (
        response.status === 400 &&
        problem?.type === ACME_BAD_NONCE_ERROR_TYPE &&
        attempt < MAX_BAD_NONCE_RETRIES
      ) {
        continue;
      }

      throw new AcmeUpstreamError(
        `ACME ${params.actionLabel} failed with HTTP ${response.status}${formatAcmeProblemSuffix(problem)}`,
        response.status,
        "acme",
      );
    }

    throw new AcmeUpstreamError(
      `ACME ${params.actionLabel} exceeded badNonce retry limit`,
      400,
      "acme",
    );
  };

  const parseOrderResponse = async (
    response: Response,
    actionLabel: string,
  ): Promise<AcmeOrder> => {
    const rawPayload = await parseJsonResponseOrThrow(
      response,
      `ACME ${actionLabel} response`,
      "acme",
    );
    const parsed = valibot.safeParse(AcmeOrderSchema, rawPayload);
    if (!parsed.success) {
      throw new AcmeUpstreamError(
        `ACME ${actionLabel} response validation failed (${formatValidationIssues(parsed.issues)})`,
        502,
        "acme",
      );
    }
    assertOrderIdentifiersMatch(parsed.output, requestedDomainSet);
    return parsed.output;
  };

  const accountResponse = await sendSignedAcmeRequest({
    url: directory.newAccount,
    target: { kind: "jwk", jwk: config.accountKey.publicJwk },
    payload: JSON.stringify({ termsOfServiceAgreed: true }),
    expectedStatuses: [200, 201],
    actionLabel: "newAccount",
    acceptHeader: null,
  });
  const accountUrl = parseHttpsLocationHeader(accountResponse, "newAccount");
  cancelResponseBody(accountResponse);

  const kidTarget: AcmeJwsHeaderTarget = { kind: "kid", kid: accountUrl };

  const newOrderResponse = await sendSignedAcmeRequest({
    url: directory.newOrder,
    target: kidTarget,
    payload: JSON.stringify({
      identifiers: domains.map((value) => ({ type: "dns", value })),
    }),
    expectedStatuses: [201],
    actionLabel: "newOrder",
    acceptHeader: null,
  });
  const orderUrl = parseHttpsLocationHeader(newOrderResponse, "newOrder");
  let order = await parseOrderResponse(newOrderResponse, "newOrder");

  const pollOrderOnce = async (): Promise<{
    readonly order: AcmeOrder;
    readonly retryAfterHeader: string | null;
  }> => {
    const response = await sendSignedAcmeRequest({
      url: orderUrl,
      target: kidTarget,
      payload: null,
      expectedStatuses: [200],
      actionLabel: "order poll",
      acceptHeader: null,
    });
    const retryAfterHeader = response.headers.get("Retry-After");
    const polledOrder = await parseOrderResponse(response, "order poll");
    return { order: polledOrder, retryAfterHeader };
  };

  const createdRecordIds: string[] = [];

  try {
    if (order.status === "valid") {
      throw new AcmeUpstreamError(
        "ACME order was already valid before CSR finalization",
        502,
        "acme",
      );
    }

    if (order.status === "processing") {
      throw new AcmeUpstreamError(
        "ACME order was already processing before CSR finalization",
        502,
        "acme",
      );
    }

    if (order.status === "invalid") {
      throw new AcmeUpstreamError(
        `ACME order failed with status "invalid"${formatAcmeProblemSuffix(order.error)}`,
        502,
        "acme",
      );
    }

    if (order.status === "pending" && order.authorizations.length === 0) {
      throw new AcmeUpstreamError("ACME pending order returned no authorizations", 502, "acme");
    }

    const uniqueAuthorizationUrls = Array.from(new Set(order.authorizations));
    const createdTxtRecordKeys = new Set<string>();
    const pendingChallengeUrls = new Set<string>();

    for (const authorizationUrl of uniqueAuthorizationUrls) {
      const authorizationResponse = await sendSignedAcmeRequest({
        url: authorizationUrl,
        target: kidTarget,
        payload: null,
        expectedStatuses: [200],
        actionLabel: "authorization fetch",
        acceptHeader: null,
      });

      const rawAuthorization = await parseJsonResponseOrThrow(
        authorizationResponse,
        "ACME authorization response",
        "acme",
      );
      const parsedAuthorization = valibot.safeParse(AcmeAuthorizationSchema, rawAuthorization);
      if (!parsedAuthorization.success) {
        throw new AcmeUpstreamError(
          `ACME authorization response validation failed (${formatValidationIssues(parsedAuthorization.issues)})`,
          502,
          "acme",
        );
      }

      const authorization: AcmeAuthorization = parsedAuthorization.output;
      const { effectiveDomain, baseDomain } = resolveAuthorizationDomain(
        authorization,
        requestedDomainSet,
      );

      if (authorization.status === "valid") {
        continue;
      }

      if (authorization.status !== "pending") {
        throw new AcmeUpstreamError(
          `ACME authorization for ${effectiveDomain} has unexpected status "${authorization.status}"`,
          502,
          "acme",
        );
      }

      const dnsChallenge = authorization.challenges.find(
        (challenge) =>
          challenge.type === "dns-01" &&
          challenge.token !== undefined &&
          challenge.token !== null &&
          challenge.token.length > 0,
      );
      if (
        dnsChallenge === undefined ||
        dnsChallenge.token === undefined ||
        dnsChallenge.token === null
      ) {
        throw new AcmeUpstreamError(
          `ACME authorization for ${effectiveDomain} does not include a valid dns-01 challenge`,
          502,
          "acme",
        );
      }

      const txtValue = await computeDns01TxtValue(dnsChallenge.token, config.accountKey.thumbprint);
      const txtRecordKey = `${baseDomain}\0${txtValue}`;
      if (!createdTxtRecordKeys.has(txtRecordKey)) {
        const recordId = await createCloudflareDnsTxtRecord(
          config.zoneId,
          config.dnsApiToken,
          baseDomain,
          txtValue,
          options.fetchFn,
        );
        createdRecordIds.push(recordId);
        createdTxtRecordKeys.add(txtRecordKey);
      }
      pendingChallengeUrls.add(dnsChallenge.url);
    }

    if (createdRecordIds.length > 0 || pendingChallengeUrls.size > 0) {
      await options.sleep(options.propagationDelayMs);

      for (const challengeUrl of pendingChallengeUrls) {
        const challengeResponse = await sendSignedAcmeRequest({
          url: challengeUrl,
          target: kidTarget,
          payload: "{}",
          expectedStatuses: [200],
          actionLabel: "challenge trigger",
          acceptHeader: null,
        });
        cancelResponseBody(challengeResponse);
      }
    }

    if (order.status !== "ready") {
      let retryAfterHeader: string | null = null;
      for (let attempt = 0; attempt < options.maxPollAttempts; attempt += 1) {
        if (attempt > 0) {
          await options.sleep(resolvePollDelayMs(retryAfterHeader, options.pollIntervalMs));
        }

        const pollResult = await pollOrderOnce();
        order = pollResult.order;
        retryAfterHeader = pollResult.retryAfterHeader;

        if (order.status === "ready") {
          break;
        }
        if (order.status === "valid") {
          throw new AcmeUpstreamError(
            "ACME order became valid before CSR finalization",
            502,
            "acme",
          );
        }
        if (order.status === "processing") {
          throw new AcmeUpstreamError(
            "ACME order became processing before CSR finalization",
            502,
            "acme",
          );
        }
        if (order.status === "invalid") {
          throw new AcmeUpstreamError(
            `ACME order validation failed${formatAcmeProblemSuffix(order.error)}`,
            502,
            "acme",
          );
        }
      }

      if (order.status !== "ready") {
        throw new AcmeUpstreamError(
          `ACME order did not become ready after ${options.maxPollAttempts} poll attempts (last status: "${order.status}")`,
          504,
          "acme",
        );
      }
    }

    const { csrDerBase64Url, privateKeyPem } = await generateP384CsrAndPrivateKeyPem(domains);

    const finalizeResponse = await sendSignedAcmeRequest({
      url: order.finalize,
      target: kidTarget,
      payload: JSON.stringify({ csr: csrDerBase64Url }),
      expectedStatuses: [200],
      actionLabel: "order finalization",
      acceptHeader: null,
    });
    let finalizeRetryAfterHeader = finalizeResponse.headers.get("Retry-After");
    order = await parseOrderResponse(finalizeResponse, "order finalization");

    if (order.status === "invalid") {
      throw new AcmeUpstreamError(
        `ACME order finalization failed${formatAcmeProblemSuffix(order.error)}`,
        502,
        "acme",
      );
    }

    if (order.status !== "valid" || order.certificate === undefined || order.certificate === null) {
      for (let attempt = 0; attempt < options.maxPollAttempts; attempt += 1) {
        await options.sleep(resolvePollDelayMs(finalizeRetryAfterHeader, options.pollIntervalMs));

        const pollResult = await pollOrderOnce();
        order = pollResult.order;
        finalizeRetryAfterHeader = pollResult.retryAfterHeader;

        if (order.status === "invalid") {
          throw new AcmeUpstreamError(
            `ACME certificate issuance failed${formatAcmeProblemSuffix(order.error)}`,
            502,
            "acme",
          );
        }

        if (
          order.status === "valid" &&
          order.certificate !== undefined &&
          order.certificate !== null
        ) {
          break;
        }
      }
    }

    if (order.status !== "valid" || order.certificate === undefined || order.certificate === null) {
      throw new AcmeUpstreamError(
        `ACME order did not yield a valid certificate after ${options.maxPollAttempts} poll attempts (last status: "${order.status}")`,
        504,
        "acme",
      );
    }

    const certificateResponse = await sendSignedAcmeRequest({
      url: order.certificate,
      target: kidTarget,
      payload: null,
      expectedStatuses: [200],
      actionLabel: "certificate download",
      acceptHeader: "application/pem-certificate-chain",
    });
    let rawCertificatePem: string;
    try {
      rawCertificatePem = await certificateResponse.text();
    } catch {
      throw new AcmeUpstreamError("ACME certificate response read failed", 502, "acme");
    }
    const certificate = normalizeCertificateChainPem(rawCertificatePem);

    return {
      domains: [...domains],
      certificate,
      privateKey: privateKeyPem,
    };
  } finally {
    if (createdRecordIds.length > 0) {
      const cleanupResults = await Promise.allSettled(
        createdRecordIds.map((recordId) =>
          deleteCloudflareDnsRecord(config.zoneId, config.dnsApiToken, recordId, options.fetchFn),
        ),
      );

      for (let index = 0; index < cleanupResults.length; index += 1) {
        const result = cleanupResults[index];
        const recordId = createdRecordIds[index];
        if (result !== undefined && result.status === "rejected" && recordId !== undefined) {
          logDnsCleanupError(recordId, result.reason);
        }
      }
    }
  }
}
