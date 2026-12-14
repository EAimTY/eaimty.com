/**
 * AES-256-GCM encrypted cookie management, OAuth state tokens, constant-time token comparison, and safe relative redirect validation for blog comments.
 *
 * # Cryptographic & Wire Format Invariants
 * - Encryption derives a 256-bit AES-GCM `CryptoKey` from `sessionSecret` using HKDF-SHA-256 with fixed domain-separation info `"eaimty.com:comment-session:v1"`, failing fast if `sessionSecret` is shorter than 32 characters.
 * - Every encrypted cookie uses a fresh 12-byte cryptographically random IV and encodes `versionByte (0x01) || iv (12 bytes) || ciphertext+tag` as unpadded base64url.
 * - Session cookies (`comment_session`, 30-day lifetime) and OAuth state cookies (`comment_oauth_state`, 10-minute lifetime) are cryptographically separated at the AEAD additional-authenticated-data layer (`SESSION_AAD` vs `OAUTH_STATE_AAD`) so an OAuth state cookie can never decrypt as a session cookie or vice versa.
 * - Decryption enforces pre-AEAD untrusted-input guards (token length cap, base64url decoding, minimum byte length, version byte `0x01`), verifies the 128-bit AES-GCM authentication tag, and checks runtime expiration (`expiresAt <= nowMs`), returning `null` on any failure without exposing cryptographic error details.
 *
 * # Trust Boundary
 * - Everything before `crypto.subtle.decrypt` treats cookie strings as untrusted network input.
 * - Once AES-256-GCM verifies the 128-bit authentication tag under the version-bound, domain-separated AAD, the plaintext is cryptographically proven to have been serialized by this Worker for that exact cookie type; `parseAuthenticatedCookiePayload` trusts that plaintext without post-AEAD Valibot re-validation. Bump `TOKEN_FORMAT_VERSION` (and the AAD version suffix) whenever changing a cookie payload shape.
 *
 * # Cookie & Redirect Security Invariants
 * - All cookies are emitted with `HttpOnly; Secure; SameSite=Lax; Path=/`.
 * - `isSafeRelativeReturnPath` enforces a single leading `/`, forbids `//`, `\`, and ASCII control characters (`0x00`-`0x1f`, `0x7f`), and caps length at 2048 characters to prevent open redirects and header injection; callers validate `return_to` once at `GET /api/comments/auth/login`.
 * - `isConstantTimeEqual` compares UTF-8 byte arrays without short-circuiting so OAuth `state` and ACME challenge token checks avoid timing side channels.
 */

export const SESSION_COOKIE_NAME = "comment_session";
export const OAUTH_STATE_COOKIE_NAME = "comment_oauth_state";
export const SESSION_MAX_AGE_SECONDS = 30 * 24 * 60 * 60;
export const OAUTH_STATE_MAX_AGE_SECONDS = 10 * 60;

const MIN_SESSION_SECRET_LENGTH = 32;
const TOKEN_FORMAT_VERSION = 0x01;
const IV_BYTE_LENGTH = 12;
const AES_GCM_TAG_BITS = 128;
const AES_GCM_TAG_BYTE_LENGTH = AES_GCM_TAG_BITS / 8;
const MIN_TOKEN_BYTE_LENGTH = 1 + IV_BYTE_LENGTH + AES_GCM_TAG_BYTE_LENGTH + 2;
const MAX_COOKIE_TOKEN_LENGTH = 8192;
const OAUTH_STATE_BYTE_LENGTH = 32;
const MAX_RETURN_PATH_LENGTH = 2048;

const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

const HKDF_INFO = textEncoder.encode("eaimty.com:comment-session:v1");
const HKDF_SALT = textEncoder.encode("eaimty.com:comment-session-salt:v1");
const SESSION_AAD = textEncoder.encode("eaimty.com:cookie:session:v1");
const OAUTH_STATE_AAD = textEncoder.encode("eaimty.com:cookie:oauth_state:v1");

export type SessionCookiePayload = {
  readonly accessToken: string;
  readonly issuedAt: number;
  readonly expiresAt: number;
};

export type OAuthStateCookiePayload = {
  readonly state: string;
  readonly returnTo: string;
  readonly expiresAt: number;
};

type CookiePayload = SessionCookiePayload | OAuthStateCookiePayload;

function encodeBase64Url(bytes: Uint8Array): string {
  const chunkSize = 0x8000;
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    const slice = bytes.subarray(offset, offset + chunkSize);
    let chunk = "";
    for (let index = 0; index < slice.length; index += 1) {
      const byte = slice[index];
      if (byte !== undefined) {
        chunk += String.fromCharCode(byte);
      }
    }
    binary += chunk;
  }
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function decodeBase64Url(encoded: string): Uint8Array<ArrayBuffer> | null {
  if (
    encoded.length === 0 ||
    encoded.length > MAX_COOKIE_TOKEN_LENGTH ||
    encoded.length % 4 === 1 ||
    !BASE64URL_PATTERN.test(encoded)
  ) {
    return null;
  }

  const paddingLength = (4 - (encoded.length % 4)) % 4;
  const padded = `${encoded.replaceAll("-", "+").replaceAll("_", "/")}${"=".repeat(paddingLength)}`;

  let binary: string;
  try {
    binary = atob(padded);
  } catch {
    return null;
  }

  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }

  return bytes;
}

async function deriveSessionAesKey(sessionSecret: string): Promise<CryptoKey> {
  if (sessionSecret.length < MIN_SESSION_SECRET_LENGTH) {
    throw new Error("SESSION_SECRET must be at least 32 characters");
  }

  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(sessionSecret),
    "HKDF",
    false,
    ["deriveKey"],
  );

  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: HKDF_SALT,
      info: HKDF_INFO,
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/**
 * Decodes and parses a JSON payload whose authenticity has just been verified by AES-256-GCM.
 *
 * # Trust Boundary
 * - A valid 128-bit GCM authentication tag together with the checked `TOKEN_FORMAT_VERSION` byte (`0x01`) and domain-separated, version-bound AAD (`SESSION_AAD` or `OAUTH_STATE_AAD`) cryptographically proves this plaintext was written by this Worker for that exact cookie purpose.
 * - Post-AEAD schema re-validation is intentionally omitted; bump `TOKEN_FORMAT_VERSION` and the AAD version suffix whenever changing a cookie payload shape.
 */
function parseAuthenticatedCookiePayload<T extends CookiePayload>(plaintextBuffer: ArrayBuffer): T {
  const jsonText = textDecoder.decode(plaintextBuffer);
  return JSON.parse(jsonText) as T;
}

async function encryptPayload(
  payload: CookiePayload,
  additionalData: Uint8Array<ArrayBuffer>,
  sessionSecret: string,
): Promise<string> {
  const key = await deriveSessionAesKey(sessionSecret);
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTE_LENGTH));
  const plaintext = textEncoder.encode(JSON.stringify(payload));
  const ciphertextBuffer = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData,
      tagLength: AES_GCM_TAG_BITS,
    },
    key,
    plaintext,
  );
  const ciphertext = new Uint8Array(ciphertextBuffer);

  const combined = new Uint8Array(1 + IV_BYTE_LENGTH + ciphertext.length);
  combined[0] = TOKEN_FORMAT_VERSION;
  combined.set(iv, 1);
  combined.set(ciphertext, 1 + IV_BYTE_LENGTH);

  return encodeBase64Url(combined);
}

async function decryptPayload<T extends CookiePayload>(
  cookieValue: string,
  additionalData: Uint8Array<ArrayBuffer>,
  sessionSecret: string,
  nowMs: number,
): Promise<T | null> {
  const rawBytes = decodeBase64Url(cookieValue);
  if (rawBytes === null || rawBytes.length < MIN_TOKEN_BYTE_LENGTH) {
    return null;
  }

  if (rawBytes[0] !== TOKEN_FORMAT_VERSION) {
    return null;
  }

  const iv = rawBytes.subarray(1, 1 + IV_BYTE_LENGTH);
  const ciphertext = rawBytes.subarray(1 + IV_BYTE_LENGTH);
  const key = await deriveSessionAesKey(sessionSecret);

  let plaintextBuffer: ArrayBuffer;
  try {
    plaintextBuffer = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData,
        tagLength: AES_GCM_TAG_BITS,
      },
      key,
      ciphertext,
    );
  } catch {
    return null;
  }

  const payload = parseAuthenticatedCookiePayload<T>(plaintextBuffer);
  if (payload.expiresAt <= nowMs) {
    return null;
  }

  return payload;
}

export function isSafeRelativeReturnPath(value: string): boolean {
  if (value.length === 0 || value.length > MAX_RETURN_PATH_LENGTH) {
    return false;
  }
  if (!value.startsWith("/") || value.startsWith("//") || value.includes("\\")) {
    return false;
  }
  for (let index = 0; index < value.length; index += 1) {
    const codeUnit = value.charCodeAt(index);
    if (codeUnit <= 0x1f || codeUnit === 0x7f) {
      return false;
    }
  }
  return true;
}

export function generateOAuthState(): string {
  const randomBytes = crypto.getRandomValues(new Uint8Array(OAUTH_STATE_BYTE_LENGTH));
  return encodeBase64Url(randomBytes);
}

export function isConstantTimeEqual(left: string, right: string): boolean {
  const leftBytes = textEncoder.encode(left);
  const rightBytes = textEncoder.encode(right);
  const maxLength = Math.max(leftBytes.length, rightBytes.length);
  let difference = leftBytes.length ^ rightBytes.length;

  for (let index = 0; index < maxLength; index += 1) {
    const leftByte = leftBytes[index] ?? 0;
    const rightByte = rightBytes[index] ?? 0;
    difference |= leftByte ^ rightByte;
  }

  return difference === 0;
}

export async function encryptSessionToken(
  accessToken: string,
  sessionSecret: string,
  nowMs: number = Date.now(),
): Promise<string> {
  const issuedAt = Math.floor(nowMs);
  const payload: SessionCookiePayload = {
    accessToken,
    issuedAt,
    expiresAt: issuedAt + SESSION_MAX_AGE_SECONDS * 1000,
  };

  return encryptPayload(payload, SESSION_AAD, sessionSecret);
}

export async function decryptSessionToken(
  cookieValue: string,
  sessionSecret: string,
  nowMs: number = Date.now(),
): Promise<SessionCookiePayload | null> {
  return decryptPayload<SessionCookiePayload>(cookieValue, SESSION_AAD, sessionSecret, nowMs);
}

export async function encryptOAuthStateCookie(
  state: string,
  returnTo: string,
  sessionSecret: string,
  nowMs: number = Date.now(),
): Promise<string> {
  const payload: OAuthStateCookiePayload = {
    state,
    returnTo,
    expiresAt: Math.floor(nowMs) + OAUTH_STATE_MAX_AGE_SECONDS * 1000,
  };

  return encryptPayload(payload, OAUTH_STATE_AAD, sessionSecret);
}

export async function decryptOAuthStateCookie(
  cookieValue: string,
  sessionSecret: string,
  nowMs: number = Date.now(),
): Promise<OAuthStateCookiePayload | null> {
  return decryptPayload<OAuthStateCookiePayload>(
    cookieValue,
    OAUTH_STATE_AAD,
    sessionSecret,
    nowMs,
  );
}

export function buildSetCookieHeader(name: string, value: string, maxAgeSeconds: number): string {
  return `${name}=${value}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAgeSeconds}`;
}

export function buildClearCookieHeader(name: string): string {
  return buildSetCookieHeader(name, "", 0);
}

export function readCookieValue(cookieHeader: string | undefined, name: string): string | null {
  if (cookieHeader === undefined || cookieHeader.length === 0 || name.length === 0) {
    return null;
  }

  const segments = cookieHeader.split(";");
  for (const segment of segments) {
    const separatorIndex = segment.indexOf("=");
    if (separatorIndex <= 0) {
      continue;
    }

    const cookieName = segment.slice(0, separatorIndex).trim();
    if (cookieName !== name) {
      continue;
    }

    const rawValue = segment.slice(separatorIndex + 1).trim();
    if (rawValue.length >= 2 && rawValue.startsWith('"') && rawValue.endsWith('"')) {
      return rawValue.slice(1, -1);
    }
    return rawValue;
  }

  return null;
}
