/**
 * Unit tests for AES-256-GCM encrypted cookies, OAuth state tokens, redirect validation, cookie helpers, and constant-time string comparison.
 *
 * # Coverage
 * - Session and OAuth state cookie encryption/decryption round-trips.
 * - Per-encryption random IV uniqueness and versioned wire-format tampering (version byte, IV, ciphertext, auth tag, truncation, malformed base64url, oversized token, wrong secret).
 * - Cross-cookie replay isolation between `comment_session` and `comment_oauth_state` via distinct AEAD AAD.
 * - Exact expiration boundary enforcement (`nowMs < expiresAt`).
 * - Lazy `SESSION_SECRET < 32` fail-fast enforcement without leaking secret material.
 * - Open-redirect and header-injection protection in `isSafeRelativeReturnPath`.
 * - Constant-time UTF-8 equality in `isConstantTimeEqual`.
 * - Cookie serialization, clearing, and parsing contracts.
 */

import { describe, expect, it } from "vitest";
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

const TEST_SECRET = "test-session-secret-0123456789abcdef";
const OTHER_SECRET = "other-session-secret-fedcba9876543210";
const BASE_TIME_MS = 1_750_000_000_000;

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

function encodeBase64UrlForTest(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function mutateCookieBytes(encoded: string, mutate: (bytes: Uint8Array) => Uint8Array): string {
  const decoded = decodeBase64UrlForTest(encoded);
  const mutated = mutate(new Uint8Array(decoded));
  return encodeBase64UrlForTest(mutated);
}

describe("session and OAuth state cookie encryption", () => {
  it("round-trips session cookies with exact issuedAt and 30-day expiresAt", async () => {
    const accessToken = "ghu_exampleAccessToken1234567890";
    const encrypted = await encryptSessionToken(accessToken, TEST_SECRET, BASE_TIME_MS);

    const decrypted = await decryptSessionToken(encrypted, TEST_SECRET, BASE_TIME_MS + 1_000);
    expect(decrypted).toEqual({
      accessToken,
      issuedAt: BASE_TIME_MS,
      expiresAt: BASE_TIME_MS + SESSION_MAX_AGE_SECONDS * 1000,
    });
  });

  it("round-trips OAuth state cookies with exact state, returnTo, and 10-minute expiresAt", async () => {
    const state = generateOAuthState();
    const returnTo = "/2025/hello-world?sort=asc#comments";
    const encrypted = await encryptOAuthStateCookie(state, returnTo, TEST_SECRET, BASE_TIME_MS);

    const decrypted = await decryptOAuthStateCookie(encrypted, TEST_SECRET, BASE_TIME_MS + 1_000);
    expect(decrypted).toEqual({
      state,
      returnTo,
      expiresAt: BASE_TIME_MS + OAUTH_STATE_MAX_AGE_SECONDS * 1000,
    });
  });

  it("uses a fresh random IV on every encryption so identical inputs yield distinct ciphertexts", async () => {
    const token = "ghu_identicalTokenPayload";
    const first = await encryptSessionToken(token, TEST_SECRET, BASE_TIME_MS);
    const second = await encryptSessionToken(token, TEST_SECRET, BASE_TIME_MS);

    expect(first).not.toBe(second);

    const firstIv = decodeBase64UrlForTest(first).subarray(1, 13);
    const secondIv = decodeBase64UrlForTest(second).subarray(1, 13);
    expect(encodeBase64UrlForTest(firstIv)).not.toBe(encodeBase64UrlForTest(secondIv));

    expect(await decryptSessionToken(first, TEST_SECRET, BASE_TIME_MS)).toEqual(
      await decryptSessionToken(second, TEST_SECRET, BASE_TIME_MS),
    );
  });

  it("rejects tampered version byte, IV, ciphertext, auth tag, truncated or malformed payloads, and wrong secret", async () => {
    const encrypted = await encryptSessionToken("ghu_tamperCheckToken", TEST_SECRET, BASE_TIME_MS);
    const rawBytes = decodeBase64UrlForTest(encrypted);

    // Wire layout: version (1 byte) || iv (12 bytes) || ciphertext || gcm tag (16 bytes)
    expect(rawBytes[0]).toBe(0x01);
    expect(rawBytes.length).toBeGreaterThan(1 + 12 + 16);

    const alteredVersion = mutateCookieBytes(encrypted, (bytes) => {
      bytes[0] = 0x02;
      return bytes;
    });
    const flippedIv = mutateCookieBytes(encrypted, (bytes) => {
      bytes[1] = (bytes[1] ?? 0) ^ 0x01;
      return bytes;
    });
    const flippedCiphertext = mutateCookieBytes(encrypted, (bytes) => {
      const ciphertextIndex = 1 + 12 + 2;
      bytes[ciphertextIndex] = (bytes[ciphertextIndex] ?? 0) ^ 0x80;
      return bytes;
    });
    const flippedAuthTag = mutateCookieBytes(encrypted, (bytes) => {
      const tagIndex = bytes.length - 1;
      bytes[tagIndex] = (bytes[tagIndex] ?? 0) ^ 0x01;
      return bytes;
    });
    const truncated = mutateCookieBytes(encrypted, (bytes) => bytes.subarray(0, bytes.length - 4));
    const tooShort = mutateCookieBytes(encrypted, (bytes) => bytes.subarray(0, 20));
    const padded = `${encrypted}${"=".repeat((4 - (encrypted.length % 4)) % 4 || 4)}`;
    const oversized = "A".repeat(8193);

    expect(await decryptSessionToken(alteredVersion, TEST_SECRET, BASE_TIME_MS)).toBeNull();
    expect(await decryptSessionToken(flippedIv, TEST_SECRET, BASE_TIME_MS)).toBeNull();
    expect(await decryptSessionToken(flippedCiphertext, TEST_SECRET, BASE_TIME_MS)).toBeNull();
    expect(await decryptSessionToken(flippedAuthTag, TEST_SECRET, BASE_TIME_MS)).toBeNull();
    expect(await decryptSessionToken(truncated, TEST_SECRET, BASE_TIME_MS)).toBeNull();
    expect(await decryptSessionToken(tooShort, TEST_SECRET, BASE_TIME_MS)).toBeNull();
    expect(await decryptSessionToken(padded, TEST_SECRET, BASE_TIME_MS)).toBeNull();
    expect(await decryptSessionToken(oversized, TEST_SECRET, BASE_TIME_MS)).toBeNull();
    expect(await decryptSessionToken("", TEST_SECRET, BASE_TIME_MS)).toBeNull();
    expect(await decryptSessionToken("a", TEST_SECRET, BASE_TIME_MS)).toBeNull();
    expect(await decryptSessionToken("not+valid/base64url", TEST_SECRET, BASE_TIME_MS)).toBeNull();
    expect(await decryptSessionToken(encrypted, OTHER_SECRET, BASE_TIME_MS)).toBeNull();
  });

  it("blocks cross-cookie replay between session and OAuth state cookies via distinct AAD", async () => {
    const sessionCookie = await encryptSessionToken("ghu_userToken", TEST_SECRET, BASE_TIME_MS);
    const oauthStateCookie = await encryptOAuthStateCookie(
      generateOAuthState(),
      "/2025/test-post",
      TEST_SECRET,
      BASE_TIME_MS,
    );

    expect(await decryptSessionToken(oauthStateCookie, TEST_SECRET, BASE_TIME_MS)).toBeNull();
    expect(await decryptOAuthStateCookie(sessionCookie, TEST_SECRET, BASE_TIME_MS)).toBeNull();
  });

  it("enforces exact expiration boundaries for both session and OAuth state cookies", async () => {
    const sessionCookie = await encryptSessionToken("ghu_expiring", TEST_SECRET, BASE_TIME_MS);
    const sessionExpiresAt = BASE_TIME_MS + SESSION_MAX_AGE_SECONDS * 1000;

    expect(await decryptSessionToken(sessionCookie, TEST_SECRET, sessionExpiresAt - 1)).not.toBe(
      null,
    );
    expect(await decryptSessionToken(sessionCookie, TEST_SECRET, sessionExpiresAt)).toBeNull();
    expect(await decryptSessionToken(sessionCookie, TEST_SECRET, sessionExpiresAt + 1)).toBeNull();

    const stateCookie = await encryptOAuthStateCookie("state-123", "/", TEST_SECRET, BASE_TIME_MS);
    const stateExpiresAt = BASE_TIME_MS + OAUTH_STATE_MAX_AGE_SECONDS * 1000;

    expect(await decryptOAuthStateCookie(stateCookie, TEST_SECRET, stateExpiresAt - 1)).not.toBe(
      null,
    );
    expect(await decryptOAuthStateCookie(stateCookie, TEST_SECRET, stateExpiresAt)).toBeNull();
  });

  it("fails fast when SESSION_SECRET is shorter than 32 characters without leaking the secret", async () => {
    const shortSecret = "short-secret-DO-NOT-LEAK-123456";
    expect(shortSecret.length).toBe(31);

    const exactLengthSecret = "exact-32-byte-secret-0123456789a";
    expect(exactLengthSecret.length).toBe(32);

    const validSessionCookie = await encryptSessionToken(
      "ghu_valid",
      exactLengthSecret,
      BASE_TIME_MS,
    );
    expect(await decryptSessionToken(validSessionCookie, exactLengthSecret, BASE_TIME_MS)).toEqual({
      accessToken: "ghu_valid",
      issuedAt: BASE_TIME_MS,
      expiresAt: BASE_TIME_MS + SESSION_MAX_AGE_SECONDS * 1000,
    });

    const validOAuthCookie = await encryptOAuthStateCookie(
      "state-valid",
      "/",
      exactLengthSecret,
      BASE_TIME_MS,
    );

    const operations: readonly (() => Promise<unknown>)[] = [
      () => encryptSessionToken("ghu_token", "", BASE_TIME_MS),
      () => encryptSessionToken("ghu_token", shortSecret, BASE_TIME_MS),
      () => encryptOAuthStateCookie("state-1", "/", shortSecret, BASE_TIME_MS),
      () => decryptSessionToken(validSessionCookie, shortSecret, BASE_TIME_MS),
      () => decryptOAuthStateCookie(validOAuthCookie, shortSecret, BASE_TIME_MS),
    ];

    for (const operation of operations) {
      let caught: unknown;
      try {
        await operation();
      } catch (err) {
        caught = err;
      }

      expect(caught).toBeInstanceOf(Error);
      if (caught instanceof Error) {
        expect(caught.message).toBe("SESSION_SECRET must be at least 32 characters");
        expect(caught.message).not.toContain(shortSecret);
      }
    }
  });
});

describe("isSafeRelativeReturnPath", () => {
  it("accepts safe relative paths including query strings and fragments", () => {
    expect(isSafeRelativeReturnPath("/")).toBe(true);
    expect(isSafeRelativeReturnPath("/2025/slug")).toBe(true);
    expect(isSafeRelativeReturnPath("/2025/slug?x=1#comments")).toBe(true);
    expect(isSafeRelativeReturnPath(`/${"a".repeat(2047)}`)).toBe(true);
  });

  it("rejects empty, scheme-relative, absolute URLs, backslashes, control chars, and oversized paths", () => {
    const rejected = [
      "",
      "2025/slug",
      "//evil.com",
      "//evil.com/path",
      "https://evil.com",
      "http://eaimty.com/2025/slug",
      "/\\evil",
      "/2025/slug\\..\\admin",
      "/2025/slug\r\nSet-Cookie: evil=1",
      "/2025/slug\n",
      "/2025/slug\u0000",
      "/2025/slug\u007f",
      `/${"a".repeat(2048)}`,
    ];

    for (const candidate of rejected) {
      expect(
        isSafeRelativeReturnPath(candidate),
        `expected reject: ${JSON.stringify(candidate)}`,
      ).toBe(false);
    }
  });
});

describe("isConstantTimeEqual", () => {
  it("compares ASCII, differing lengths, and multi-byte UTF-8 strings accurately", () => {
    expect(isConstantTimeEqual("", "")).toBe(true);
    expect(isConstantTimeEqual("acme-token-123", "acme-token-123")).toBe(true);
    expect(isConstantTimeEqual("acme-token-123", "acme-token-124")).toBe(false);
    expect(isConstantTimeEqual("short", "short-extended")).toBe(false);
    expect(isConstantTimeEqual("short-extended", "short")).toBe(false);
    expect(isConstantTimeEqual("博客评论-🎉", "博客评论-🎉")).toBe(true);
    expect(isConstantTimeEqual("博客评论-🎉", "博客评论-🚀")).toBe(false);
    expect(isConstantTimeEqual("café", "cafe")).toBe(false);
  });
});

describe("cookie header helpers and state generator", () => {
  it("generates distinct 32-byte base64url OAuth state tokens", () => {
    const first = generateOAuthState();
    const second = generateOAuthState();

    expect(first).not.toBe(second);
    expect(decodeBase64UrlForTest(first).length).toBe(32);
    expect(decodeBase64UrlForTest(second).length).toBe(32);
  });

  it("emits hardened Set-Cookie attributes and parses values safely", () => {
    const setHeader = buildSetCookieHeader(SESSION_COOKIE_NAME, "abc_123", 3600);
    expect(setHeader).toBe(
      "comment_session=abc_123; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=3600",
    );

    const clearHeader = buildClearCookieHeader(OAUTH_STATE_COOKIE_NAME);
    expect(clearHeader).toBe(
      "comment_oauth_state=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
    );

    expect(
      readCookieValue('other=1; comment_session="quoted=value"; tail=2', SESSION_COOKIE_NAME),
    ).toBe("quoted=value");
    expect(readCookieValue("other=1; comment_session=tok_xyz", SESSION_COOKIE_NAME)).toBe(
      "tok_xyz",
    );
    expect(readCookieValue("other=1", SESSION_COOKIE_NAME)).toBeNull();
    expect(readCookieValue(undefined, SESSION_COOKIE_NAME)).toBeNull();
  });
});
