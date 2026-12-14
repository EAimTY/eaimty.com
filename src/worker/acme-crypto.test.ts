/**
 * Unit tests for pure Web Crypto ACME ECDSA P-384 cryptographic primitives (`src/worker/acme-crypto.ts`).
 *
 * # Coverage
 * - Base64url encoding (`encodeBase64Url`, `encodeUtf8Base64Url`) across empty, RFC 4648 boundary, UTF-8, and multi-chunk (>64 KiB) inputs.
 * - `importAcmeAccountKey`: valid P-384 PKCS#8 PEM import (LF and CRLF), RFC 7638 JWK thumbprint verification, non-extractable key enforcement, and strict rejection of empty, malformed, multi-block, SEC1, invalid/non-canonical base64, public-key, and P-256 PEM inputs without leaking private key material in error messages.
 * - `signAcmeJws`: Flattened JWS generation in both `jwk` and `kid` header modes, JSON and `null` (POST-as-GET) payloads, and cryptographic `ES384` verification with `crypto.subtle.verify`.
 * - `computeDns01TxtValue`: RFC 8555 §8.4 DNS-01 TXT value derivation verified against a known SHA-256 vector and independent computation.
 * - `generateP384CsrAndPrivateKeyPem`: strict ASN.1 DER parsing and cryptographic verification for single-domain, apex+wildcard, and 25-domain (>500-byte, 2-byte `0x82` DER length) CSRs, canonical DER positive integer encoding for ECDSA `(r, s)`, SPKI-to-private-key PEM key match, and rejection of empty or non-ASCII domain lists.
 */

import { describe, expect, it, vi } from "vitest";
import {
  computeDns01TxtValue,
  encodeBase64Url,
  encodeUtf8Base64Url,
  generateP384CsrAndPrivateKeyPem,
  importAcmeAccountKey,
  signAcmeJws,
} from "./acme-crypto.ts";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

type DerElement = {
  readonly tag: number;
  readonly lengthBytes: Uint8Array;
  readonly content: Uint8Array;
  readonly raw: Uint8Array;
  readonly nextOffset: number;
};

function encodeStandardBase64ForTest(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

function decodeBase64UrlForTest(encoded: string): Uint8Array {
  expect(encoded).toMatch(/^[A-Za-z0-9_-]*$/);
  expect(encoded.length % 4).not.toBe(1);
  const paddingLength = (4 - (encoded.length % 4)) % 4;
  const padded = `${encoded.replaceAll("-", "+").replaceAll("_", "/")}${"=".repeat(paddingLength)}`;
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

function formatPemBlockForTest(label: string, derBytes: Uint8Array, lineEnding = "\n"): string {
  const base64 = encodeStandardBase64ForTest(derBytes);
  const lines: string[] = [];
  for (let offset = 0; offset < base64.length; offset += 64) {
    lines.push(base64.slice(offset, offset + 64));
  }
  return `-----BEGIN ${label}-----${lineEnding}${lines.join(lineEnding)}${lineEnding}-----END ${label}-----${lineEnding}`;
}

async function generateEcKeyPairFixture(namedCurve: "P-384" | "P-256"): Promise<{
  readonly publicKey: CryptoKey;
  readonly privateKey: CryptoKey;
  readonly pkcs8Der: Uint8Array;
  readonly spkiDer: Uint8Array;
  readonly pkcs8Pem: string;
}> {
  const generated = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve }, true, [
    "sign",
    "verify",
  ]);
  if (!("publicKey" in generated) || !("privateKey" in generated)) {
    throw new Error("Expected CryptoKeyPair from ECDSA generateKey");
  }

  const [pkcs8Buffer, spkiBuffer] = await Promise.all([
    crypto.subtle.exportKey("pkcs8", generated.privateKey),
    crypto.subtle.exportKey("spki", generated.publicKey),
  ]);
  if (!(pkcs8Buffer instanceof ArrayBuffer) || !(spkiBuffer instanceof ArrayBuffer)) {
    throw new Error("Expected ArrayBuffer from pkcs8/spki exportKey");
  }

  const pkcs8Der = new Uint8Array(pkcs8Buffer);
  const spkiDer = new Uint8Array(spkiBuffer);

  return {
    publicKey: generated.publicKey,
    privateKey: generated.privateKey,
    pkcs8Der,
    spkiDer,
    pkcs8Pem: formatPemBlockForTest("PRIVATE KEY", pkcs8Der),
  };
}

function readDerElement(bytes: Uint8Array, offset: number): DerElement {
  if (offset >= bytes.length) {
    throw new Error(`DER read past end of buffer at offset ${offset}`);
  }
  const tag = bytes[offset];
  const lengthByte = bytes[offset + 1];
  if (tag === undefined || lengthByte === undefined) {
    throw new Error(`Truncated DER TLV header at offset ${offset}`);
  }

  let length: number;
  let headerLength: number;
  if ((lengthByte & 0x80) === 0) {
    length = lengthByte;
    headerLength = 2;
  } else {
    const octetCount = lengthByte & 0x7f;
    if (octetCount === 0 || octetCount > 4) {
      throw new Error(`Invalid DER length octet count ${octetCount} at offset ${offset}`);
    }
    const firstLengthOctet = bytes[offset + 2];
    if (firstLengthOctet === undefined || firstLengthOctet === 0x00) {
      throw new Error(`Non-minimal DER long-form length at offset ${offset}`);
    }
    length = 0;
    for (let index = 0; index < octetCount; index += 1) {
      const octet = bytes[offset + 2 + index];
      if (octet === undefined) {
        throw new Error(`Truncated DER length octets at offset ${offset}`);
      }
      length = length * 256 + octet;
    }
    if (length < 0x80) {
      throw new Error(`Non-minimal DER length ${length} encoded in long form at offset ${offset}`);
    }
    headerLength = 2 + octetCount;
  }

  const contentStart = offset + headerLength;
  const contentEnd = contentStart + length;
  if (contentEnd > bytes.length) {
    throw new Error(`DER element at offset ${offset} exceeds buffer bounds`);
  }

  return {
    tag,
    lengthBytes: bytes.subarray(offset + 1, contentStart),
    content: bytes.subarray(contentStart, contentEnd),
    raw: bytes.subarray(offset, contentEnd),
    nextOffset: contentEnd,
  };
}

function readDerChildren(containerBytes: Uint8Array): readonly DerElement[] {
  const children: DerElement[] = [];
  let offset = 0;
  while (offset < containerBytes.length) {
    const element = readDerElement(containerBytes, offset);
    children.push(element);
    offset = element.nextOffset;
  }
  return children;
}

function decodeDerOid(oidBytes: Uint8Array): string {
  const firstByte = oidBytes[0];
  if (firstByte === undefined) {
    throw new Error("DER OID must not be empty");
  }

  const firstArc = firstByte < 40 ? 0 : firstByte < 80 ? 1 : 2;
  const secondArc = firstByte - firstArc * 40;
  const arcs: number[] = [firstArc, secondArc];

  let index = 1;
  while (index < oidBytes.length) {
    const startByte = oidBytes[index];
    if (startByte === undefined || startByte === 0x80) {
      throw new Error("Non-minimal DER OID subidentifier");
    }

    let arcValue = 0;
    while (true) {
      const currentByte = oidBytes[index];
      if (currentByte === undefined) {
        throw new Error("Truncated DER OID subidentifier");
      }
      arcValue = arcValue * 128 + (currentByte & 0x7f);
      index += 1;
      if ((currentByte & 0x80) === 0) {
        break;
      }
    }
    arcs.push(arcValue);
  }

  return arcs.join(".");
}

function decodeDerPositiveIntegerToFixedWidth(
  integerBytes: Uint8Array,
  fixedWidth: number,
): { readonly bytes: Uint8Array; readonly hasSignPaddingZero: boolean } {
  const firstByte = integerBytes[0];
  if (firstByte === undefined) {
    throw new Error("DER INTEGER must not be empty");
  }
  if ((firstByte & 0x80) !== 0) {
    throw new Error("DER positive INTEGER must not have sign bit set");
  }

  let hasSignPaddingZero = false;
  let unsignedBytes = integerBytes;
  if (integerBytes.length > 1 && firstByte === 0x00) {
    const secondByte = integerBytes[1];
    if (secondByte === undefined || (secondByte & 0x80) === 0) {
      throw new Error("DER INTEGER has redundant leading zero byte");
    }
    hasSignPaddingZero = true;
    unsignedBytes = integerBytes.subarray(1);
  }

  if (unsignedBytes.length > fixedWidth) {
    throw new Error(`DER INTEGER exceeds fixed width ${fixedWidth}`);
  }

  const fixed = new Uint8Array(fixedWidth);
  fixed.set(unsignedBytes, fixedWidth - unsignedBytes.length);
  return { bytes: fixed, hasSignPaddingZero };
}

type FlattenedJws = {
  readonly protected: string;
  readonly payload: string;
  readonly signature: string;
};

function isFlattenedJws(value: unknown): value is FlattenedJws {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  return (
    "protected" in value &&
    "payload" in value &&
    "signature" in value &&
    typeof value.protected === "string" &&
    typeof value.payload === "string" &&
    typeof value.signature === "string"
  );
}

async function assertValidP384CsrBundle(
  bundle: { readonly csrDerBase64Url: string; readonly privateKeyPem: string },
  expectedDomains: readonly string[],
): Promise<{
  readonly csrDer: Uint8Array;
  readonly rootLengthBytes: Uint8Array;
  readonly hasSignPaddedInteger: boolean;
  readonly hasUnpaddedInteger: boolean;
}> {
  const csrDer = decodeBase64UrlForTest(bundle.csrDerBase64Url);
  const root = readDerElement(csrDer, 0);
  expect(root.tag).toBe(0x30);
  expect(root.nextOffset).toBe(csrDer.length);

  const rootChildren = readDerChildren(root.content);
  expect(rootChildren.length).toBe(3);

  const [certificationRequestInfo, signatureAlgorithm, signatureBitString] = rootChildren;
  if (!certificationRequestInfo || !signatureAlgorithm || !signatureBitString) {
    throw new Error("Expected 3 top-level CertificationRequest elements");
  }

  // CertificationRequestInfo
  expect(certificationRequestInfo.tag).toBe(0x30);
  const certificationRequestInfoChildren = readDerChildren(certificationRequestInfo.content);
  expect(certificationRequestInfoChildren.length).toBe(4);

  const [version, subject, subjectPublicKeyInfo, attributes] = certificationRequestInfoChildren;
  if (!version || !subject || !subjectPublicKeyInfo || !attributes) {
    throw new Error("Expected 4 CertificationRequestInfo elements");
  }

  // version INTEGER 0
  expect(version.tag).toBe(0x02);
  expect(Array.from(version.content)).toEqual([0x00]);

  // subject empty SEQUENCE
  expect(subject.tag).toBe(0x30);
  expect(subject.content.length).toBe(0);

  // subjectPKInfo imports cleanly as ECDSA P-384 SPKI public key
  expect(subjectPublicKeyInfo.tag).toBe(0x30);
  const spkiPublicKey = await crypto.subtle.importKey(
    "spki",
    subjectPublicKeyInfo.raw,
    { name: "ECDSA", namedCurve: "P-384" },
    true,
    ["verify"],
  );

  // attributes [0] IMPLICIT { SEQUENCE { OID 1.2.840.113549.1.9.14, SET { SEQUENCE { SEQUENCE { OID 2.5.29.17, OCTET STRING { SEQUENCE OF [2] IA5String } } } } } }
  expect(attributes.tag).toBe(0xa0);
  const attributeEntries = readDerChildren(attributes.content);
  expect(attributeEntries.length).toBe(1);

  const extensionRequestAttribute = attributeEntries[0];
  if (!extensionRequestAttribute) {
    throw new Error("Expected extensionRequest attribute");
  }
  expect(extensionRequestAttribute.tag).toBe(0x30);

  const attributeFields = readDerChildren(extensionRequestAttribute.content);
  expect(attributeFields.length).toBe(2);
  const [attributeOid, attributeValuesSet] = attributeFields;
  if (!attributeOid || !attributeValuesSet) {
    throw new Error("Expected OID and SET in extensionRequest attribute");
  }
  expect(attributeOid.tag).toBe(0x06);
  expect(decodeDerOid(attributeOid.content)).toBe("1.2.840.113549.1.9.14");

  expect(attributeValuesSet.tag).toBe(0x31);
  const setChildren = readDerChildren(attributeValuesSet.content);
  expect(setChildren.length).toBe(1);
  const extensionsSequence = setChildren[0];
  if (!extensionsSequence) {
    throw new Error("Expected Extensions SEQUENCE inside extensionRequest SET");
  }
  expect(extensionsSequence.tag).toBe(0x30);

  const extensionList = readDerChildren(extensionsSequence.content);
  expect(extensionList.length).toBe(1);
  const subjectAltNameExtension = extensionList[0];
  if (!subjectAltNameExtension) {
    throw new Error("Expected SubjectAltName Extension SEQUENCE");
  }
  expect(subjectAltNameExtension.tag).toBe(0x30);

  const subjectAltNameExtensionFields = readDerChildren(subjectAltNameExtension.content);
  expect(subjectAltNameExtensionFields.length).toBe(2);
  const [subjectAltNameOid, subjectAltNameOctetString] = subjectAltNameExtensionFields;
  if (!subjectAltNameOid || !subjectAltNameOctetString) {
    throw new Error("Expected OID and OCTET STRING in SubjectAltName extension");
  }
  expect(subjectAltNameOid.tag).toBe(0x06);
  expect(decodeDerOid(subjectAltNameOid.content)).toBe("2.5.29.17");
  expect(subjectAltNameOctetString.tag).toBe(0x04);

  const generalNames = readDerElement(subjectAltNameOctetString.content, 0);
  expect(generalNames.tag).toBe(0x30);
  expect(generalNames.nextOffset).toBe(subjectAltNameOctetString.content.length);

  const generalNameEntries = readDerChildren(generalNames.content);
  const decodedDomains = generalNameEntries.map((entry) => {
    expect(entry.tag).toBe(0x82);
    return textDecoder.decode(entry.content);
  });
  expect(decodedDomains).toEqual([...expectedDomains]);

  // signatureAlgorithm SEQUENCE { OID 1.2.840.10045.4.3.3 } with NO NULL parameter (RFC 5758 §3.2)
  expect(signatureAlgorithm.tag).toBe(0x30);
  const algorithmChildren = readDerChildren(signatureAlgorithm.content);
  expect(algorithmChildren.length).toBe(1);
  const algorithmOid = algorithmChildren[0];
  if (!algorithmOid) {
    throw new Error("Expected signatureAlgorithm OID");
  }
  expect(algorithmOid.tag).toBe(0x06);
  expect(decodeDerOid(algorithmOid.content)).toBe("1.2.840.10045.4.3.3");

  // signature BIT STRING (0x00 unused bits) wrapping DER SEQUENCE { INTEGER r, INTEGER s }
  expect(signatureBitString.tag).toBe(0x03);
  expect(signatureBitString.content[0]).toBe(0x00);

  const ecdsaSignatureDer = signatureBitString.content.subarray(1);
  const ecdsaSignatureSequence = readDerElement(ecdsaSignatureDer, 0);
  expect(ecdsaSignatureSequence.tag).toBe(0x30);
  expect(ecdsaSignatureSequence.nextOffset).toBe(ecdsaSignatureDer.length);

  const ecdsaSignatureComponents = readDerChildren(ecdsaSignatureSequence.content);
  expect(ecdsaSignatureComponents.length).toBe(2);
  const [rElement, sElement] = ecdsaSignatureComponents;
  if (!rElement || !sElement) {
    throw new Error("Expected r and s INTEGER elements in Ecdsa-Sig-Value");
  }
  expect(rElement.tag).toBe(0x02);
  expect(sElement.tag).toBe(0x02);

  const rDecoded = decodeDerPositiveIntegerToFixedWidth(rElement.content, 48);
  const sDecoded = decodeDerPositiveIntegerToFixedWidth(sElement.content, 48);

  const p1363Signature = new Uint8Array(96);
  p1363Signature.set(rDecoded.bytes, 0);
  p1363Signature.set(sDecoded.bytes, 48);

  const isSignatureValid = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-384" },
    spkiPublicKey,
    p1363Signature,
    certificationRequestInfo.raw,
  );
  expect(isSignatureValid).toBe(true);

  // Private key PEM formatting and key match with CSR SPKI public key
  expect(bundle.privateKeyPem.startsWith("-----BEGIN PRIVATE KEY-----\n")).toBe(true);
  expect(bundle.privateKeyPem.endsWith("\n-----END PRIVATE KEY-----\n")).toBe(true);
  const pemBodyLines = bundle.privateKeyPem.trim().split("\n").slice(1, -1);
  expect(pemBodyLines.length).toBeGreaterThan(0);
  for (const line of pemBodyLines) {
    expect(line.length).toBeLessThanOrEqual(64);
  }

  const reimportedPrivateKey = await importAcmeAccountKey(bundle.privateKeyPem);
  const exportedSpkiJwk = await crypto.subtle.exportKey("jwk", spkiPublicKey);
  if (exportedSpkiJwk instanceof ArrayBuffer) {
    throw new Error("Expected JWK export from SPKI public key");
  }
  expect(reimportedPrivateKey.publicJwk).toEqual({
    crv: exportedSpkiJwk.crv,
    kty: exportedSpkiJwk.kty,
    x: exportedSpkiJwk.x,
    y: exportedSpkiJwk.y,
  });

  return {
    csrDer,
    rootLengthBytes: root.lengthBytes,
    hasSignPaddedInteger: rDecoded.hasSignPaddingZero || sDecoded.hasSignPaddingZero,
    hasUnpaddedInteger: !rDecoded.hasSignPaddingZero || !sDecoded.hasSignPaddingZero,
  };
}

describe("encodeBase64Url and encodeUtf8Base64Url", () => {
  it("encodes empty, RFC 4648 base64url boundary bytes, UTF-8 text, and large multi-chunk buffers without padding", () => {
    expect(encodeBase64Url(new Uint8Array(0))).toBe("");
    // 0xfb 0xff 0xfe -> standard base64 "+//+" -> base64url "-__-"
    expect(encodeBase64Url(new Uint8Array([0xfb, 0xff, 0xfe]))).toBe("-__-");
    // 1 and 2 byte inputs verify unpadded output
    expect(encodeBase64Url(new Uint8Array([0x66]))).toBe("Zg");
    expect(encodeBase64Url(new Uint8Array([0x66, 0x6f]))).toBe("Zm8");
    expect(encodeUtf8Base64Url('{"alg":"ES384"}')).toBe("eyJhbGciOiJFUzM4NCJ9");
    expect(encodeUtf8Base64Url("café")).toBe("Y2Fmw6k");

    // > 64 KiB exercises chunked conversion across multiple 0x8000-byte chunks
    const largeBytes = new Uint8Array(70_000);
    for (let index = 0; index < largeBytes.length; index += 1) {
      largeBytes[index] = (index * 31) & 0xff;
    }
    const largeEncoded = encodeBase64Url(largeBytes);
    expect(largeEncoded).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(decodeBase64UrlForTest(largeEncoded)).toEqual(largeBytes);
  });
});

describe("importAcmeAccountKey", () => {
  it("imports a valid ECDSA P-384 PKCS#8 PEM and computes the canonical RFC 7638 SHA-256 thumbprint", async () => {
    const fixture = await generateEcKeyPairFixture("P-384");
    const imported = await importAcmeAccountKey(fixture.pkcs8Pem);

    expect(imported.publicJwk.kty).toBe("EC");
    expect(imported.publicJwk.crv).toBe("P-384");
    expect(imported.publicJwk.x.length).toBe(64);
    expect(imported.publicJwk.y.length).toBe(64);
    expect(decodeBase64UrlForTest(imported.publicJwk.x).length).toBe(48);
    expect(decodeBase64UrlForTest(imported.publicJwk.y).length).toBe(48);
    expect(imported.privateKey.extractable).toBe(false);
    expect(imported.privateKey.usages).toEqual(["sign"]);

    const expectedPublicJwk = await crypto.subtle.exportKey("jwk", fixture.publicKey);
    if (expectedPublicJwk instanceof ArrayBuffer) {
      throw new Error("Expected JWK export from public key");
    }
    expect(imported.publicJwk).toEqual({
      crv: "P-384",
      kty: "EC",
      x: expectedPublicJwk.x,
      y: expectedPublicJwk.y,
    });

    // Independent RFC 7638 §3.2 thumbprint calculation: lexicographical order crv, kty, x, y
    const canonicalJson = `{"crv":"P-384","kty":"EC","x":"${imported.publicJwk.x}","y":"${imported.publicJwk.y}"}`;
    const expectedDigest = await crypto.subtle.digest("SHA-256", textEncoder.encode(canonicalJson));
    const expectedThumbprint = encodeBase64Url(new Uint8Array(expectedDigest));
    expect(imported.thumbprint).toBe(expectedThumbprint);
    expect(decodeBase64UrlForTest(imported.thumbprint).length).toBe(32);

    // CRLF line endings with surrounding whitespace import deterministically to the same JWK and thumbprint
    const crlfPem = `\r\n  ${formatPemBlockForTest("PRIVATE KEY", fixture.pkcs8Der, "\r\n")}  \r\n`;
    const reimported = await importAcmeAccountKey(crlfPem);
    expect(reimported.publicJwk).toEqual(imported.publicJwk);
    expect(reimported.thumbprint).toBe(imported.thumbprint);
  });

  it("rejects malformed, SEC1, multi-block, invalid base64, public-key, and P-256 PEM inputs without leaking key material", async () => {
    const p384Fixture = await generateEcKeyPairFixture("P-384");
    const p256Fixture = await generateEcKeyPairFixture("P-256");

    const p384BodyMarker = encodeStandardBase64ForTest(p384Fixture.pkcs8Der).slice(12, 44);
    const p256BodyMarker = encodeStandardBase64ForTest(p256Fixture.pkcs8Der).slice(12, 44);

    const invalidCases: readonly {
      readonly label: string;
      readonly input: string;
      readonly sensitiveSnippet: string;
    }[] = [
      { label: "empty string", input: "", sensitiveSnippet: "" },
      { label: "whitespace only", input: "   \r\n\t  ", sensitiveSnippet: "" },
      {
        label: "missing header",
        input: `${encodeStandardBase64ForTest(p384Fixture.pkcs8Der)}\n-----END PRIVATE KEY-----\n`,
        sensitiveSnippet: p384BodyMarker,
      },
      {
        label: "missing footer",
        input: `-----BEGIN PRIVATE KEY-----\n${encodeStandardBase64ForTest(p384Fixture.pkcs8Der)}\n`,
        sensitiveSnippet: p384BodyMarker,
      },
      {
        label: "leading non-whitespace text",
        input: `prefix\n${p384Fixture.pkcs8Pem}`,
        sensitiveSnippet: p384BodyMarker,
      },
      {
        label: "trailing non-whitespace text",
        input: `${p384Fixture.pkcs8Pem}trailing-garbage\n`,
        sensitiveSnippet: p384BodyMarker,
      },
      {
        label: "extra text on header line",
        input: p384Fixture.pkcs8Pem.replace(
          "-----BEGIN PRIVATE KEY-----",
          "-----BEGIN PRIVATE KEY----- extra",
        ),
        sensitiveSnippet: p384BodyMarker,
      },
      {
        label: "multiple PEM blocks",
        input: `${p384Fixture.pkcs8Pem}${p384Fixture.pkcs8Pem}`,
        sensitiveSnippet: p384BodyMarker,
      },
      {
        label: "empty PEM body",
        input: "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n",
        sensitiveSnippet: "",
      },
      {
        label: "blank line inside PEM body",
        input: `-----BEGIN PRIVATE KEY-----\n${encodeStandardBase64ForTest(p384Fixture.pkcs8Der)}\n\n-----END PRIVATE KEY-----\n`,
        sensitiveSnippet: p384BodyMarker,
      },
      {
        label: "SEC1 EC PRIVATE KEY header",
        input: formatPemBlockForTest("EC PRIVATE KEY", p384Fixture.pkcs8Der),
        sensitiveSnippet: p384BodyMarker,
      },
      {
        label: "invalid base64 characters",
        input: "-----BEGIN PRIVATE KEY-----\nnot!valid@base64#data\n-----END PRIVATE KEY-----\n",
        sensitiveSnippet: "not!valid@base64#data",
      },
      {
        label: "base64 with mid-body padding",
        input: "-----BEGIN PRIVATE KEY-----\nAA==AAAA\n-----END PRIVATE KEY-----\n",
        sensitiveSnippet: "AA==AAAA",
      },
      {
        label: "non-canonical base64 trailing padding bits",
        input: "-----BEGIN PRIVATE KEY-----\nAB==\n-----END PRIVATE KEY-----\n",
        sensitiveSnippet: "AB==",
      },
      {
        label: "valid base64 of invalid DER bytes",
        input: "-----BEGIN PRIVATE KEY-----\nAQIDBA==\n-----END PRIVATE KEY-----\n",
        sensitiveSnippet: "AQIDBA==",
      },
      {
        label: "SPKI public key wrapped in PRIVATE KEY header",
        input: formatPemBlockForTest("PRIVATE KEY", p384Fixture.spkiDer),
        sensitiveSnippet: encodeStandardBase64ForTest(p384Fixture.spkiDer).slice(12, 44),
      },
      {
        label: "valid ECDSA P-256 PKCS#8 PEM",
        input: p256Fixture.pkcs8Pem,
        sensitiveSnippet: p256BodyMarker,
      },
    ];

    for (const testCase of invalidCases) {
      let caught: unknown;
      try {
        await importAcmeAccountKey(testCase.input);
      } catch (err) {
        caught = err;
      }

      expect(caught, `expected rejection for ${testCase.label}`).toBeInstanceOf(Error);
      if (caught instanceof Error && testCase.sensitiveSnippet.length > 0) {
        expect(caught.message, `error message leaked key data for ${testCase.label}`).not.toContain(
          testCase.sensitiveSnippet,
        );
      }
    }
  });
});

describe("signAcmeJws", () => {
  it("signs RFC 8555 Flattened JWS in jwk and kid modes for JSON and POST-as-GET null payloads and passes ES384 verification", async () => {
    const fixture = await generateEcKeyPairFixture("P-384");
    const accountKey = await importAcmeAccountKey(fixture.pkcs8Pem);

    const cases: readonly {
      readonly label: string;
      readonly target:
        | { readonly kind: "jwk"; readonly jwk: typeof accountKey.publicJwk }
        | { readonly kind: "kid"; readonly kid: string };
      readonly nonce: string;
      readonly url: string;
      readonly payload: string | null;
    }[] = [
      {
        label: "jwk target with JSON payload",
        target: { kind: "jwk", jwk: accountKey.publicJwk },
        nonce: "nonce-new-account-001",
        url: "https://acme-v02.api.letsencrypt.org/acme/new-acct",
        payload: JSON.stringify({ termsOfServiceAgreed: true, contact: ["mailto:ops@eaimty.com"] }),
      },
      {
        label: "kid target with JSON payload",
        target: { kind: "kid", kid: "https://acme-v02.api.letsencrypt.org/acme/acct/42" },
        nonce: "nonce-new-order-002",
        url: "https://acme-v02.api.letsencrypt.org/acme/new-order",
        payload: JSON.stringify({
          identifiers: [
            { type: "dns", value: "eaimty.com" },
            { type: "dns", value: "*.eaimty.com" },
          ],
        }),
      },
      {
        label: "kid target with POST-as-GET null payload",
        target: { kind: "kid", kid: "https://acme-v02.api.letsencrypt.org/acme/acct/42" },
        nonce: "nonce-post-as-get-003",
        url: "https://acme-v02.api.letsencrypt.org/acme/order/42/99",
        payload: null,
      },
      {
        label: "jwk target with POST-as-GET null payload",
        target: { kind: "jwk", jwk: accountKey.publicJwk },
        nonce: "nonce-jwk-null-004",
        url: "https://acme-v02.api.letsencrypt.org/acme/acct/42",
        payload: null,
      },
    ];

    for (const testCase of cases) {
      const signedJson = await signAcmeJws({
        accountKey,
        target: testCase.target,
        nonce: testCase.nonce,
        url: testCase.url,
        payload: testCase.payload,
      });

      const parsed: unknown = JSON.parse(signedJson);
      if (!isFlattenedJws(parsed)) {
        throw new Error(`Expected Flattened JWS JSON object for ${testCase.label}`);
      }
      expect(Object.keys(parsed).sort()).toEqual(["payload", "protected", "signature"]);

      const protectedEncoded = parsed.protected;
      const payloadEncoded = parsed.payload;
      const signatureEncoded = parsed.signature;

      const protectedHeader: unknown = JSON.parse(
        textDecoder.decode(decodeBase64UrlForTest(protectedEncoded)),
      );
      if (testCase.target.kind === "jwk") {
        expect(protectedHeader).toEqual({
          alg: "ES384",
          nonce: testCase.nonce,
          url: testCase.url,
          jwk: accountKey.publicJwk,
        });
      } else {
        expect(protectedHeader).toEqual({
          alg: "ES384",
          nonce: testCase.nonce,
          url: testCase.url,
          kid: testCase.target.kid,
        });
      }

      if (testCase.payload === null) {
        expect(payloadEncoded).toBe("");
      } else {
        expect(textDecoder.decode(decodeBase64UrlForTest(payloadEncoded))).toBe(testCase.payload);
      }

      const signatureBytes = decodeBase64UrlForTest(signatureEncoded);
      expect(signatureBytes.length).toBe(96);

      const signingInput = textEncoder.encode(`${protectedEncoded}.${payloadEncoded}`);
      const isValid = await crypto.subtle.verify(
        { name: "ECDSA", hash: "SHA-384" },
        fixture.publicKey,
        signatureBytes,
        signingInput,
      );
      expect(isValid, `signature failed verification for ${testCase.label}`).toBe(true);

      const tamperedInput = textEncoder.encode(`${protectedEncoded}.${payloadEncoded}x`);
      const isTamperedValid = await crypto.subtle.verify(
        { name: "ECDSA", hash: "SHA-384" },
        fixture.publicKey,
        signatureBytes,
        tamperedInput,
      );
      expect(isTamperedValid).toBe(false);
    }
  });
});

describe("computeDns01TxtValue", () => {
  it("computes base64url(SHA-256(token + '.' + thumbprint)) matching RFC 8555 §8.4", async () => {
    const token = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";
    const thumbprint = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";

    const txtValue = await computeDns01TxtValue(token, thumbprint);

    const expectedDigest = await crypto.subtle.digest(
      "SHA-256",
      textEncoder.encode(`${token}.${thumbprint}`),
    );
    expect(txtValue).toBe(encodeBase64Url(new Uint8Array(expectedDigest)));
    expect(txtValue).toBe("ZTRx1Ckl1-tM05o5zaizTTA0yUy5AGereMgSNWC6Ll8");
    expect(decodeBase64UrlForTest(txtValue).length).toBe(32);

    expect(await computeDns01TxtValue("a", "b")).toBe(
      "LnM23I66h-9HLfVow1SCq_JXXcPl6sDFxiuP-urCyTQ",
    );
  });
});

describe("generateP384CsrAndPrivateKeyPem", () => {
  it("rejects empty domain lists and empty or non-ASCII domain entries", async () => {
    await expect(generateP384CsrAndPrivateKeyPem([])).rejects.toThrow(
      "CSR generation requires at least one domain name",
    );
    await expect(generateP384CsrAndPrivateKeyPem([""])).rejects.toThrow(
      "CSR domain name must not be empty",
    );
    await expect(generateP384CsrAndPrivateKeyPem(["eaimty.com", "bad domain.com"])).rejects.toThrow(
      "CSR domain name must contain only printable ASCII characters",
    );
    await expect(generateP384CsrAndPrivateKeyPem(["café.eaimty.com"])).rejects.toThrow(
      "CSR domain name must contain only printable ASCII characters",
    );
  });

  it("generates a valid DER CSR and matching PKCS#8 private key PEM for a single domain", async () => {
    const domains = ["eaimty.com"];
    const bundle = await generateP384CsrAndPrivateKeyPem(domains);
    await assertValidP384CsrBundle(bundle, domains);
  });

  it("generates a valid DER CSR preserving exact SAN order for apex and wildcard domains", async () => {
    const domains = ["eaimty.com", "*.eaimty.com"];
    const bundle = await generateP384CsrAndPrivateKeyPem(domains);
    await assertValidP384CsrBundle(bundle, domains);
  });

  it("handles large SAN lists (>500 bytes) with canonical 2-byte 0x82 DER lengths", async () => {
    const domains = Array.from(
      { length: 25 },
      (_, index) => `subdomain-${String(index + 1).padStart(2, "0")}.eaimty.com`,
    );
    const bundle = await generateP384CsrAndPrivateKeyPem(domains);
    const result = await assertValidP384CsrBundle(bundle, domains);

    expect(result.csrDer.length).toBeGreaterThan(500);
    expect(result.rootLengthBytes.length).toBe(3);
    expect(result.rootLengthBytes[0]).toBe(0x82);
  });

  it("produces canonical DER positive integers for both MSB-high (0x00-padded) and MSB-low ECDSA signature components", async () => {
    let hasObservedPadded = false;
    let hasObservedUnpadded = false;

    for (let attempt = 0; attempt < 20; attempt += 1) {
      const bundle = await generateP384CsrAndPrivateKeyPem(["eaimty.com"]);
      const result = await assertValidP384CsrBundle(bundle, ["eaimty.com"]);
      hasObservedPadded = hasObservedPadded || result.hasSignPaddedInteger;
      hasObservedUnpadded = hasObservedUnpadded || result.hasUnpaddedInteger;
      if (hasObservedPadded && hasObservedUnpadded) {
        break;
      }
    }

    expect(hasObservedPadded).toBe(true);
    expect(hasObservedUnpadded).toBe(true);
  });

  it("deterministically strips leading zeros and sign-pads MSB >= 0x80 when DER-encoding ECDSA (r, s) integers", async () => {
    const craftedSignature = new Uint8Array(96);
    // r: 0x00, 0x00, 0x7f, 0x01..0x2b -> stripped to 46 bytes starting with 0x7f (no sign pad)
    craftedSignature[0] = 0x00;
    craftedSignature[1] = 0x00;
    craftedSignature[2] = 0x7f;
    for (let index = 3; index < 48; index += 1) {
      craftedSignature[index] = index - 2;
    }
    // s: 0x00, 0x80, 0x10..0x3d -> stripped to 47 bytes starting with 0x80, then 0x00-prefixed to 48 bytes
    craftedSignature[48] = 0x00;
    craftedSignature[49] = 0x80;
    for (let index = 50; index < 96; index += 1) {
      craftedSignature[index] = index - 34;
    }

    const expectedRContent = craftedSignature.subarray(2, 48);
    const expectedSContent = craftedSignature.subarray(48, 96);
    const expectedEcdsaSignatureDer = new Uint8Array([
      0x30,
      2 + expectedRContent.length + 2 + expectedSContent.length,
      0x02,
      expectedRContent.length,
      ...expectedRContent,
      0x02,
      expectedSContent.length,
      ...expectedSContent,
    ]);

    const signSpy = vi
      .spyOn(crypto.subtle, "sign")
      .mockResolvedValue(craftedSignature.buffer.slice(0));

    let bundle: { readonly csrDerBase64Url: string; readonly privateKeyPem: string };
    try {
      bundle = await generateP384CsrAndPrivateKeyPem(["eaimty.com"]);
      expect(signSpy).toHaveBeenCalledTimes(1);
    } finally {
      signSpy.mockRestore();
    }

    const csrDer = decodeBase64UrlForTest(bundle.csrDerBase64Url);
    const root = readDerElement(csrDer, 0);
    expect(root.tag).toBe(0x30);
    expect(root.nextOffset).toBe(csrDer.length);

    const rootChildren = readDerChildren(root.content);
    const signatureBitString = rootChildren[2];
    if (!signatureBitString) {
      throw new Error("Expected signature BIT STRING element");
    }
    expect(signatureBitString.tag).toBe(0x03);
    expect(signatureBitString.content[0]).toBe(0x00);

    const ecdsaSignatureDer = signatureBitString.content.subarray(1);
    expect(ecdsaSignatureDer).toEqual(expectedEcdsaSignatureDer);

    const ecdsaSignatureSequence = readDerElement(ecdsaSignatureDer, 0);
    const [rElement, sElement] = readDerChildren(ecdsaSignatureSequence.content);
    if (!rElement || !sElement) {
      throw new Error("Expected r and s INTEGER elements in Ecdsa-Sig-Value");
    }

    expect(rElement.tag).toBe(0x02);
    expect(rElement.content.length).toBe(46);
    expect(rElement.content[0]).toBe(0x7f);
    expect(decodeDerPositiveIntegerToFixedWidth(rElement.content, 48)).toEqual({
      bytes: craftedSignature.subarray(0, 48),
      hasSignPaddingZero: false,
    });

    expect(sElement.tag).toBe(0x02);
    expect(sElement.content.length).toBe(48);
    expect(sElement.content[0]).toBe(0x00);
    expect(sElement.content[1]).toBe(0x80);
    expect(decodeDerPositiveIntegerToFixedWidth(sElement.content, 48)).toEqual({
      bytes: craftedSignature.subarray(48, 96),
      hasSignPaddingZero: true,
    });
  });
});
