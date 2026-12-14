/**
 * Pure Web Crypto (`crypto.subtle`) cryptographic primitives for ACME (RFC 8555) using ECDSA P-384 (`ES384` / `ecdsa-with-SHA384`): PKCS#8 account key import with RFC 7638 JWK thumbprints, Flattened JWS signing, DNS-01 TXT value derivation, and RFC 2986 PKCS#10 DER CSR plus PKCS#8 private key PEM generation.
 *
 * # Cryptographic & Wire Format Invariants
 * - Only ECDSA on NIST P-384 (`namedCurve: "P-384"`) with SHA-384 (`alg: "ES384"`, signature algorithm OID `1.2.840.10045.4.3.3`) is supported.
 * - Base64url helpers (`encodeBase64Url`, `encodeUtf8Base64Url`) emit unpadded RFC 4648 §5 strings using chunked byte-to-binary conversion safe for arbitrarily large `Uint8Array` buffers.
 * - `importAcmeAccountKey` strictly accepts a single PKCS#8 PEM block (`-----BEGIN PRIVATE KEY-----` ... `-----END PRIVATE KEY-----`), rejecting SEC1 `BEGIN EC PRIVATE KEY`, multiple blocks, leading/trailing non-whitespace text, blank body lines, or non-canonical standard base64, validates that the imported key is ECDSA P-384 with 48-byte (64-character base64url) `x` and `y` coordinates, and returns a non-extractable signing `CryptoKey`.
 * - RFC 7638 JWK thumbprints digest the canonical whitespace-free JSON `{"crv":"P-384","kty":"EC","x":"...","y":"..."}` with SHA-256 and encode the 32-byte digest as unpadded base64url.
 * - `signAcmeJws` emits RFC 8555 §6.2-6.3 Flattened JWS JSON (`{ protected, payload, signature }`): `payload: null` encodes POST-as-GET (`payload: ""`), non-null `payload` is UTF-8 base64url-encoded, and the raw 96-byte IEEE P1363 `(r || s)` signature from `crypto.subtle.sign` is length-verified before base64url encoding.
 * - `computeDns01TxtValue` derives the RFC 8555 §8.4 DNS-01 TXT record value as `base64url(SHA-256("${token}.${jwkThumbprint}"))`.
 * - `generateP384CsrAndPrivateKeyPem` builds an RFC 2986 PKCS#10 DER `CertificationRequest` with `version = 0`, empty `subject` (`SEQUENCE {}`), raw Web Crypto SPKI DER `subjectPKInfo`, a single `[0] IMPLICIT` (`0xA0`) `extensionRequest` attribute (OID `1.2.840.113549.1.9.14`) containing one `subjectAltName` extension (OID `2.5.29.17`) of `[2] IMPLICIT IA5String` (`0x82`) `dNSName` entries in caller order, `signatureAlgorithm` `SEQUENCE { OID 1.2.840.10045.4.3.3 }` with parameters omitted per RFC 5758 §3.2, and a `BIT STRING` (`0x00` unused bits) wrapping canonical DER `SEQUENCE { INTEGER r, INTEGER s }`. Single-element `SET` and `[0] IMPLICIT SET OF Attribute` structures trivially satisfy DER element-sorting rules. The generated private key is formatted as standard 64-column PKCS#8 PEM.
 *
 * # Trust Boundary
 * - `importAcmeAccountKey` treats `pkcs8Pem` as untrusted external secret material: it validates PEM framing, canonical base64, Web Crypto P-384 PKCS#8 import, and exported public JWK coordinates once, throwing fixed `Error` messages that never include raw PEM, DER, or JWK material.
 * - `generateP384CsrAndPrivateKeyPem` validates that `domains` is non-empty and that every domain contains only printable ASCII (`0x21`-`0x7e`) valid for ASN.1 `IA5String`.
 * - Internal signing and challenge helpers (`signAcmeJws`, `computeDns01TxtValue`) trust first-party types (`AcmeAccountKey`, `EcP384PublicJwk`, `AcmeJwsSignParams`) without redundant schema re-validation.
 */

const PKCS8_PEM_HEADER = "-----BEGIN PRIVATE KEY-----";
const PKCS8_PEM_FOOTER = "-----END PRIVATE KEY-----";
const PEM_LINE_WIDTH = 64;
const BASE64_CHUNK_SIZE = 0x8000;

const ECDSA_P384_COORDINATE_BYTE_LENGTH = 48;
const ECDSA_P384_COORDINATE_BASE64URL_LENGTH = 64;
const ECDSA_P384_RAW_SIGNATURE_BYTE_LENGTH = ECDSA_P384_COORDINATE_BYTE_LENGTH * 2;

const BASE64_LINE_PATTERN = /^[A-Za-z0-9+/=]+$/;
const STANDARD_BASE64_PATTERN = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;

const DER_TAG_INTEGER = 0x02;
const DER_TAG_BIT_STRING = 0x03;
const DER_TAG_OCTET_STRING = 0x04;
const DER_TAG_OBJECT_IDENTIFIER = 0x06;
const DER_TAG_SEQUENCE = 0x30;
const DER_TAG_SET = 0x31;
const DER_TAG_CONTEXT_IMPLICIT_DNS_NAME = 0x82;
const DER_TAG_CONTEXT_CONSTRUCTED_ATTRIBUTES = 0xa0;

// 1.2.840.113549.1.9.14 (pkcs-9-at-extensionRequest, RFC 2985 §5.4.2)
const OID_EXTENSION_REQUEST_BYTES = new Uint8Array([
  0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e,
]);

// 2.5.29.17 (id-ce-subjectAltName, RFC 5280 §4.2.1.6)
const OID_SUBJECT_ALT_NAME_BYTES = new Uint8Array([0x55, 0x1d, 0x11]);

// 1.2.840.10045.4.3.3 (ecdsa-with-SHA384, RFC 5758 §3.2)
const OID_ECDSA_WITH_SHA384_BYTES = new Uint8Array([
  0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03,
]);

const textEncoder = new TextEncoder();

export type EcP384PublicJwk = {
  readonly crv: "P-384";
  readonly kty: "EC";
  readonly x: string;
  readonly y: string;
};

export type AcmeAccountKey = {
  readonly privateKey: CryptoKey;
  readonly publicJwk: EcP384PublicJwk;
  readonly thumbprint: string;
};

export type GeneratedCsrBundle = {
  readonly csrDerBase64Url: string;
  readonly privateKeyPem: string;
};

export type AcmeJwsHeaderTarget =
  | { readonly kind: "jwk"; readonly jwk: EcP384PublicJwk }
  | { readonly kind: "kid"; readonly kid: string };

export type AcmeJwsSignParams = {
  readonly accountKey: AcmeAccountKey;
  readonly target: AcmeJwsHeaderTarget;
  readonly nonce: string;
  readonly url: string;
  readonly payload: string | null;
};

function encodeBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += BASE64_CHUNK_SIZE) {
    const slice = bytes.subarray(offset, offset + BASE64_CHUNK_SIZE);
    let chunk = "";
    for (let index = 0; index < slice.length; index += 1) {
      const byte = slice[index];
      if (byte !== undefined) {
        chunk += String.fromCharCode(byte);
      }
    }
    binary += chunk;
  }
  return btoa(binary);
}

function decodeStandardBase64(encoded: string): Uint8Array {
  if (encoded.length === 0 || encoded.length % 4 !== 0 || !STANDARD_BASE64_PATTERN.test(encoded)) {
    throw new Error("Invalid base64 encoding in PKCS#8 PEM block");
  }

  let binary: string;
  try {
    binary = atob(encoded);
  } catch {
    throw new Error("Invalid base64 encoding in PKCS#8 PEM block");
  }

  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }

  if (encodeBase64(bytes) !== encoded) {
    throw new Error("Non-canonical base64 encoding in PKCS#8 PEM block");
  }

  return bytes;
}

function decodePkcs8Pem(pkcs8Pem: string): Uint8Array {
  const trimmed = pkcs8Pem.trim();
  if (trimmed.length === 0) {
    throw new Error("ACME account key PEM must not be empty");
  }

  const lines = trimmed.split(/\r?\n/);
  if (
    lines.length < 3 ||
    lines[0] !== PKCS8_PEM_HEADER ||
    lines[lines.length - 1] !== PKCS8_PEM_FOOTER
  ) {
    throw new Error("ACME account key must be a single PKCS#8 PEM block (BEGIN PRIVATE KEY)");
  }

  const bodyLines = lines.slice(1, -1);
  for (const line of bodyLines) {
    if (line.length === 0 || !BASE64_LINE_PATTERN.test(line)) {
      throw new Error("Invalid base64 body in PKCS#8 PEM block");
    }
  }

  return decodeStandardBase64(bodyLines.join(""));
}

function formatPkcs8Pem(pkcs8Der: Uint8Array): string {
  const base64 = encodeBase64(pkcs8Der);
  const lines: string[] = [];
  for (let offset = 0; offset < base64.length; offset += PEM_LINE_WIDTH) {
    lines.push(base64.slice(offset, offset + PEM_LINE_WIDTH));
  }
  return `${PKCS8_PEM_HEADER}\n${lines.join("\n")}\n${PKCS8_PEM_FOOTER}\n`;
}

function isValidP384Coordinate(value: string | undefined): value is string {
  return (
    typeof value === "string" &&
    value.length === ECDSA_P384_COORDINATE_BASE64URL_LENGTH &&
    BASE64URL_PATTERN.test(value)
  );
}

function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  let totalLength = 0;
  for (const part of parts) {
    totalLength += part.length;
  }

  const combined = new Uint8Array(totalLength);
  let offset = 0;
  for (const part of parts) {
    combined.set(part, offset);
    offset += part.length;
  }
  return combined;
}

function encodeDerLength(length: number): Uint8Array {
  if (!Number.isSafeInteger(length) || length < 0) {
    throw new Error("DER length must be a non-negative safe integer");
  }

  if (length < 0x80) {
    return new Uint8Array([length]);
  }

  const lengthOctets: number[] = [];
  let remaining = length;
  while (remaining > 0) {
    lengthOctets.unshift(remaining & 0xff);
    remaining = Math.floor(remaining / 256);
  }

  return new Uint8Array([0x80 | lengthOctets.length, ...lengthOctets]);
}

function encodeDerTlv(tag: number, content: Uint8Array): Uint8Array {
  const lengthBytes = encodeDerLength(content.length);
  const encoded = new Uint8Array(1 + lengthBytes.length + content.length);
  encoded[0] = tag;
  encoded.set(lengthBytes, 1);
  encoded.set(content, 1 + lengthBytes.length);
  return encoded;
}

function encodeDerSequence(elements: readonly Uint8Array[]): Uint8Array {
  return encodeDerTlv(DER_TAG_SEQUENCE, concatBytes(elements));
}

function encodeDerSet(elements: readonly Uint8Array[]): Uint8Array {
  return encodeDerTlv(DER_TAG_SET, concatBytes(elements));
}

function encodeDerPositiveInteger(unsignedBytes: Uint8Array): Uint8Array {
  if (unsignedBytes.length === 0) {
    throw new Error("DER positive integer input must not be empty");
  }

  let startIndex = 0;
  while (startIndex < unsignedBytes.length - 1 && unsignedBytes[startIndex] === 0x00) {
    startIndex += 1;
  }

  const trimmed = unsignedBytes.subarray(startIndex);
  const firstByte = trimmed[0];
  if (firstByte === undefined) {
    throw new Error("DER positive integer input must not be empty");
  }

  if ((firstByte & 0x80) !== 0) {
    const padded = new Uint8Array(trimmed.length + 1);
    padded[0] = 0x00;
    padded.set(trimmed, 1);
    return encodeDerTlv(DER_TAG_INTEGER, padded);
  }

  return encodeDerTlv(DER_TAG_INTEGER, trimmed);
}

function encodeDerBitString(content: Uint8Array): Uint8Array {
  const bitStringContent = new Uint8Array(1 + content.length);
  bitStringContent[0] = 0x00;
  bitStringContent.set(content, 1);
  return encodeDerTlv(DER_TAG_BIT_STRING, bitStringContent);
}

function encodeDnsName(domain: string): Uint8Array {
  if (domain.length === 0) {
    throw new Error("CSR domain name must not be empty");
  }

  const asciiBytes = new Uint8Array(domain.length);
  for (let index = 0; index < domain.length; index += 1) {
    const codeUnit = domain.charCodeAt(index);
    if (codeUnit < 0x21 || codeUnit > 0x7e) {
      throw new Error("CSR domain name must contain only printable ASCII characters");
    }
    asciiBytes[index] = codeUnit;
  }

  return encodeDerTlv(DER_TAG_CONTEXT_IMPLICIT_DNS_NAME, asciiBytes);
}

function convertP384P1363SignatureToDer(rawSignature: Uint8Array): Uint8Array {
  if (rawSignature.length !== ECDSA_P384_RAW_SIGNATURE_BYTE_LENGTH) {
    throw new Error("ECDSA P-384 signature must be exactly 96 bytes");
  }

  const rBytes = rawSignature.subarray(0, ECDSA_P384_COORDINATE_BYTE_LENGTH);
  const sBytes = rawSignature.subarray(ECDSA_P384_COORDINATE_BYTE_LENGTH);
  return encodeDerSequence([encodeDerPositiveInteger(rBytes), encodeDerPositiveInteger(sBytes)]);
}

export function encodeBase64Url(bytes: Uint8Array): string {
  return encodeBase64(bytes).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export function encodeUtf8Base64Url(value: string): string {
  return encodeBase64Url(textEncoder.encode(value));
}

export async function importAcmeAccountKey(pkcs8Pem: string): Promise<AcmeAccountKey> {
  const derBytes = decodePkcs8Pem(pkcs8Pem);

  let extractablePrivateKey: CryptoKey;
  try {
    extractablePrivateKey = await crypto.subtle.importKey(
      "pkcs8",
      derBytes,
      { name: "ECDSA", namedCurve: "P-384" },
      true,
      ["sign"],
    );
  } catch {
    throw new Error("Failed to import ACME account key as an ECDSA P-384 PKCS#8 private key");
  }

  const exportedJwk = await crypto.subtle.exportKey("jwk", extractablePrivateKey);
  if (exportedJwk instanceof ArrayBuffer) {
    throw new Error("Unexpected binary export when reading ACME account public JWK");
  }

  if (
    exportedJwk.kty !== "EC" ||
    exportedJwk.crv !== "P-384" ||
    !isValidP384Coordinate(exportedJwk.x) ||
    !isValidP384Coordinate(exportedJwk.y)
  ) {
    throw new Error("ACME account key must be a valid ECDSA P-384 key");
  }

  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    derBytes,
    { name: "ECDSA", namedCurve: "P-384" },
    false,
    ["sign"],
  );

  // Exact RFC 7638 §3.2 member order: crv, kty, x, y with no whitespace.
  const publicJwk: EcP384PublicJwk = {
    crv: "P-384",
    kty: "EC",
    x: exportedJwk.x,
    y: exportedJwk.y,
  };

  const canonicalThumbprintJson = JSON.stringify({
    crv: publicJwk.crv,
    kty: publicJwk.kty,
    x: publicJwk.x,
    y: publicJwk.y,
  });
  const thumbprintDigest = await crypto.subtle.digest(
    "SHA-256",
    textEncoder.encode(canonicalThumbprintJson),
  );
  const thumbprint = encodeBase64Url(new Uint8Array(thumbprintDigest));

  return {
    privateKey,
    publicJwk,
    thumbprint,
  };
}

export async function signAcmeJws(params: AcmeJwsSignParams): Promise<string> {
  const protectedHeader =
    params.target.kind === "jwk"
      ? {
          alg: "ES384",
          nonce: params.nonce,
          url: params.url,
          jwk: params.target.jwk,
        }
      : {
          alg: "ES384",
          nonce: params.nonce,
          url: params.url,
          kid: params.target.kid,
        };

  const protectedEncoded = encodeUtf8Base64Url(JSON.stringify(protectedHeader));
  const payloadEncoded = params.payload === null ? "" : encodeUtf8Base64Url(params.payload);
  const signingInput = textEncoder.encode(`${protectedEncoded}.${payloadEncoded}`);

  const signatureBuffer = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-384" },
    params.accountKey.privateKey,
    signingInput,
  );
  const signatureBytes = new Uint8Array(signatureBuffer);
  if (signatureBytes.length !== ECDSA_P384_RAW_SIGNATURE_BYTE_LENGTH) {
    throw new Error("ECDSA P-384 signature must be exactly 96 bytes");
  }

  return JSON.stringify({
    protected: protectedEncoded,
    payload: payloadEncoded,
    signature: encodeBase64Url(signatureBytes),
  });
}

export async function computeDns01TxtValue(token: string, jwkThumbprint: string): Promise<string> {
  const keyAuthorization = `${token}.${jwkThumbprint}`;
  const digestBuffer = await crypto.subtle.digest("SHA-256", textEncoder.encode(keyAuthorization));
  return encodeBase64Url(new Uint8Array(digestBuffer));
}

export async function generateP384CsrAndPrivateKeyPem(
  domains: readonly string[],
): Promise<GeneratedCsrBundle> {
  if (domains.length === 0) {
    throw new Error("CSR generation requires at least one domain name");
  }

  const encodedDnsNames = domains.map(encodeDnsName);

  const generated = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, [
    "sign",
    "verify",
  ]);
  if (!("publicKey" in generated) || !("privateKey" in generated)) {
    throw new Error("Unexpected symmetric key returned when generating ECDSA P-384 key pair");
  }

  const [spkiExported, pkcs8Exported] = await Promise.all([
    crypto.subtle.exportKey("spki", generated.publicKey),
    crypto.subtle.exportKey("pkcs8", generated.privateKey),
  ]);
  if (!(spkiExported instanceof ArrayBuffer) || !(pkcs8Exported instanceof ArrayBuffer)) {
    throw new Error("Unexpected JWK export when reading generated ECDSA P-384 key DER");
  }

  const spkiDer = new Uint8Array(spkiExported);
  const pkcs8Der = new Uint8Array(pkcs8Exported);

  const version = encodeDerPositiveInteger(new Uint8Array([0x00]));
  const subject = encodeDerSequence([]);
  const generalNames = encodeDerSequence(encodedDnsNames);
  const subjectAltNameExtension = encodeDerSequence([
    encodeDerTlv(DER_TAG_OBJECT_IDENTIFIER, OID_SUBJECT_ALT_NAME_BYTES),
    encodeDerTlv(DER_TAG_OCTET_STRING, generalNames),
  ]);
  const extensions = encodeDerSequence([subjectAltNameExtension]);
  const extensionRequestAttribute = encodeDerSequence([
    encodeDerTlv(DER_TAG_OBJECT_IDENTIFIER, OID_EXTENSION_REQUEST_BYTES),
    encodeDerSet([extensions]),
  ]);
  const attributes = encodeDerTlv(
    DER_TAG_CONTEXT_CONSTRUCTED_ATTRIBUTES,
    extensionRequestAttribute,
  );

  const certificationRequestInfo = encodeDerSequence([version, subject, spkiDer, attributes]);

  const rawSignatureBuffer = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-384" },
    generated.privateKey,
    certificationRequestInfo,
  );
  const derSignature = convertP384P1363SignatureToDer(new Uint8Array(rawSignatureBuffer));
  const signatureBitString = encodeDerBitString(derSignature);

  // RFC 5758 §3.2: AlgorithmIdentifier for ecdsa-with-SHA384 MUST omit parameters (no NULL).
  const signatureAlgorithm = encodeDerSequence([
    encodeDerTlv(DER_TAG_OBJECT_IDENTIFIER, OID_ECDSA_WITH_SHA384_BYTES),
  ]);

  const certificationRequestDer = encodeDerSequence([
    certificationRequestInfo,
    signatureAlgorithm,
    signatureBitString,
  ]);

  return {
    csrDerBase64Url: encodeBase64Url(certificationRequestDer),
    privateKeyPem: formatPkcs8Pem(pkcs8Der),
  };
}
