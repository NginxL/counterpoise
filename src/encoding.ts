import { timingSafeEqual } from "node:crypto";

const textEncoder = new TextEncoder();
const BASE64URL_RE = /^[A-Za-z0-9_-]*$/;

/**
 * Encode raw bytes to unpadded base64url (RFC 4648 section 5).
 */
export function encodeBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("base64url");
}

/**
 * Strictly decode an unpadded base64url string.
 * Rejects standard base64 characters (+, /), padding (=), and whitespace.
 */
export function decodeBase64Url(value: string, fieldName = "value"): Uint8Array {
  if (typeof value !== "string" || !BASE64URL_RE.test(value)) {
    throw new Error(`Invalid unpadded base64url encoding for ${fieldName}`);
  }
  if (value.length % 4 === 1) {
    throw new Error(`Invalid base64url length for ${fieldName}`);
  }
  const buf = Buffer.from(value, "base64url");
  // Canonical re-encoding check catches non-zero trailing unused bits
  if (buf.toString("base64url") !== value) {
    throw new Error(`Non-canonical base64url encoding for ${fieldName}`);
  }
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

/**
 * Encode an unsigned 32-bit integer in big-endian byte order.
 */
export function u32be(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) {
    throw new RangeError(`u32be out of range: ${n}`);
  }
  const out = new Uint8Array(4);
  const view = new DataView(out.buffer);
  view.setUint32(0, n, false);
  return out;
}

/**
 * Length-prefixed binary field: U32BE(bytes.length) || bytes.
 */
export function lp(bytes: Uint8Array): Uint8Array {
  return concatBytes(u32be(bytes.byteLength), bytes);
}

/**
 * Length-prefixed UTF-8 string field: LP(UTF8(str)).
 */
export function lpStr(str: string): Uint8Array {
  return lp(textEncoder.encode(str));
}

/**
 * ASCII domain-separation prefix followed by a NUL byte (0x00).
 */
export function domainPrefix(label: string): Uint8Array {
  const ascii = textEncoder.encode(label);
  const out = new Uint8Array(ascii.byteLength + 1);
  out.set(ascii, 0);
  out[ascii.byteLength] = 0x00;
  return out;
}

/**
 * Concatenate zero or more byte arrays into a single Uint8Array.
 */
export function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const part of parts) {
    total += part.byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

/**
 * Convert a string (UTF-8) or Uint8Array to a Uint8Array.
 */
export function toBytes(input: Uint8Array | string): Uint8Array {
  return typeof input === "string" ? textEncoder.encode(input) : input;
}

/**
 * Constant-time equality comparison for two byte arrays.
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  return timingSafeEqual(a, b);
}

/**
 * Strict, locale-independent lexicographical comparison by UTF-16 code units.
 * Used for deterministic ordering of signers and KEM components across languages.
 */
/**
 * Canonical ordering for identifiers on the wire (signers, KEM components, grants, Merkle
 * items): unsigned byte order of the UTF-8 encodings. Unlike JavaScript's default UTF-16
 * code-unit order, this matches a plain byte comparison in Go, Rust, C or Python. The two
 * orders agree for ASCII identifiers.
 */
export function compareLex(a: string, b: string): number {
  if (a === b) return 0;
  return Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}
