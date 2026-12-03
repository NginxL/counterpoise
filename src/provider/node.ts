import * as nodeCrypto from "node:crypto";
import type { KeyObject } from "node:crypto";
import { encodeBase64Url } from "../encoding.js";
import type { AlgorithmId, KemAlgorithmId, SigAlgorithmId } from "../registry/index.js";
import type {
  AeadSealResult,
  CryptoProvider,
  EncapsulateResult,
  KeyPair,
} from "./types.js";

/**
 * Narrow runtime typings for Node.js >= 24.7 / 26.0 native PQC crypto APIs
 * (encapsulate / decapsulate / FIPS 203-205 key types) in case @types/node lags behind Node 26.
 */
interface NodePqcCryptoExt {
  generateKeyPairSync(
    type: string,
    options?: Record<string, unknown>,
  ): { publicKey: KeyObject; privateKey: KeyObject };
  encapsulate(publicKey: KeyObject): { ciphertext: Buffer; sharedKey: Buffer };
  decapsulate(privateKey: KeyObject, ciphertext: Uint8Array): Buffer;
}

const pqcCrypto = nodeCrypto as unknown as NodePqcCryptoExt;

function toUint8Array(buf: Buffer | ArrayBuffer): Uint8Array {
  if (buf instanceof ArrayBuffer) {
    return new Uint8Array(buf);
  }
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

function assertKeyMatchesAlgorithm(key: KeyObject, alg: AlgorithmId): void {
  const actualType = key.asymmetricKeyType as string | undefined;
  switch (alg) {
    case "ecdsa-p256": {
      const curve = key.asymmetricKeyDetails?.namedCurve;
      if (actualType !== "ec" || (curve !== "prime256v1" && curve !== "P-256")) {
        throw new Error(`Key type mismatch: expected ecdsa-p256 (ec/prime256v1), got ${actualType}/${curve}`);
      }
      return;
    }
    case "ecdsa-p384":
    case "ecdh-p384": {
      const curve = key.asymmetricKeyDetails?.namedCurve;
      if (actualType !== "ec" || (curve !== "secp384r1" && curve !== "P-384")) {
        throw new Error(`Key type mismatch: expected ${alg} (ec/secp384r1), got ${actualType}/${curve}`);
      }
      return;
    }
    default: {
      if (actualType !== alg) {
        throw new Error(`Key type mismatch: expected ${alg}, got ${actualType}`);
      }
    }
  }
}

function defaultKeyId(alg: AlgorithmId, publicKeyDer: Uint8Array): string {
  const digest = nodeCrypto.createHash("sha3-256").update(publicKeyDer).digest();
  const shortHex = encodeBase64Url(toUint8Array(digest).subarray(0, 8));
  return `${alg}-${shortHex}`;
}

function generateNodeKeyPair(alg: AlgorithmId): { publicKey: KeyObject; privateKey: KeyObject } {
  switch (alg) {
    case "ecdsa-p256":
      return nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
    case "ecdsa-p384":
    case "ecdh-p384":
      return nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-384" });
    case "ed25519":
      return nodeCrypto.generateKeyPairSync("ed25519");
    case "x25519":
      return nodeCrypto.generateKeyPairSync("x25519");
    default:
      return pqcCrypto.generateKeyPairSync(alg);
  }
}

function ecdsaDigestFor(alg: SigAlgorithmId): string | null {
  switch (alg) {
    case "ecdsa-p256":
      return "sha256";
    case "ecdsa-p384":
      return "sha384";
    default:
      return null;
  }
}

/**
 * Zero-dependency reference CryptoProvider backed directly by Node.js >= 24.7 (CI-tested on 24 and 26)
 * native OpenSSL >= 3.5 FIPS 203/204/205 and classical primitives.
 */
export class NodeCryptoProvider implements CryptoProvider {
  readonly name = `node:crypto (OpenSSL ${process.versions.openssl ?? "unknown"})`;

  constructor() {
    if (typeof pqcCrypto.encapsulate !== "function" || typeof pqcCrypto.decapsulate !== "function") {
      throw new Error(
        "Counterpoise requires Node.js >= 24.7 (tested on 24 LTS and 26) with native ML-KEM/ML-DSA/SLH-DSA support in node:crypto.",
      );
    }
  }

  generateKeyPair<TAlg extends AlgorithmId>(alg: TAlg, keyId?: string): KeyPair<TAlg> {
    const { publicKey, privateKey } = generateNodeKeyPair(alg);
    const publicKeyDer = toUint8Array(publicKey.export({ type: "spki", format: "der" }));
    const privateKeyDer = toUint8Array(privateKey.export({ type: "pkcs8", format: "der" }));
    const resolvedKeyId = keyId ?? defaultKeyId(alg, publicKeyDer);

    return {
      keyId: resolvedKeyId,
      alg,
      publicKey: {
        keyId: resolvedKeyId,
        alg,
        publicKeyDer,
      },
      privateKey: {
        keyId: resolvedKeyId,
        alg,
        privateKeyDer,
        publicKeyDer,
      },
    };
  }

  sign(alg: SigAlgorithmId, transcript: Uint8Array, privateKeyDer: Uint8Array): Uint8Array {
    const key = nodeCrypto.createPrivateKey({
      key: Buffer.from(privateKeyDer),
      format: "der",
      type: "pkcs8",
    });
    assertKeyMatchesAlgorithm(key, alg);
    const sig = nodeCrypto.sign(ecdsaDigestFor(alg), transcript, key);
    return toUint8Array(sig);
  }

  verify(
    alg: SigAlgorithmId,
    transcript: Uint8Array,
    publicKeyDer: Uint8Array,
    signature: Uint8Array,
  ): boolean {
    const key = nodeCrypto.createPublicKey({
      key: Buffer.from(publicKeyDer),
      format: "der",
      type: "spki",
    });
    assertKeyMatchesAlgorithm(key, alg);
    return nodeCrypto.verify(ecdsaDigestFor(alg), transcript, key, signature);
  }

  encapsulate(alg: KemAlgorithmId, recipientPublicKeyDer: Uint8Array): EncapsulateResult {
    const recipientKey = nodeCrypto.createPublicKey({
      key: Buffer.from(recipientPublicKeyDer),
      format: "der",
      type: "spki",
    });
    assertKeyMatchesAlgorithm(recipientKey, alg);

    if (alg === "ml-kem-512" || alg === "ml-kem-768" || alg === "ml-kem-1024") {
      const { ciphertext, sharedKey } = pqcCrypto.encapsulate(recipientKey);
      return {
        enc: toUint8Array(ciphertext),
        sharedSecret: toUint8Array(sharedKey),
      };
    }

    // Ephemeral-static ECDH / X25519
    const ephemeral = generateNodeKeyPair(alg);
    const shared = nodeCrypto.diffieHellman({
      privateKey: ephemeral.privateKey,
      publicKey: recipientKey,
    });
    const epkDer = toUint8Array(ephemeral.publicKey.export({ type: "spki", format: "der" }));
    return {
      enc: epkDer,
      sharedSecret: toUint8Array(shared),
    };
  }

  decapsulate(
    alg: KemAlgorithmId,
    recipientPrivateKeyDer: Uint8Array,
    enc: Uint8Array,
  ): Uint8Array {
    const recipientPriv = nodeCrypto.createPrivateKey({
      key: Buffer.from(recipientPrivateKeyDer),
      format: "der",
      type: "pkcs8",
    });
    assertKeyMatchesAlgorithm(recipientPriv, alg);

    if (alg === "ml-kem-512" || alg === "ml-kem-768" || alg === "ml-kem-1024") {
      const shared = pqcCrypto.decapsulate(recipientPriv, enc);
      return toUint8Array(shared);
    }

    const ephemeralPub = nodeCrypto.createPublicKey({
      key: Buffer.from(enc),
      format: "der",
      type: "spki",
    });
    assertKeyMatchesAlgorithm(ephemeralPub, alg);
    const shared = nodeCrypto.diffieHellman({
      privateKey: recipientPriv,
      publicKey: ephemeralPub,
    });
    return toUint8Array(shared);
  }

  sha3_256(data: Uint8Array): Uint8Array {
    return toUint8Array(nodeCrypto.createHash("sha3-256").update(data).digest());
  }

  hkdfSha384(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, length: number): Uint8Array {
    const derived = nodeCrypto.hkdfSync("sha384", ikm, salt, info, length);
    return toUint8Array(derived);
  }

  aes256GcmSeal(
    key: Uint8Array,
    nonce: Uint8Array,
    plaintext: Uint8Array,
    aad: Uint8Array,
  ): AeadSealResult {
    if (key.byteLength !== 32) {
      throw new RangeError(`AES-256-GCM requires a 32-byte key, got ${key.byteLength}`);
    }
    if (nonce.byteLength !== 12) {
      throw new RangeError(`AES-256-GCM requires a 12-byte nonce, got ${nonce.byteLength}`);
    }
    const cipher = nodeCrypto.createCipheriv("aes-256-gcm", key, nonce);
    cipher.setAAD(aad);
    const c1 = cipher.update(plaintext);
    const c2 = cipher.final();
    const ciphertext = Buffer.concat([c1, c2]);
    const tag = cipher.getAuthTag();
    return {
      ciphertext: toUint8Array(ciphertext),
      tag: toUint8Array(tag),
    };
  }

  aes256GcmOpen(
    key: Uint8Array,
    nonce: Uint8Array,
    ciphertext: Uint8Array,
    tag: Uint8Array,
    aad: Uint8Array,
  ): Uint8Array {
    if (key.byteLength !== 32) {
      throw new RangeError(`AES-256-GCM requires a 32-byte key, got ${key.byteLength}`);
    }
    if (nonce.byteLength !== 12) {
      throw new RangeError(`AES-256-GCM requires a 12-byte nonce, got ${nonce.byteLength}`);
    }
    if (tag.byteLength !== 16) {
      throw new RangeError(`AES-256-GCM requires a 16-byte tag, got ${tag.byteLength}`);
    }
    const decipher = nodeCrypto.createDecipheriv("aes-256-gcm", key, nonce);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    const p1 = decipher.update(ciphertext);
    const p2 = decipher.final();
    return toUint8Array(Buffer.concat([p1, p2]));
  }

  randomBytes(length: number): Uint8Array {
    return toUint8Array(nodeCrypto.randomBytes(length));
  }
}

let cachedDefaultProvider: NodeCryptoProvider | undefined;

export function defaultCryptoProvider(): CryptoProvider {
  if (!cachedDefaultProvider) {
    cachedDefaultProvider = new NodeCryptoProvider();
  }
  return cachedDefaultProvider;
}
