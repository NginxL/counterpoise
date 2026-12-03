import type { AlgorithmId, KemAlgorithmId, SigAlgorithmId } from "../registry/index.js";

/** A value or a promise of it. Private-key operations may cross a network (KMS/HSM). */
export type MaybePromise<T> = T | Promise<T>;

export interface KeyValidityWindow {
  /** Optional ISO-8601 UTC timestamp before which this key must not be used. */
  readonly notBefore?: string;
  /** Optional ISO-8601 UTC timestamp after which this key is considered expired. */
  readonly notAfter?: string;
}

export interface PublicKeyRecord<TAlg extends AlgorithmId = AlgorithmId> extends KeyValidityWindow {
  readonly keyId: string;
  readonly alg: TAlg;
  /** SubjectPublicKeyInfo (SPKI) DER-encoded public key bytes. */
  readonly publicKeyDer: Uint8Array;
}

export interface PrivateKeyRecord<TAlg extends AlgorithmId = AlgorithmId> extends KeyValidityWindow {
  readonly keyId: string;
  readonly alg: TAlg;
  /**
   * PKCS#8 DER-encoded private key bytes for local providers, OR an opaque handle
   * (e.g. empty Uint8Array) when private operations are delegated to a KMS/HSM CryptoProvider by keyId.
   */
  readonly privateKeyDer: Uint8Array;
  /** Corresponding SPKI DER-encoded public key bytes. */
  readonly publicKeyDer: Uint8Array;
}

export interface KeyPair<TAlg extends AlgorithmId = AlgorithmId> {
  readonly keyId: string;
  readonly alg: TAlg;
  readonly publicKey: PublicKeyRecord<TAlg>;
  readonly privateKey: PrivateKeyRecord<TAlg>;
}

export interface SerializedPublicKeyRecord extends KeyValidityWindow {
  readonly keyId: string;
  readonly alg: AlgorithmId;
  readonly publicKeySpkiB64u: string;
}

export interface SerializedPrivateKeyRecord extends KeyValidityWindow {
  readonly keyId: string;
  readonly alg: AlgorithmId;
  readonly privateKeyPkcs8B64u: string;
  readonly publicKeySpkiB64u: string;
}

export interface EncapsulateResult {
  /** ML-KEM ciphertext OR ephemeral SPKI DER public key for ECDH/X25519. */
  readonly enc: Uint8Array;
  readonly sharedSecret: Uint8Array;
}

export interface AeadSealResult {
  readonly ciphertext: Uint8Array;
  readonly tag: Uint8Array;
}

export type PublicKeyResolver = (
  keyId: string,
) => PublicKeyRecord | undefined | Promise<PublicKeyRecord | undefined>;

export type PrivateKeyResolver = (
  keyId: string,
) => PrivateKeyRecord | undefined | Promise<PrivateKeyRecord | undefined>;

/**
 * Pluggable cryptographic backend interface.
 * Counterpoise ships with NodeCryptoProvider (zero-dependency Node.js >= 24.7, OpenSSL 3.5+);
 * custom providers can wrap HSMs, Cloud KMS, WebCrypto, or alternative PQC backends.
 *
 * `keyId` is passed alongside `privateKeyDer` on private-key operations so KMS/HSM
 * providers can sign or decapsulate without ever exporting raw private key material.
 *
 * Asymmetric operations (sign, verify, encapsulate, decapsulate) may return a Promise so
 * they can call AWS KMS, GCP Cloud KMS, Azure Key Vault, Vault Transit, or a PKCS#11
 * bridge. Hashing, HKDF, AEAD, and randomness stay synchronous and local: the symmetric
 * DEK/KEK never leaves the process.
 */
export interface CryptoProvider {
  readonly name: string;

  generateKeyPair<TAlg extends AlgorithmId>(alg: TAlg, keyId?: string): KeyPair<TAlg>;

  sign(
    alg: SigAlgorithmId,
    transcript: Uint8Array,
    privateKeyDer: Uint8Array,
    keyId?: string,
  ): MaybePromise<Uint8Array>;

  verify(
    alg: SigAlgorithmId,
    transcript: Uint8Array,
    publicKeyDer: Uint8Array,
    signature: Uint8Array,
  ): MaybePromise<boolean>;

  encapsulate(alg: KemAlgorithmId, recipientPublicKeyDer: Uint8Array): MaybePromise<EncapsulateResult>;

  decapsulate(
    alg: KemAlgorithmId,
    recipientPrivateKeyDer: Uint8Array,
    enc: Uint8Array,
    keyId?: string,
  ): MaybePromise<Uint8Array>;

  sha3_256(data: Uint8Array): Uint8Array;

  hkdfSha384(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, length: number): Uint8Array;

  aes256GcmSeal(
    key: Uint8Array,
    nonce: Uint8Array,
    plaintext: Uint8Array,
    aad: Uint8Array,
  ): AeadSealResult;

  aes256GcmOpen(
    key: Uint8Array,
    nonce: Uint8Array,
    ciphertext: Uint8Array,
    tag: Uint8Array,
    aad: Uint8Array,
  ): Uint8Array;

  randomBytes(length: number): Uint8Array;
}
