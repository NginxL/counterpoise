import { decodeBase64Url, encodeBase64Url } from "../encoding.js";
import { isKnownAlgorithm, type AlgorithmId } from "../registry/index.js";
import { defaultCryptoProvider } from "./node.js";
import type {
  CryptoProvider,
  KeyPair,
  PrivateKeyRecord,
  PrivateKeyResolver,
  PublicKeyRecord,
  PublicKeyResolver,
  SerializedPrivateKeyRecord,
  SerializedPublicKeyRecord,
} from "./types.js";

/**
 * In-memory Keyring helper managing public and private keys across multiple
 * cryptographic families, with clean JSON serialization for demos, CLIs, and tests.
 */
export class Keyring {
  private readonly publicKeys = new Map<string, PublicKeyRecord>();
  private readonly privateKeys = new Map<string, PrivateKeyRecord>();
  private readonly provider: CryptoProvider;

  constructor(provider: CryptoProvider = defaultCryptoProvider()) {
    this.provider = provider;
  }

  generate<TAlg extends AlgorithmId>(alg: TAlg, keyId?: string): KeyPair<TAlg> {
    const pair = this.provider.generateKeyPair(alg, keyId);
    this.addKeyPair(pair);
    return pair;
  }

  addKeyPair(pair: KeyPair): this {
    this.publicKeys.set(pair.keyId, pair.publicKey);
    this.privateKeys.set(pair.keyId, pair.privateKey);
    return this;
  }

  addPublicKey(record: PublicKeyRecord): this {
    this.publicKeys.set(record.keyId, record);
    return this;
  }

  addPrivateKey(record: PrivateKeyRecord): this {
    this.privateKeys.set(record.keyId, record);
    this.publicKeys.set(record.keyId, {
      keyId: record.keyId,
      alg: record.alg,
      publicKeyDer: record.publicKeyDer,
    });
    return this;
  }

  getPublicKey(keyId: string): PublicKeyRecord | undefined {
    return this.publicKeys.get(keyId);
  }

  getPrivateKey(keyId: string): PrivateKeyRecord | undefined {
    return this.privateKeys.get(keyId);
  }

  listPublicKeys(): readonly PublicKeyRecord[] {
    return [...this.publicKeys.values()];
  }

  listPrivateKeys(): readonly PrivateKeyRecord[] {
    return [...this.privateKeys.values()];
  }

  readonly resolvePublicKey: PublicKeyResolver = (keyId: string) =>
    this.publicKeys.get(keyId);

  readonly resolvePrivateKey: PrivateKeyResolver = (keyId: string) =>
    this.privateKeys.get(keyId);

  exportPublicKeys(): readonly SerializedPublicKeyRecord[] {
    return [...this.publicKeys.values()].map((k) => ({
      keyId: k.keyId,
      alg: k.alg,
      publicKeySpkiB64u: encodeBase64Url(k.publicKeyDer),
    }));
  }

  exportPrivateKeys(): readonly SerializedPrivateKeyRecord[] {
    return [...this.privateKeys.values()].map((k) => ({
      keyId: k.keyId,
      alg: k.alg,
      privateKeyPkcs8B64u: encodeBase64Url(k.privateKeyDer),
      publicKeySpkiB64u: encodeBase64Url(k.publicKeyDer),
    }));
  }

  static fromSerializedPublicKeys(
    records: readonly SerializedPublicKeyRecord[],
    provider?: CryptoProvider,
  ): Keyring {
    const ring = new Keyring(provider);
    for (const rec of records) {
      if (!isKnownAlgorithm(rec.alg)) {
        throw new Error(`Unknown algorithm in serialized public key "${rec.keyId}": ${rec.alg}`);
      }
      ring.addPublicKey({
        keyId: rec.keyId,
        alg: rec.alg,
        publicKeyDer: decodeBase64Url(rec.publicKeySpkiB64u, `publicKey(${rec.keyId})`),
      });
    }
    return ring;
  }

  static fromSerializedPrivateKeys(
    records: readonly SerializedPrivateKeyRecord[],
    provider?: CryptoProvider,
  ): Keyring {
    const ring = new Keyring(provider);
    for (const rec of records) {
      if (!isKnownAlgorithm(rec.alg)) {
        throw new Error(`Unknown algorithm in serialized private key "${rec.keyId}": ${rec.alg}`);
      }
      ring.addPrivateKey({
        keyId: rec.keyId,
        alg: rec.alg,
        privateKeyDer: decodeBase64Url(rec.privateKeyPkcs8B64u, `privateKey(${rec.keyId})`),
        publicKeyDer: decodeBase64Url(rec.publicKeySpkiB64u, `publicKey(${rec.keyId})`),
      });
    }
    return ring;
  }
}
