/**
 * External KMS / HSM CryptoProvider Example
 *
 * Production applications should not hold raw PKCS#8 private keys in JSON files
 * or application memory. Because Counterpoise passes `keyId` to `provider.sign()`
 * and `provider.decapsulate()`, a custom CryptoProvider can delegate private-key
 * operations to AWS KMS, GCP Cloud KMS, HashiCorp Vault, or a PKCS#11 HSM while
 * keeping Counterpoise's policy engine, canonical transcripts, and KEM combiner.
 */
import {
  NodeCryptoProvider,
  POLICY_PRESETS,
  open,
  seal,
  sign,
  verify,
  type AlgorithmId,
  type CryptoProvider,
  type KemAlgorithmId,
  type PrivateKeyRecord,
  type PublicKeyRecord,
  type SigAlgorithmId,
} from "../dist/index.js";

/**
 * Simulated external KMS boundary. Private key bytes never leave this class;
 * application code receives only public SPKI keys and opaque handles with empty
 * `privateKeyDer` arrays.
 */
class SimulatedKmsProvider extends NodeCryptoProvider implements CryptoProvider {
  override readonly name = "simulated-kms-boundary";
  private readonly vault = new Map<string, { alg: AlgorithmId; privateKeyDer: Uint8Array; publicKeyDer: Uint8Array }>();

  provisionInKms<TAlg extends AlgorithmId>(
    alg: TAlg,
    keyId: string,
  ): { publicKey: PublicKeyRecord<TAlg>; handle: PrivateKeyRecord<TAlg> } {
    const generated = super.generateKeyPair(alg, keyId);
    this.vault.set(keyId, {
      alg,
      privateKeyDer: generated.privateKey.privateKeyDer,
      publicKeyDer: generated.publicKey.publicKeyDer,
    });

    // Application only gets an opaque handle — zero private key bytes exported!
    const handle: PrivateKeyRecord<TAlg> = {
      keyId,
      alg,
      privateKeyDer: new Uint8Array(0),
      publicKeyDer: generated.publicKey.publicKeyDer,
    };
    return { publicKey: generated.publicKey, handle };
  }

  override sign(
    alg: SigAlgorithmId,
    transcript: Uint8Array,
    _privateKeyDer: Uint8Array,
    keyId?: string,
  ): Uint8Array {
    if (!keyId) throw new Error("KMS sign requires keyId");
    const entry = this.vault.get(keyId);
    if (!entry || entry.alg !== alg) {
      throw new Error(`KMS key "${keyId}" (${alg}) not found`);
    }
    return super.sign(alg, transcript, entry.privateKeyDer);
  }

  override decapsulate(
    alg: KemAlgorithmId,
    _recipientPrivateKeyDer: Uint8Array,
    enc: Uint8Array,
    keyId?: string,
  ): Uint8Array {
    if (!keyId) throw new Error("KMS decapsulate requires keyId");
    const entry = this.vault.get(keyId);
    if (!entry || entry.alg !== alg) {
      throw new Error(`KMS key "${keyId}" (${alg}) not found`);
    }
    return super.decapsulate(alg, entry.privateKeyDer, enc);
  }
}

const kms = new SimulatedKmsProvider();
const policy = POLICY_PRESETS["multi-family-hedged"];

const sigLattice = kms.provisionInKms("ml-dsa-87", "kms://prod/sig-mldsa87");
const sigHash = kms.provisionInKms("slh-dsa-sha2-128f", "kms://prod/sig-slh128f");
const kemP384 = kms.provisionInKms("ecdh-p384", "kms://prod/kem-p384");
const kemMl = kms.provisionInKms("ml-kem-1024", "kms://prod/kem-mlkem1024");

console.log("Handle privateKeyDer byte length (never exported):", sigLattice.handle.privateKeyDer.byteLength);

const bundle = sign("payout-batch-2026-12-03", {
  signers: [sigLattice.handle, sigHash.handle],
  policy,
  context: "kms.demo.v1",
  provider: kms,
});

const pubMap = new Map<string, PublicKeyRecord>([
  [sigLattice.publicKey.keyId, sigLattice.publicKey],
  [sigHash.publicKey.keyId, sigHash.publicKey],
]);

// Verifiers use the standard NodeCryptoProvider — no KMS access needed to verify!
const verified = await verify("payout-batch-2026-12-03", bundle, {
  resolveKey: (id) => pubMap.get(id),
  policy,
  expectedContext: "kms.demo.v1",
});
console.log("KMS-signed dual-family bundle verified offline:", verified.ok);

const env = seal("secret-customer-token", {
  recipients: [kemP384.publicKey, kemMl.publicKey],
  policy,
  context: "kms.vault.v1",
});

const handleMap = new Map<string, PrivateKeyRecord>([
  [kemP384.handle.keyId, kemP384.handle],
  [kemMl.handle.keyId, kemMl.handle],
]);

const opened = await open(env, {
  resolveKey: (id) => handleMap.get(id),
  policy,
  expectedContext: "kms.vault.v1",
  provider: kms,
});
console.log("KMS-decapsulated hybrid envelope plaintext:", Buffer.from(opened.plaintext).toString("utf8"));
