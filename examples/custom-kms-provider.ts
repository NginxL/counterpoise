/**
 * External KMS / HSM CryptoProvider Example
 *
 * Production applications should not hold raw PKCS#8 private keys in JSON files
 * or application memory. Counterpoise awaits every asymmetric provider call and
 * passes `keyId` to `sign()` and `decapsulate()`, so a custom CryptoProvider can
 * delegate private-key operations over the network to AWS KMS, GCP Cloud KMS,
 * Azure Key Vault, HashiCorp Vault Transit, or a PKCS#11 HSM bridge, while keeping
 * Counterpoise's policy engine, canonical transcripts, and KEM combiner local.
 *
 * The "remote" service below simulates that boundary: it lives behind an async
 * request function with network latency, and only ever returns public keys,
 * signatures, and decapsulated shared secrets.
 */
import { setTimeout as delay } from "node:timers/promises";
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

// ---------------------------------------------------------------------------
// Simulated remote KMS. In production this is AWS KMS Sign, a Vault Transit
// endpoint, or an HSM; here it is a separate object reachable only via async RPC.
// ---------------------------------------------------------------------------
type KmsRequest =
  | { readonly op: "createKey"; readonly keyId: string; readonly alg: AlgorithmId }
  | { readonly op: "sign"; readonly keyId: string; readonly alg: SigAlgorithmId; readonly message: Uint8Array }
  | { readonly op: "decapsulate"; readonly keyId: string; readonly alg: KemAlgorithmId; readonly enc: Uint8Array };

function createRemoteKms(latencyMs: number): (req: KmsRequest) => Promise<Uint8Array> {
  const backend = new NodeCryptoProvider();
  const vault = new Map<string, { alg: AlgorithmId; privateKeyDer: Uint8Array }>();

  return async (req) => {
    await delay(latencyMs); // network round trip
    switch (req.op) {
      case "createKey": {
        const kp = backend.generateKeyPair(req.alg, req.keyId);
        vault.set(req.keyId, { alg: req.alg, privateKeyDer: kp.privateKey.privateKeyDer });
        return kp.publicKey.publicKeyDer; // only the public key leaves the KMS
      }
      case "sign":
      case "decapsulate": {
        const entry = vault.get(req.keyId);
        if (!entry || entry.alg !== req.alg) {
          throw new Error(`KMS key "${req.keyId}" (${req.alg}) not found`);
        }
        return req.op === "sign"
          ? backend.sign(req.alg, req.message, entry.privateKeyDer)
          : backend.decapsulate(req.alg, entry.privateKeyDer, req.enc);
      }
    }
  };
}

// ---------------------------------------------------------------------------
// The application-side CryptoProvider: async private-key operations go to the
// KMS by keyId; public-key and symmetric operations stay local.
// ---------------------------------------------------------------------------
class RemoteKmsProvider implements CryptoProvider {
  readonly name = "remote-kms";
  private readonly local = new NodeCryptoProvider();
  private readonly kms: (req: KmsRequest) => Promise<Uint8Array>;

  constructor(kms: (req: KmsRequest) => Promise<Uint8Array>) {
    this.kms = kms;
  }

  async provision<TAlg extends AlgorithmId>(
    alg: TAlg,
    keyId: string,
  ): Promise<{ publicKey: PublicKeyRecord<TAlg>; handle: PrivateKeyRecord<TAlg> }> {
    const publicKeyDer = await this.kms({ op: "createKey", keyId, alg });
    return {
      publicKey: { keyId, alg, publicKeyDer },
      // Opaque handle: zero private-key bytes ever reach application memory.
      handle: { keyId, alg, privateKeyDer: new Uint8Array(0), publicKeyDer },
    };
  }

  generateKeyPair(): never {
    throw new Error("Keys are created inside the KMS; use provision()");
  }

  async sign(alg: SigAlgorithmId, transcript: Uint8Array, _der: Uint8Array, keyId?: string): Promise<Uint8Array> {
    if (!keyId) throw new Error("KMS sign requires keyId");
    return this.kms({ op: "sign", keyId, alg, message: transcript });
  }

  async decapsulate(alg: KemAlgorithmId, _der: Uint8Array, enc: Uint8Array, keyId?: string): Promise<Uint8Array> {
    if (!keyId) throw new Error("KMS decapsulate requires keyId");
    return this.kms({ op: "decapsulate", keyId, alg, enc });
  }

  verify = this.local.verify.bind(this.local);
  encapsulate = this.local.encapsulate.bind(this.local);
  sha3_256 = this.local.sha3_256.bind(this.local);
  hkdfSha384 = this.local.hkdfSha384.bind(this.local);
  aes256GcmSeal = this.local.aes256GcmSeal.bind(this.local);
  aes256GcmOpen = this.local.aes256GcmOpen.bind(this.local);
  randomBytes = this.local.randomBytes.bind(this.local);
}

const kms = new RemoteKmsProvider(createRemoteKms(15));
const policy = POLICY_PRESETS["multi-family-hedged"];

const sigLattice = await kms.provision("ml-dsa-87", "kms://prod/sig-mldsa87");
const sigHash = await kms.provision("slh-dsa-sha2-128f", "kms://prod/sig-slh128f");
const kemP384 = await kms.provision("ecdh-p384", "kms://prod/kem-p384");
const kemMl = await kms.provision("ml-kem-1024", "kms://prod/kem-mlkem1024");

console.log("Handle privateKeyDer byte length (never exported):", sigLattice.handle.privateKeyDer.byteLength);

const t0 = performance.now();
const bundle = await sign("payout-batch-2026-12-03", {
  signers: [sigLattice.handle, sigHash.handle],
  policy,
  context: "kms.demo.v1",
  provider: kms,
});
console.log(`Signed via 2 async KMS round trips in ${(performance.now() - t0).toFixed(1)} ms`);

const pubMap = new Map<string, PublicKeyRecord>([
  [sigLattice.publicKey.keyId, sigLattice.publicKey],
  [sigHash.publicKey.keyId, sigHash.publicKey],
]);

// Verifiers use the standard NodeCryptoProvider; no KMS access is needed to verify.
const verified = await verify("payout-batch-2026-12-03", bundle, {
  resolveKey: (id) => pubMap.get(id),
  policy,
  expectedContext: "kms.demo.v1",
});
console.log("KMS-signed dual-family bundle verified offline:", verified.ok);

// Anyone can seal to the KMS-held public keys without KMS access.
const env = await seal("secret-customer-token", {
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

if (!verified.ok || Buffer.from(opened.plaintext).toString("utf8") !== "secret-customer-token") {
  process.exitCode = 1;
}
