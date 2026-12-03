import * as assert from "node:assert/strict";
import { setTimeout as delay } from "node:timers/promises";
import { describe, it } from "node:test";
import {
  CounterpoisePolicyError,
  Keyring,
  NodeCryptoProvider,
  POLICY_PRESETS,
  createPolicy,
  evaluateArtifact,
  evaluatePolicy,
  getDistinctAssumptionClasses,
  getDistinctQuantumResistantClasses,
  open,
  seal,
  sign,
  signBatch,
  verify,
  verifyInclusion,
  verifyRoot,
  type CryptoProvider,
  type KemAlgorithmId,
  type SigAlgorithmId,
} from "../dist/index.js";

const ring = new Keyring();
const kEd = ring.generate("ed25519", "ed");
const kP384Sig = ring.generate("ecdsa-p384", "p384-sig");
const kMl = ring.generate("ml-dsa-87", "mldsa87");
const kSlh = ring.generate("slh-dsa-sha2-128f", "slh128f");
const kX = ring.generate("x25519", "x25519");
const kP384Kem = ring.generate("ecdh-p384", "p384-kem");
const kKem768 = ring.generate("ml-kem-768", "mlkem768");
const kKem1024 = ring.generate("ml-kem-1024", "mlkem1024");

describe("revocation is non-overridable in audit mode (I-11)", () => {
  const auditRevoked = createPolicy({
    extends: "legacy-2025",
    mode: "audit",
    revokedKeyIds: ["ed", "x25519"],
  });

  it("blocks sign, verify, seal, and open with a revoked key even in audit mode", async () => {
    await assert.rejects(
      () => sign("m", { signers: [kEd.privateKey], policy: auditRevoked }),
      CounterpoisePolicyError,
    );
    const bundle = await sign("m", { signers: [kEd.privateKey], policy: POLICY_PRESETS["legacy-2025"] });
    const res = await verify("m", bundle, { resolveKey: ring, policy: auditRevoked });
    assert.equal(res.ok, false);
    assert.equal(res.policy?.allowed, false);
    assert.ok(res.policy?.violations.some((v) => v.code === "KEY_REVOKED"));

    await assert.rejects(
      () => seal("s", { recipients: [kX.publicKey], policy: auditRevoked }),
      CounterpoisePolicyError,
    );
    const env = await seal("s", { recipients: [kX.publicKey], policy: POLICY_PRESETS["legacy-2025"] });
    await assert.rejects(() => open(env, { resolveKey: ring, policy: auditRevoked }), CounterpoisePolicyError);
  });

  it("blocks not-yet-valid keys in audit mode but still allows ordinary violations", () => {
    const auditPolicy = createPolicy({ extends: "cnsa-2.0", mode: "audit", now: "2026-01-01T00:00:00Z" });
    const early = evaluatePolicy({
      operation: "sig",
      algorithms: ["ml-dsa-87"],
      policy: auditPolicy,
      keys: [{ keyId: "k", alg: "ml-dsa-87", notBefore: "2027-01-01T00:00:00Z" }],
      lifecycleStage: "sign",
    });
    assert.equal(early.allowed, false);

    const weak = evaluatePolicy({ operation: "sig", algorithms: ["ed25519"], policy: auditPolicy });
    assert.equal(weak.compliant, false);
    assert.equal(weak.allowed, true);
  });
});

describe("quantum-resistant assumption diversity (I-2)", () => {
  it("counts P-384 + ML-KEM-1024 as two assumption classes but one quantum-resistant class", () => {
    assert.equal(getDistinctAssumptionClasses(["ecdh-p384", "ml-kem-1024"]).length, 2);
    assert.deepEqual(getDistinctQuantumResistantClasses(["ecdh-p384", "ml-kem-1024"]), ["module-lattice"]);

    const res = evaluatePolicy({
      operation: "kem",
      algorithms: ["ecdh-p384", "ml-kem-1024"],
      policy: POLICY_PRESETS["multi-family-hedged"],
    });
    assert.equal(res.compliant, true);
    assert.deepEqual(res.trustedQuantumResistantClasses, ["module-lattice"]);
  });

  it("requires two quantum-resistant classes for multi-family-hedged signatures", () => {
    const classicalPlusLattice = evaluatePolicy({
      operation: "sig",
      algorithms: ["ecdsa-p384", "ml-dsa-87"],
      policy: POLICY_PRESETS["multi-family-hedged"],
    });
    assert.equal(classicalPlusLattice.allowed, false);
    assert.ok(
      classicalPlusLattice.violations.some((v) => v.code === "INSUFFICIENT_QUANTUM_RESISTANT_DIVERSITY"),
    );

    const latticePlusHash = evaluatePolicy({
      operation: "sig",
      algorithms: ["ml-dsa-87", "slh-dsa-sha2-128f"],
      policy: POLICY_PRESETS["multi-family-hedged"],
    });
    assert.equal(latticePlusHash.allowed, true);
  });

  it("lets custom policies demand two PQ KEM classes, which no registered KEM pair can meet yet", () => {
    const strict = createPolicy({
      extends: "multi-family-hedged",
      encryption: { minDistinctQuantumResistantClasses: 2 },
    });
    const res = evaluatePolicy({ operation: "kem", algorithms: ["ecdh-p384", "ml-kem-1024"], policy: strict });
    assert.equal(res.allowed, false);
    assert.ok(res.violations.some((v) => v.code === "INSUFFICIENT_QUANTUM_RESISTANT_DIVERSITY"));
  });
});

describe("distrusted assumption classes: emergency failover without re-signing (I-12)", () => {
  const emergency = POLICY_PRESETS["hash-only-emergency"];

  it("keeps hedged ML-DSA + SLH-DSA bundles verifying on the SLH-DSA leg", async () => {
    const hedged = await sign("release", {
      signers: [kMl.privateKey, kSlh.privateKey],
      policy: POLICY_PRESETS["multi-family-hedged"],
      context: "rel",
    });
    const res = await verify("release", hedged, { resolveKey: ring, policy: emergency, expectedContext: "rel" });
    assert.equal(res.ok, true);
    assert.deepEqual(res.policy?.trustedAlgorithms, ["slh-dsa-sha2-128f"]);
    assert.ok(res.policy?.warnings.some((w) => w.code === "DISTRUSTED_ALGORITHM" && w.algorithm === "ml-dsa-87"));
    assert.equal(res.policy?.needsUpgrade, true);
    assert.equal(res.policy?.recommendedAction, "resign");
  });

  it("still verifies the distrusted signature cryptographically (tampering and stripping fail)", async () => {
    const hedged = await sign("release", {
      signers: [kMl.privateKey, kSlh.privateKey],
      policy: POLICY_PRESETS["multi-family-hedged"],
    });
    const mlIndex = hedged.signatures.findIndex((s) => s.alg === "ml-dsa-87");
    const tampered = {
      ...hedged,
      signatures: hedged.signatures.map((s, i) =>
        i === mlIndex ? { ...s, sig: (s.sig[0] === "A" ? "B" : "A") + s.sig.slice(1) } : s,
      ),
    };
    const tamperedRes = await verify("release", tampered, { resolveKey: ring, policy: emergency });
    assert.equal(tamperedRes.ok, false);
    assert.equal(tamperedRes.cryptoValid, false);

    const stripped = { ...hedged, signatures: hedged.signatures.filter((s) => s.alg !== "ml-dsa-87") };
    const strippedRes = await verify("release", stripped, { resolveKey: ring, policy: emergency });
    assert.equal(strippedRes.ok, false);
  });

  it("rejects lattice-only bundles and lattice signing under the emergency preset", async () => {
    const latticeOnly = await sign("x", { signers: [kMl.privateKey], policy: POLICY_PRESETS["cnsa-2.0"] });
    const res = await verify("x", latticeOnly, { resolveKey: ring, policy: emergency });
    assert.equal(res.ok, false);
    assert.ok(res.policy?.violations.some((v) => v.code === "NO_TRUSTED_ALGORITHM"));

    await assert.rejects(
      () => sign("x", { signers: [kMl.privateKey, kSlh.privateKey], policy: emergency }),
      CounterpoisePolicyError,
    );
  });

  it("keeps existing Merkle roots and inclusion proofs valid before any resignRoot()", async () => {
    const batch = await signBatch(
      [
        { itemId: "a.bin", payload: "A" },
        { itemId: "b.bin", payload: "B" },
      ],
      { signers: [kMl.privateKey, kSlh.privateKey], policy: POLICY_PRESETS["multi-family-hedged"] },
    );
    const root = await verifyRoot(batch.rootBundle, { resolveKey: ring, policy: emergency });
    assert.equal(root.ok, true);
    const inc = await verifyInclusion("B", batch.proofs["b.bin"]!, batch.rootBundle, {
      resolveKey: ring,
      policy: emergency,
      expectedItemId: "b.bin",
    });
    assert.equal(inc.ok, true);
  });

  it("recommends reseal when every quantum-resistant KEM component is distrusted", () => {
    const latticeDistrust = createPolicy({
      extends: "legacy-2025",
      decryption: { distrustedAssumptionClasses: ["module-lattice"] },
    });
    const res = evaluatePolicy({
      operation: "kem",
      algorithms: ["ecdh-p384", "ml-kem-1024"],
      policy: latticeDistrust,
      lifecycleStage: "open",
    });
    assert.equal(res.allowed, true);
    assert.equal(res.recommendedAction, "reseal");
  });
});

describe("stage-aware transition preset (nsa-dec2026-transition)", () => {
  const transition = POLICY_PRESETS["nsa-dec2026-transition"];

  it("blocks NEW classical-only signatures and envelopes but allows PQ hybrids", async () => {
    await assert.rejects(() => sign("m", { signers: [kEd.privateKey], policy: transition }), CounterpoisePolicyError);
    await assert.rejects(() => seal("s", { recipients: [kX.publicKey], policy: transition }), CounterpoisePolicyError);

    const hybridSig = await sign("m", { signers: [kEd.privateKey, kMl.privateKey], policy: transition });
    assert.equal(hybridSig.signatures.length, 2);
    const hybridEnv = await seal("s", { recipients: [kX.publicKey, kKem768.publicKey], policy: transition });
    const opened = await open(hybridEnv, { resolveKey: ring, policy: transition });
    assert.equal(Buffer.from(opened.plaintext).toString("utf8"), "s");
    assert.equal(opened.policy.recommendedAction, "rewrap");
  });

  it("distrusts ecc-256-only signatures on verify but accepts trusted co-signers", async () => {
    const legacy = await sign("m", { signers: [kEd.privateKey], policy: POLICY_PRESETS["legacy-2025"] });
    const legacyRes = await verify("m", legacy, { resolveKey: ring, policy: transition });
    assert.equal(legacyRes.ok, false);
    assert.equal(legacyRes.cryptoValid, true);
    assert.equal(evaluateArtifact(legacy, transition).allowed, false);

    const p384 = await sign("m", { signers: [kP384Sig.privateKey], policy: POLICY_PRESETS["legacy-2025"] });
    assert.equal((await verify("m", p384, { resolveKey: ring, policy: transition })).ok, true);

    const coSigned = await sign("m", { signers: [kEd.privateKey, kMl.privateKey], policy: transition });
    const coRes = await verify("m", coSigned, { resolveKey: ring, policy: transition });
    assert.equal(coRes.ok, true);
    assert.deepEqual(coRes.policy?.trustedAlgorithms, ["ml-dsa-87"]);
  });

  it("still opens existing X25519-only envelopes with a reseal recommendation", async () => {
    const env = await seal("archive", { recipients: [kX.publicKey], policy: POLICY_PRESETS["legacy-2025"] });
    const opened = await open(env, { resolveKey: ring, policy: transition });
    assert.equal(opened.policy.needsUpgrade, true);
    assert.equal(opened.policy.recommendedAction, "reseal");
  });

  it("lets operators explicitly opt back into warn-only legacy verification", async () => {
    const lenient = createPolicy({
      extends: "nsa-dec2026-transition",
      verification: { distrustedFamilies: [], deprecatedFamilies: ["ecc-256"] },
    });
    const legacy = await sign("m", { signers: [kEd.privateKey], policy: POLICY_PRESETS["legacy-2025"] });
    const res = await verify("m", legacy, { resolveKey: ring, policy: lenient });
    assert.equal(res.ok, true);
    assert.ok(res.policy?.warnings.some((w) => w.code === "DEPRECATED_FAMILY"));
    // Creation-side rules are inherited unchanged
    await assert.rejects(() => sign("m", { signers: [kEd.privateKey], policy: lenient }), CounterpoisePolicyError);
  });
});

describe("asynchronous CryptoProvider (remote KMS / HSM)", () => {
  it("awaits Promise-returning sign and decapsulate calls", async () => {
    const local = new NodeCryptoProvider();
    const vault = new Map([
      [kMl.keyId, kMl.privateKey.privateKeyDer],
      [kKem1024.keyId, kKem1024.privateKey.privateKeyDer],
    ]);
    let remoteCalls = 0;
    const remote: CryptoProvider = {
      name: "async-remote",
      generateKeyPair: local.generateKeyPair.bind(local),
      async sign(alg: SigAlgorithmId, transcript: Uint8Array, _der: Uint8Array, keyId?: string) {
        await delay(5);
        remoteCalls++;
        return local.sign(alg, transcript, vault.get(keyId!)!);
      },
      async verify(alg, transcript, pk, sig) {
        await delay(1);
        return local.verify(alg, transcript, pk, sig);
      },
      async encapsulate(alg, pk) {
        await delay(1);
        return local.encapsulate(alg, pk);
      },
      async decapsulate(alg: KemAlgorithmId, _der: Uint8Array, enc: Uint8Array, keyId?: string) {
        await delay(5);
        remoteCalls++;
        return local.decapsulate(alg, vault.get(keyId!)!, enc);
      },
      sha3_256: local.sha3_256.bind(local),
      hkdfSha384: local.hkdfSha384.bind(local),
      aes256GcmSeal: local.aes256GcmSeal.bind(local),
      aes256GcmOpen: local.aes256GcmOpen.bind(local),
      randomBytes: local.randomBytes.bind(local),
    };

    const handle = { ...kMl.privateKey, privateKeyDer: new Uint8Array(0) };
    const bundle = await sign("kms", { signers: [handle], policy: POLICY_PRESETS["cnsa-2.0"], provider: remote });
    const ver = await verify("kms", bundle, { resolveKey: ring, policy: POLICY_PRESETS["cnsa-2.0"], provider: remote });
    assert.equal(ver.ok, true);

    const env = await seal("secret", {
      recipients: [kKem1024.publicKey],
      policy: POLICY_PRESETS["cnsa-2.0"],
      provider: remote,
    });
    const kemHandle = { ...kKem1024.privateKey, privateKeyDer: new Uint8Array(0) };
    const opened = await open(env, {
      resolveKey: () => kemHandle,
      policy: POLICY_PRESETS["cnsa-2.0"],
      provider: remote,
    });
    assert.equal(Buffer.from(opened.plaintext).toString("utf8"), "secret");
    assert.equal(remoteCalls, 2);
  });
});
