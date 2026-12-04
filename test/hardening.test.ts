import * as assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import {
  CounterpoiseCryptoError,
  CounterpoisePolicyError,
  Keyring,
  NodeCryptoProvider,
  POLICY_PRESETS,
  compareLex,
  createPolicy,
  open,
  seal,
  sign,
  signBatch,
  validateEnvelopeStructure,
  validateProofStructure,
  verify,
  verifyInclusion,
  verifyInclusionWithVerifiedRoot,
  verifyRoot,
  type BuiltinPolicyPresetName,
  type DirectSignatureBundle,
  type EncryptedEnvelope,
  type MerkleInclusionProof,
  type MerkleRootBundle,
} from "../dist/index.js";

const vectorFile = (name: string): unknown =>
  JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url), "utf8"));

/** Resolve "file.json#a.b.c" against the vectors directory. */
function resolveKeys(ref: string): unknown {
  const [file, path] = ref.split("#") as [string, string];
  let node = vectorFile(file) as Record<string, unknown>;
  for (const part of path.split(".")) node = node[part] as Record<string, unknown>;
  return node;
}

interface RejectCase {
  readonly id: string;
  readonly operation: "verify" | "open" | "verifyInclusion";
  readonly layer: "structure" | "binding" | "crypto" | "policy";
  readonly keys: string;
  readonly policyPreset: BuiltinPolicyPresetName;
  readonly payloadUtf8?: string;
  readonly expectedContext: string;
  readonly expectedItemId?: string;
  readonly artifact?: unknown;
  readonly rootBundle?: MerkleRootBundle;
  readonly proof?: MerkleInclusionProof;
}

describe("cp.v1 reject vectors", () => {
  const { cases } = vectorFile("cp-v1-reject-vectors.json") as { cases: RejectCase[] };

  it("ships at least one case per layer", () => {
    for (const layer of ["structure", "binding", "crypto", "policy"]) {
      assert.ok(cases.some((c) => c.layer === layer), `no ${layer} case`);
    }
  });

  for (const c of cases) {
    it(`rejects ${c.id}`, async () => {
      const policy = POLICY_PRESETS[c.policyPreset];
      if (c.operation === "verify") {
        const ring = Keyring.fromSerializedPublicKeys(resolveKeys(c.keys) as never);
        const res = await verify(c.payloadUtf8!, c.artifact as DirectSignatureBundle, {
          resolveKey: ring,
          policy,
          expectedContext: c.expectedContext,
        });
        assert.equal(res.ok, false);
        if (c.layer === "policy") assert.equal(res.cryptoValid, true);
      } else if (c.operation === "open") {
        const ring = Keyring.fromSerializedPrivateKeys(resolveKeys(c.keys) as never);
        await assert.rejects(
          () => open(c.artifact as EncryptedEnvelope, { resolveKey: ring, policy, expectedContext: c.expectedContext }),
          c.layer === "policy" ? CounterpoisePolicyError : CounterpoiseCryptoError,
        );
      } else {
        const ring = Keyring.fromSerializedPublicKeys(resolveKeys(c.keys) as never);
        const res = await verifyInclusion(c.payloadUtf8!, c.proof!, c.rootBundle!, {
          resolveKey: ring,
          policy,
          expectedContext: c.expectedContext,
          expectedItemId: c.expectedItemId!,
        });
        assert.equal(res.ok, false);
      }
    });
  }
});

const ring = new Keyring();
const kEd = ring.generate("ed25519", "ed");
const kMl87 = ring.generate("ml-dsa-87", "mldsa87");
const kSlh = ring.generate("slh-dsa-sha2-128s", "slh128s");
const kX = ring.generate("x25519", "x25519");
const kP384 = ring.generate("ecdh-p384", "p384");
const kKem512 = ring.generate("ml-kem-512", "mlkem512");
const kKem1024 = ring.generate("ml-kem-1024", "mlkem1024");

describe("cnsa-2.0 admits only CNSA 2.0 algorithms", () => {
  it("refuses a CNSA algorithm paired with a non-CNSA one, for signatures and envelopes", async () => {
    const cnsa = POLICY_PRESETS["cnsa-2.0"];
    await assert.rejects(
      () => sign("m", { signers: [kMl87.privateKey, kSlh.privateKey], policy: cnsa }),
      (err: unknown) =>
        err instanceof CounterpoisePolicyError &&
        err.evaluation.violations.some((v) => v.code === "NON_CNSA2_PRESENT"),
    );
    await assert.rejects(
      () => seal("s", { recipients: [kKem1024.publicKey, kKem512.publicKey], policy: cnsa }),
      CounterpoisePolicyError,
    );
    const ok = await sign("m", { signers: [kMl87.privateKey], policy: cnsa });
    assert.equal((await verify("m", ok, { resolveKey: ring, policy: cnsa, expectedContext: "" })).ok, true);
  });
});

describe("audit mode never creates non-compliant artifacts", () => {
  it("refuses sign() and seal() that only an audit-mode policy would let through", async () => {
    const auditCnsa = createPolicy({ extends: "cnsa-2.0", mode: "audit" });
    await assert.rejects(() => sign("m", { signers: [kEd.privateKey], policy: auditCnsa }), CounterpoisePolicyError);
    await assert.rejects(() => seal("s", { recipients: [kX.publicKey], policy: auditCnsa }), CounterpoisePolicyError);
  });
});

describe("removing a distrusted key does not reject co-signed bundles", () => {
  const onlyLattice = (keyId: string) => (keyId === "mldsa87" ? kMl87.publicKey : undefined);

  it("skips a distrusted signer whose key the verifier no longer holds", async () => {
    const bundle = await sign("m", {
      signers: [kEd.privateKey, kMl87.privateKey],
      policy: POLICY_PRESETS["legacy-2025"],
      context: "app.v1",
    });
    const res = await verify("m", bundle, {
      resolveKey: onlyLattice,
      policy: POLICY_PRESETS["ecc256-sunset"],
      expectedContext: "app.v1",
    });
    assert.equal(res.ok, true);
    assert.equal(res.cryptoValid, true);
    const ed = res.signatures.find((s) => s.keyId === "ed")!;
    assert.equal(ed.skipped, true);
    assert.equal(ed.cryptographicallyValid, false);
    assert.deepEqual(res.policy?.trustedAlgorithms, ["ml-dsa-87"]);
    assert.ok(res.policy?.warnings.some((w) => w.code === "DISTRUSTED_ALGORITHM"));
  });

  it("still fails when the missing key's algorithm is trusted, or nothing else verifies", async () => {
    const bundle = await sign("m", {
      signers: [kEd.privateKey, kMl87.privateKey],
      policy: POLICY_PRESETS["legacy-2025"],
      context: "app.v1",
    });
    const trusted = await verify("m", bundle, {
      resolveKey: onlyLattice,
      policy: POLICY_PRESETS["legacy-2025"],
      expectedContext: "app.v1",
    });
    assert.equal(trusted.ok, false);
    assert.match(trusted.reason ?? "", /not found/);

    const edOnly = await sign("m", { signers: [kEd.privateKey], policy: POLICY_PRESETS["legacy-2025"], context: "app.v1" });
    const none = await verify("m", edOnly, {
      resolveKey: () => undefined,
      policy: POLICY_PRESETS["ecc256-sunset"],
      expectedContext: "app.v1",
    });
    assert.equal(none.ok, false);
    assert.ok(none.policy?.violations.some((v) => v.code === "NO_TRUSTED_ALGORITHM"));
  });

  it("keeps stripping protection: the skipped signer cannot be removed", async () => {
    const bundle = await sign("m", {
      signers: [kEd.privateKey, kMl87.privateKey],
      policy: POLICY_PRESETS["legacy-2025"],
      context: "app.v1",
    });
    const stripped = { ...bundle, signatures: bundle.signatures.filter((s) => s.keyId !== "ed") };
    const res = await verify("m", stripped, {
      resolveKey: onlyLattice,
      policy: POLICY_PRESETS["ecc256-sunset"],
      expectedContext: "app.v1",
    });
    assert.equal(res.ok, false);
    assert.equal(res.cryptoValid, false);
  });
});

describe("Merkle batch hardening", () => {
  it("returns a proof for an item named __proto__", async () => {
    const batch = await signBatch(
      [
        { itemId: "__proto__", payload: "P" },
        { itemId: "b.bin", payload: "B" },
      ],
      { signers: [kMl87.privateKey], policy: POLICY_PRESETS["legacy-2025"], context: "rel.v1" },
    );
    assert.ok(Object.keys(batch.proofs).includes("__proto__"));
    const res = await verifyInclusion("P", batch.proofs["__proto__"]!, batch.rootBundle, {
      resolveKey: ring,
      policy: POLICY_PRESETS["legacy-2025"],
      expectedContext: "rel.v1",
      expectedItemId: "__proto__",
    });
    assert.equal(res.ok, true);
  });

  it("accepts only the exact object verifyRoot() returned", async () => {
    const policy = POLICY_PRESETS["legacy-2025"];
    const batch = await signBatch([{ itemId: "a.bin", payload: "A" }], {
      signers: [kMl87.privateKey],
      policy,
      context: "rel.v1",
    });
    const root = await verifyRoot(batch.rootBundle, { resolveKey: ring, policy, expectedContext: "rel.v1" });
    const proof = batch.proofs["a.bin"]!;
    assert.equal(verifyInclusionWithVerifiedRoot("A", proof, root, { expectedItemId: "a.bin" }).ok, true);
    assert.equal(verifyInclusionWithVerifiedRoot("A", proof, { ...root }, { expectedItemId: "a.bin" }).ok, false);
    const forged = { ok: true, cryptoValid: true, context: "rel.v1", declaredPolicyId: "", signatures: [], rootDigest: root.rootDigest, treeSize: 1 };
    assert.equal(verifyInclusionWithVerifiedRoot("A", proof, forged as never, { expectedItemId: "a.bin" }).ok, false);
  });

  it("orders item IDs by UTF-8 bytes, not UTF-16 code units", async () => {
    const halfwidth = "｡"; // UTF-8 EF BD A1
    const emoji = "\u{1F600}"; // UTF-8 F0 9F 98 80, but UTF-16 starts with D83D < FF61
    assert.ok(compareLex(halfwidth, emoji) < 0);
    assert.ok(halfwidth > emoji, "JavaScript's default order disagrees, which is the point");
    const batch = await signBatch(
      [
        { itemId: emoji, payload: "E" },
        { itemId: halfwidth, payload: "H" },
      ],
      { signers: [kMl87.privateKey], policy: POLICY_PRESETS["legacy-2025"], context: "rel.v1" },
    );
    assert.equal(batch.proofs[halfwidth]!.leafIndex, 0);
    assert.equal(batch.proofs[emoji]!.leafIndex, 1);
  });
});

describe("envelope grant selection", () => {
  it("falls back to another of the opener's grants when the preferred one is refused", async () => {
    const legacy = POLICY_PRESETS["legacy-2025"];
    const env = await seal("s", {
      grants: [
        { grantId: "revoked-pq", recipients: [kKem1024.publicKey] },
        { grantId: "classical", recipients: [kP384.publicKey] },
      ],
      policy: legacy,
      context: "app.v1",
    });
    const auditPolicy = createPolicy({
      extends: "legacy-2025",
      mode: "audit",
      revokedKeyIds: ["mlkem1024"],
      decryption: { requireQuantumResistant: true },
    });
    const opened = await open(env, { resolveKey: ring, policy: auditPolicy, expectedContext: "app.v1" });
    assert.equal(opened.matchedGrantId, "classical");
    assert.equal(opened.policy.compliant, false);
  });
});

describe("classical KEM edge cases", () => {
  const provider = new NodeCryptoProvider();

  it("rejects an all-zero X25519 shared secret (small-order public key)", () => {
    const zeroPointSpki = Buffer.concat([Buffer.from("302a300506032b656e032100", "hex"), Buffer.alloc(32)]);
    assert.throws(() => provider.decapsulate("x25519", kX.privateKey.privateKeyDer, zeroPointSpki));
    assert.throws(() => provider.encapsulate("x25519", zeroPointSpki));
  });

  it("always returns 48-byte P-384 shared secrets, keeping leading zero bytes", () => {
    let sawLeadingZero = false;
    for (let i = 0; i < 600; i++) {
      const { enc, sharedSecret } = provider.encapsulate("ecdh-p384", kP384.publicKey.publicKeyDer);
      assert.equal(sharedSecret.byteLength, 48);
      const again = provider.decapsulate("ecdh-p384", kP384.privateKey.privateKeyDer, enc);
      assert.deepEqual(again, sharedSecret);
      if (sharedSecret[0] === 0) sawLeadingZero = true;
    }
    // ~90% likely over 600 draws; when it happens it proves padding is kept.
    if (!sawLeadingZero) console.log("note: no leading-zero P-384 secret drawn this run");
  });
});

/** Deterministic xorshift PRNG so fuzz failures reproduce. */
function prng(seed: number): () => number {
  let s = seed >>> 0 || 1;
  return () => {
    s ^= s << 13;
    s ^= s >>> 17;
    s ^= s << 5;
    return (s >>> 0) / 0x100000000;
  };
}

function mutateJson(value: unknown, rand: () => number): unknown {
  const text = JSON.stringify(value);
  const choice = Math.floor(rand() * 4);
  const pos = Math.floor(rand() * text.length);
  if (choice === 0) {
    // Flip a character, then fall back to the original if the result is not JSON.
    const chars = "AZaz09-_\"{}[],:0123456789tfn";
    const mutated = text.slice(0, pos) + chars[Math.floor(rand() * chars.length)] + text.slice(pos + 1);
    try {
      return JSON.parse(mutated);
    } catch {
      return null;
    }
  }
  const obj = JSON.parse(text) as Record<string, unknown>;
  const keys = Object.keys(obj);
  const key = keys[Math.floor(rand() * keys.length)]!;
  if (choice === 1) delete obj[key];
  else if (choice === 2) obj[key] = [null, 0, -1, 2 ** 40, "", [], {}, true][Math.floor(rand() * 8)];
  else obj[key] = JSON.parse(JSON.stringify(obj[key] ?? null));
  return obj;
}

describe("structural fuzzing", () => {
  const vectors = vectorFile("cp-v1-conformance.json") as {
    signingVector: { payloadUtf8: string; expectedContext: string; publicKeys: never; bundle: DirectSignatureBundle };
    envelopeVector: { expectedContext: string; privateKeys: never; envelope: EncryptedEnvelope };
  };
  const merkleVectors = vectorFile("cp-v1-merkle-conformance.json") as { proofs: Record<string, MerkleInclusionProof> };
  const policy = POLICY_PRESETS["multi-family-hedged"];
  const sigRing = Keyring.fromSerializedPublicKeys(vectors.signingVector.publicKeys);
  const envRing = Keyring.fromSerializedPrivateKeys(vectors.envelopeVector.privateKeys);

  it("never throws from validators and never accepts a changed bundle or envelope", async () => {
    const rand = prng(0xc0ffee);
    const original = JSON.stringify(vectors.signingVector.bundle);
    // An envelope's policyId and createdAt are informational and not authenticated (SPEC 6.1),
    // so a mutation that only touches them is not a change the opener must detect.
    const authenticatedPart = (e: unknown): string => {
      if (!e || typeof e !== "object" || Array.isArray(e)) return JSON.stringify(e);
      const { policyId: _p, createdAt: _c, ...rest } = e as Record<string, unknown>;
      return JSON.stringify(rest);
    };
    const originalEnv = authenticatedPart(vectors.envelopeVector.envelope);
    const proof = Object.values(merkleVectors.proofs)[0]!;
    for (let i = 0; i < 300; i++) {
      const mProof = mutateJson(proof, rand);
      assert.equal(typeof validateProofStructure(mProof), "boolean");
      const mEnv = mutateJson(vectors.envelopeVector.envelope, rand);
      assert.equal(typeof validateEnvelopeStructure(mEnv), "boolean");

      const mBundle = mutateJson(vectors.signingVector.bundle, rand);
      if (JSON.stringify(mBundle) !== original) {
        const res = await verify(vectors.signingVector.payloadUtf8, mBundle as DirectSignatureBundle, {
          resolveKey: sigRing,
          policy,
          expectedContext: vectors.signingVector.expectedContext,
        }).catch((err: unknown) => {
          // Only library errors are acceptable, never a TypeError from malformed input.
          assert.ok(err instanceof CounterpoiseCryptoError || err instanceof CounterpoisePolicyError, String(err));
          return { ok: false };
        });
        assert.equal(res.ok, false, `mutation ${i} verified: ${JSON.stringify(mBundle)}`);
      }
      if (authenticatedPart(mEnv) !== originalEnv) {
        await assert.rejects(
          () =>
            open(mEnv as EncryptedEnvelope, {
              resolveKey: envRing,
              policy,
              expectedContext: vectors.envelopeVector.expectedContext,
            }),
          (err: unknown) => err instanceof CounterpoiseCryptoError || err instanceof CounterpoisePolicyError,
          `mutation ${i} opened: ${JSON.stringify(mEnv).slice(0, 300)}`,
        );
      }
    }
  });
});
