import * as assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  CounterpoisePolicyError,
  Keyring,
  POLICY_PRESETS,
  inspect,
  resign,
  sign,
  verify,
  type SignatureBundle,
} from "../dist/index.js";

describe("multi-family signing (cp.sig.v1)", () => {
  const ring = new Keyring();
  const kEd = ring.generate("ed25519", "ed-1");
  const kP256 = ring.generate("ecdsa-p256", "p256-1");
  const kP384 = ring.generate("ecdsa-p384", "p384-1");
  const kMlDsa65 = ring.generate("ml-dsa-65", "mldsa65-1");
  const kMlDsa87 = ring.generate("ml-dsa-87", "mldsa87-1");
  const kSlh128s = ring.generate("slh-dsa-sha2-128s", "slh128s-1");
  const kSlh128f = ring.generate("slh-dsa-sha2-128f", "slh128f-1");

  const payload = "counterpoise canonical signing test payload";

  it("signs and verifies across classical, lattice, and hash-based algorithms", async () => {
    const permissive = POLICY_PRESETS["legacy-2025"];
    for (const kp of [kEd, kP256, kP384, kMlDsa65, kMlDsa87, kSlh128s, kSlh128f]) {
      const bundle = await sign(payload, {
        signers: [kp.privateKey],
        policy: permissive,
        context: "test.roundtrip",
      });
      const res = await verify(payload, bundle, {
        resolveKey: ring,
        policy: permissive,
        expectedContext: "test.roundtrip",
      });
      assert.equal(res.ok, true, `Failed roundtrip for ${kp.alg}: ${res.reason}`);
      assert.equal(res.cryptoValid, true);
    }
  });

  it("signs and verifies dual-family ML-DSA-87 + SLH-DSA-128f under multi-family-hedged", async () => {
    const policy = POLICY_PRESETS["multi-family-hedged"];
    // Intentionally pass signers in reverse order to verify canonical sorting
    const bundle = await sign(payload, {
      signers: [kSlh128f.privateKey, kMlDsa87.privateKey],
      policy,
      context: "release.v1",
    });

    assert.deepEqual(
      bundle.signatures.map((s) => s.alg),
      ["ml-dsa-87", "slh-dsa-sha2-128f"],
    );

    const info = inspect(bundle);
    assert.deepEqual(info.assumptionClasses, ["module-lattice", "hash-function"]);
    assert.equal(info.allQuantumResistant, true);

    const res = await verify(payload, bundle, {
      resolveKey: ring,
      policy,
      expectedContext: "release.v1",
    });
    assert.equal(res.ok, true);
    assert.equal(res.policy?.compliant, true);
  });

  it("blocks non-compliant signing upfront in enforce mode", async () => {
    await assert.rejects(
      () => sign(payload, {
          signers: [kEd.privateKey],
          policy: POLICY_PRESETS["cnsa-2.0"],
        }),
      CounterpoisePolicyError,
    );
  });

  it("defeats signature-stripping attacks even under a permissive verifier policy", async () => {
    const bundle = await sign(payload, {
      signers: [kMlDsa87.privateKey, kSlh128f.privateKey],
      policy: POLICY_PRESETS["multi-family-hedged"],
      context: "release.v1",
    });

    // Attacker strips the SLH-DSA signature, leaving only ML-DSA-87
    const stripped: SignatureBundle = {
      ...bundle,
      signatures: [bundle.signatures[0]!],
    };

    // Even under legacy-2025 (which would allow standalone ML-DSA-87),
    // transcript binding MUST invalidate the remaining signature!
    const res = await verify(payload, stripped, {
      resolveKey: ring,
      policy: POLICY_PRESETS["legacy-2025"],
      expectedContext: "release.v1",
    });
    assert.equal(res.ok, false);
    assert.equal(res.cryptoValid, false);
  });

  it("defeats header tampering, context replay, payload tampering, and policy-ID spoofing", async () => {
    const bundle = await sign(payload, {
      signers: [kMlDsa87.privateKey],
      policy: POLICY_PRESETS["cnsa-2.0"],
      context: "webhook.v1",
    });

    // Context mismatch
    const wrongCtx = await verify(payload, bundle, {
      resolveKey: ring,
      policy: POLICY_PRESETS["cnsa-2.0"],
      expectedContext: "firmware.v1",
    });
    assert.equal(wrongCtx.ok, false);

    // Tampered createdAt bound in transcript
    const tamperedHeader: SignatureBundle = {
      ...bundle,
      createdAt: "2020-01-01T00:00:00.000Z",
    };
    const badHeader = await verify(payload, tamperedHeader, {
      resolveKey: ring,
      policy: POLICY_PRESETS["cnsa-2.0"],
      expectedContext: "webhook.v1",
    });
    assert.equal(badHeader.ok, false);
    assert.equal(badHeader.cryptoValid, false);

    // Payload tampering
    const badPayload = await verify(payload + "!", bundle, {
      resolveKey: ring,
      policy: POLICY_PRESETS["cnsa-2.0"],
      expectedContext: "webhook.v1",
    });
    assert.equal(badPayload.ok, false);
    assert.equal(badPayload.cryptoValid, false);

    // Untrusted header policyId spoofing: Ed25519 bundle with spoofed cnsa-2.0 policyId
    const edBundle = await sign(payload, {
      signers: [kEd.privateKey],
      policy: POLICY_PRESETS["legacy-2025"],
      context: "webhook.v1",
    });
    const spoofedRes = await verify(payload, edBundle, {
      resolveKey: ring,
      policy: POLICY_PRESETS["cnsa-2.0"],
      expectedContext: "webhook.v1",
    });
    assert.equal(spoofedRes.ok, false);
    assert.equal(spoofedRes.cryptoValid, true);
    assert.equal(spoofedRes.policy?.compliant, false);
  });

  it("rejects unsorted signatures and padded base64url encodings", async () => {
    const bundle = await sign(payload, {
      signers: [kMlDsa87.privateKey, kSlh128f.privateKey],
      policy: POLICY_PRESETS["multi-family-hedged"],
    });
    const unsorted: SignatureBundle = {
      ...bundle,
      signatures: [bundle.signatures[1]!, bundle.signatures[0]!],
    };
    const res1 = await verify(payload, unsorted, { expectedContext: unsorted.context,
      resolveKey: ring,
      policy: POLICY_PRESETS["multi-family-hedged"],
    });
    assert.equal(res1.ok, false);

    const padded: SignatureBundle = {
      ...bundle,
      payloadDigest: bundle.payloadDigest + "=",
    };
    const res2 = await verify(payload, padded, { expectedContext: padded.context,
      resolveKey: ring,
      policy: POLICY_PRESETS["multi-family-hedged"],
    });
    assert.equal(res2.ok, false);
  });

  it("upgrades a legacy bundle via resign()", async () => {
    const legacy = await sign(payload, {
      signers: [kEd.privateKey],
      policy: POLICY_PRESETS["legacy-2025"],
      context: "audit.log",
    });
    // Under the transition preset, an Ed25519-only bundle is no longer trusted on verify:
    // a 256-bit-curve signature could be forged, and createdAt cannot prove it is old.
    const transitionRead = await verify(payload, legacy, {
      resolveKey: ring,
      policy: POLICY_PRESETS["ecc256-sunset"],
      expectedContext: "audit.log",
    });
    assert.equal(transitionRead.ok, false);
    assert.ok(transitionRead.policy?.violations.some((v) => v.code === "NO_TRUSTED_ALGORITHM"));

    // The publisher vouches for its own legacy artifacts by reading them under legacy-2025.
    const upgraded = await resign(payload, legacy, {
      resolveKey: ring,
      readPolicy: POLICY_PRESETS["legacy-2025"],
      targetPolicy: POLICY_PRESETS["multi-family-hedged"],
      newSigners: [kMlDsa87.privateKey, kSlh128f.privateKey],
      expectedContext: "audit.log",
    });
    const res = await verify(payload, upgraded, {
      resolveKey: ring,
      policy: POLICY_PRESETS["multi-family-hedged"],
      expectedContext: "audit.log",
    });
    assert.equal(res.ok, true);
    assert.equal(upgraded.context, "audit.log");
  });
});
