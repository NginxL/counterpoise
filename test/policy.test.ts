import * as assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  ALGORITHM_REGISTRY,
  POLICY_PRESETS,
  createPolicy,
  evaluatePolicy,
  getDistinctAssumptionClasses,
  listAlgorithms,
  type CounterpoiseAuditEvent,
} from "../dist/index.js";

describe("registry & assumption taxonomy", () => {
  it("distinguishes parameter families from mathematical assumption classes", () => {
    // P-256 and P-384 are distinct curve families, but share the same ECDLP assumption class
    assert.equal(ALGORITHM_REGISTRY["ecdsa-p256"].family, "ecc-256");
    assert.equal(ALGORITHM_REGISTRY["ecdsa-p384"].family, "ecc-384");
    assert.deepEqual(getDistinctAssumptionClasses(["ecdsa-p256", "ecdsa-p384"]), [
      "elliptic-curve-dlog",
    ]);

    // ML-DSA-87 + SLH-DSA are genuinely independent assumption classes
    assert.deepEqual(
      new Set(getDistinctAssumptionClasses(["ml-dsa-87", "slh-dsa-sha2-128s"])),
      new Set(["module-lattice", "hash-function"]),
    );
  });

  it("filters algorithms by CNSA 2.0 and quantum resistance", () => {
    const cnsa2 = listAlgorithms({ cnsa2Approved: true }).map((a) => a.id);
    assert.deepEqual(new Set(cnsa2), new Set(["ml-dsa-87", "ml-kem-1024"]));
  });
});

describe("policy evaluation engine", () => {
  it("rejects fake diversity (P-256 + P-384) under multi-family-hedged", () => {
    const res = evaluatePolicy({
      operation: "sig",
      algorithms: ["ecdsa-p256", "ecdsa-p384"],
      policy: POLICY_PRESETS["multi-family-hedged"],
    });
    assert.equal(res.compliant, false);
    assert.equal(res.allowed, false);
    const codes = res.violations.map((v) => v.code);
    assert.ok(codes.includes("INSUFFICIENT_ASSUMPTION_DIVERSITY"));
    assert.ok(codes.includes("MISSING_QUANTUM_RESISTANCE"));
    assert.ok(codes.includes("DISALLOWED_FAMILY"));
  });

  it("accepts orthogonal diversity (ML-DSA-87 + SLH-DSA-128s) under multi-family-hedged", () => {
    const res = evaluatePolicy({
      operation: "sig",
      algorithms: ["ml-dsa-87", "slh-dsa-sha2-128s"],
      policy: POLICY_PRESETS["multi-family-hedged"],
    });
    assert.equal(res.compliant, true);
    assert.equal(res.allowed, true);
    assert.equal(res.needsUpgrade, false);
    assert.equal(res.recommendedAction, "none");
  });

  it("deprecates ecc-256 in ecc256-sunset and recommends reseal for classical KEM", () => {
    const events: CounterpoiseAuditEvent[] = [];
    const policy = createPolicy({
      extends: "ecc256-sunset",
      onAuditEvent: (evt) => events.push(evt),
    });

    // Opening an existing X25519-only envelope still works, flagged for reseal
    const kemRes = evaluatePolicy({
      operation: "kem",
      algorithms: ["x25519"],
      policy,
      lifecycleStage: "open",
    });
    assert.equal(kemRes.compliant, true);
    assert.equal(kemRes.allowed, true);
    assert.equal(kemRes.needsUpgrade, true);
    assert.equal(kemRes.recommendedAction, "reseal");
    assert.equal(kemRes.warnings[0]?.code, "DEPRECATED_FAMILY");
    assert.equal(events.length, 1);

    // Hybrid X25519 + ML-KEM-768 has a quantum-resistant component -> rewrap suffices for deprecation cleanup
    const hybridRes = evaluatePolicy({
      operation: "kem",
      algorithms: ["x25519", "ml-kem-768"],
      policy,
      lifecycleStage: "open",
    });
    assert.equal(hybridRes.needsUpgrade, true);
    assert.equal(hybridRes.recommendedAction, "rewrap");
  });

  it("accepts non-compliant existing artifacts in audit mode while still reporting violations", () => {
    const auditCnsa = createPolicy({
      extends: "cnsa-2.0",
      mode: "audit",
    });
    const res = evaluatePolicy({
      operation: "sig",
      algorithms: ["ecdsa-p384"],
      policy: auditCnsa,
      lifecycleStage: "verify",
    });
    assert.equal(res.compliant, false);
    assert.equal(res.allowed, true);
    assert.equal(res.needsUpgrade, true);
    assert.equal(res.recommendedAction, "resign");
    assert.ok(res.violations.length > 0);
  });

  it("never allows creating a non-compliant artifact in audit mode", () => {
    const auditCnsa = createPolicy({ extends: "cnsa-2.0", mode: "audit" });
    for (const lifecycleStage of ["sign", undefined] as const) {
      const res = evaluatePolicy({
        operation: "sig",
        algorithms: ["ecdsa-p384"],
        policy: auditCnsa,
        ...(lifecycleStage !== undefined ? { lifecycleStage } : {}),
      });
      assert.equal(res.compliant, false);
      assert.equal(res.allowed, false);
    }
    const seal = evaluatePolicy({
      operation: "kem",
      algorithms: ["x25519"],
      policy: auditCnsa,
      lifecycleStage: "seal",
    });
    assert.equal(seal.allowed, false);
  });

  it("emits size-budget warnings when maxArtifactBytes is exceeded", () => {
    const policy = createPolicy({
      extends: "cnsa-2.0",
      signing: { maxArtifactBytes: 4096 },
    });
    const res = evaluatePolicy({
      operation: "sig",
      algorithms: ["ml-dsa-87"],
      policy,
      artifactBytes: 6400,
    });
    assert.equal(res.compliant, true);
    assert.ok(res.warnings.some((w) => w.code === "ARTIFACT_EXCEEDS_SIZE_BUDGET"));
  });

  it("enforces hash-only-emergency by rejecting module-lattice and accepting SLH-DSA", () => {
    const emergency = POLICY_PRESETS["hash-only-emergency"];
    const latticeRes = evaluatePolicy({
      operation: "sig",
      algorithms: ["ml-dsa-87"],
      policy: emergency,
    });
    assert.equal(latticeRes.allowed, false);
    assert.ok(latticeRes.violations.some((v) => v.code === "DISALLOWED_ASSUMPTION_CLASS"));
    assert.ok(latticeRes.violations.some((v) => v.code === "MISSING_REQUIRED_ASSUMPTION_CLASS"));

    const hashRes = evaluatePolicy({
      operation: "sig",
      algorithms: ["slh-dsa-sha2-128s"],
      policy: emergency,
    });
    assert.equal(hashRes.allowed, true);
    assert.equal(hashRes.compliant, true);
  });
});
