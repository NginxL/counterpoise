/**
 * Release Batch Signing Walkthrough (v0.2 mode: "merkle-inclusion")
 *
 * Demonstrates amortizing dual-family ML-DSA-87 + SLH-DSA-128s signing across
 * 100 release artifacts, verifying a single artifact from its ~500 B inclusion
 * proof, and failing over the entire 100-file release to hash-only-emergency
 * via resignRoot() with zero per-file proof churn.
 */
import {
  Keyring,
  POLICY_PRESETS,
  inspect,
  resignRoot,
  signBatch,
  verifyInclusion,
  verifyInclusionWithVerifiedRoot,
  verifyRoot,
  type BatchItem,
} from "../dist/index.js";

const ring = new Keyring();
const kMlDsa87 = ring.generate("ml-dsa-87", "release-mldsa87-2026");
const kSlh128s = ring.generate("slh-dsa-sha2-128s", "release-slh128s-2026");

const artifacts: BatchItem[] = Array.from({ length: 100 }, (_, i) => ({
  itemId: `dist/component-${String(i).padStart(3, "0")}.tar.gz`,
  payload: Buffer.alloc(4096, i & 0xff),
}));

console.log("=== 1. Sign 100 release artifacts ONCE with ML-DSA-87 + SLH-DSA-128s ===");
const t0 = performance.now();
const batch = await signBatch(artifacts, {
  signers: [kMlDsa87.privateKey, kSlh128s.privateKey],
  policy: POLICY_PRESETS["multi-family-hedged"],
  context: "release.v2.0.0",
});
const signMs = performance.now() - t0;

const rootBytes = Buffer.byteLength(JSON.stringify(batch.rootBundle), "utf8");
const sampleId = "dist/component-042.tar.gz";
const sampleProofBytes = Buffer.byteLength(JSON.stringify(batch.proofs[sampleId]), "utf8");
const allProofsBytes = Buffer.byteLength(JSON.stringify(batch.proofs), "utf8");

console.log(`Signed ${batch.treeSize} artifacts in ${signMs.toFixed(1)} ms`);
console.log(`Root bundle: ${rootBytes.toLocaleString("en-US")} B (${inspect(batch.rootBundle).assumptionClasses.join(" + ")})`);
console.log(`Sample proof (${sampleId}): ${sampleProofBytes} B | All 100 proofs: ${allProofsBytes.toLocaleString("en-US")} B`);
console.log(`Total batch signature footprint: ${(rootBytes + allProofsBytes).toLocaleString("en-US")} B (vs ~1,700,000 B direct)`);

console.log("\n=== 2. Verify a single artifact from its compact inclusion proof ===");
const oneShot = await verifyInclusion(
  Buffer.alloc(4096, 42),
  batch.proofs[sampleId]!,
  batch.rootBundle,
  {
    resolveKey: ring,
    policy: POLICY_PRESETS["multi-family-hedged"],
    expectedContext: "release.v2.0.0",
    expectedItemId: sampleId,
  },
);
console.log(`Single-file verification (${sampleId}): ok=${oneShot.ok}, inclusionValid=${oneShot.inclusionValid}, leafIndex=${oneShot.leafIndex}`);

console.log("\n=== 3. Verify all 100 artifacts with cached root verification ===");
const tv0 = performance.now();
const verifiedRoot = await verifyRoot(batch.rootBundle, {
  resolveKey: ring,
  policy: POLICY_PRESETS["multi-family-hedged"],
  expectedContext: "release.v2.0.0",
});
let verifiedCount = 0;
for (let i = 0; i < 100; i++) {
  const id = `dist/component-${String(i).padStart(3, "0")}.tar.gz`;
  const r = verifyInclusionWithVerifiedRoot(
    Buffer.alloc(4096, i & 0xff),
    batch.proofs[id]!,
    verifiedRoot,
    { expectedItemId: id },
  );
  if (r.ok) verifiedCount++;
}
console.log(`Verified ${verifiedCount}/100 artifacts in ${(performance.now() - tv0).toFixed(2)} ms total`);

console.log("\n=== 4. Emergency policy failover (hash-only-emergency) ===");
// Verifiers flip policy first: the existing hedged root keeps verifying on its SLH-DSA leg.
const hedgedUnderEmergency = await verifyRoot(batch.rootBundle, {
  resolveKey: ring,
  policy: POLICY_PRESETS["hash-only-emergency"],
  expectedContext: "release.v2.0.0",
});
console.log(
  `Existing hedged root under hash-only-emergency: ok=${hedgedUnderEmergency.ok}, trusted=${hedgedUnderEmergency.policy?.trustedAlgorithms.join("+")}, action=${hedgedUnderEmergency.policy?.recommendedAction}`,
);
// Publishers then resign the root at their own pace with zero proof churn.
const emergencyRoot = await resignRoot(batch.rootBundle, {
  resolveKey: ring,
  readPolicy: POLICY_PRESETS["multi-family-hedged"],
  targetPolicy: POLICY_PRESETS["hash-only-emergency"],
  newSigners: [kSlh128s.privateKey],
  expectedContext: "release.v2.0.0",
});
const checkEmergency = await verifyInclusion(
  Buffer.alloc(4096, 42),
  batch.proofs[sampleId]!, // Original unmodified inclusion proof!
  emergencyRoot,
  {
    resolveKey: ring,
    policy: POLICY_PRESETS["hash-only-emergency"],
    expectedContext: "release.v2.0.0",
    expectedItemId: sampleId,
  },
);
console.log(`Original proof still verifies under hash-only-emergency root: ok=${checkEmergency.ok} (0 proofs regenerated)`);
