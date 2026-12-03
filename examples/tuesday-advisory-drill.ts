/**
 * "The Tuesday Advisory Drill"
 *
 * Demonstrates Counterpoise's policy-driven lifecycle across four realistic phases:
 *   Phase 1 (2025):          App signs tokens (Ed25519) and seals records (X25519) under legacy-2025.
 *   Phase 2 (Dec 2, 2026):   NSA advisory lands -> operator flips config to nsa-dec2026-transition.
 *                            Zero code changes. Legacy envelopes still open (flagged for reseal);
 *                            classical-only Ed25519 signatures are distrusted on verify, because a
 *                            forged one would look identical; new classical-only seals are blocked
 *                            while RFC 10024-style X25519 + ML-KEM-768 hybrids are still allowed.
 *   Phase 3 (Lazy Upgrade):  The publisher re-reads its own records from trusted storage, resigns
 *                            (ML-DSA-87 + SLH-DSA-128s) and reseals (ECDH-P384 + ML-KEM-1024), then
 *                            policy tightens to multi-family-hedged.
 *   Phase 4 (Future Shock):  Hypothetical lattice advisory -> operator flips to hash-only-emergency.
 *                            ML-DSA is distrusted, so hedged ML-DSA + SLH-DSA bundles keep verifying
 *                            on their SLH-DSA leg, while lattice-only signatures fail.
 */
import {
  CounterpoisePolicyError,
  Keyring,
  POLICY_PRESETS,
  createPolicy,
  inspect,
  needsUpgrade,
  open,
  reseal,
  resign,
  seal,
  sign,
  verify,
  type CounterpoiseAuditEvent,
} from "../dist/index.js";

const ring = new Keyring();

// Provision keys across orthogonal mathematical foundations
const kEd25519 = ring.generate("ed25519", "sig-ed25519-2025");
const kX25519 = ring.generate("x25519", "kem-x25519-2025");

const kP384Kem = ring.generate("ecdh-p384", "kem-p384-2026");
const kMlKem1024 = ring.generate("ml-kem-1024", "kem-mlkem1024-2026");
const kMlDsa87 = ring.generate("ml-dsa-87", "sig-mldsa87-2026");
const kSlh128s = ring.generate("slh-dsa-sha2-128s", "sig-slh128s-2026");

const webhookPayload = JSON.stringify({ event: "payout.approved", amountUsd: 250000 });
const customerRecord = JSON.stringify({ accountId: "acct_9941", ssnLast4: "4821", tier: "enterprise" });

console.log("=== PHASE 1: 2025 Baseline (legacy-2025) ===");
const legacyPolicy = POLICY_PRESETS["legacy-2025"];
const legacySig = await sign(webhookPayload, {
  signers: [kEd25519.privateKey],
  policy: legacyPolicy,
  context: "webhook.v1",
});
const legacyEnv = await seal(customerRecord, {
  recipients: [kX25519.publicKey],
  policy: legacyPolicy,
  context: "records.pii.v1",
});
console.log("Signed webhook:", inspect(legacySig).algorithms, `(${inspect(legacySig).serializedBytes} B)`);
console.log("Sealed record: ", inspect(legacyEnv).algorithms, `(${inspect(legacyEnv).serializedBytes} B)`);

console.log("\n=== PHASE 2: Dec 2, 2026 NSA Advisory Drops (nsa-dec2026-transition) ===");
const auditLog: CounterpoiseAuditEvent[] = [];
const transitionPolicy = createPolicy({
  extends: "nsa-dec2026-transition",
  onAuditEvent: (evt) => auditLog.push(evt),
});

const verifiedInTransition = await verify(webhookPayload, legacySig, {
  resolveKey: ring,
  policy: transitionPolicy,
  expectedContext: "webhook.v1",
});
const openedInTransition = await open(legacyEnv, {
  resolveKey: ring,
  policy: transitionPolicy,
  expectedContext: "records.pii.v1",
});
console.log(
  "Legacy Ed25519-only signature trusted on verify:",
  verifiedInTransition.ok,
  "| violations:",
  verifiedInTransition.policy?.violations.map((v) => v.code),
);
console.log(
  "Legacy envelope still opens during rollout:   ",
  Buffer.from(openedInTransition.plaintext).toString("utf8") === customerRecord,
  "| needsUpgrade:",
  openedInTransition.policy.needsUpgrade,
  "| action:",
  openedInTransition.policy.recommendedAction,
  "(fresh DEK required against HNDL!)",
);
console.log("Audit telemetry warnings captured:", auditLog.flatMap((e) => e.warnings).map((w) => w.code));

const kMlKem768 = ring.generate("ml-kem-768", "kem-mlkem768-2026");
try {
  await seal(customerRecord, { recipients: [kX25519.publicKey], policy: transitionPolicy, context: "records.pii.v1" });
} catch (err) {
  if (!(err instanceof CounterpoisePolicyError)) throw err;
  console.log("NEW X25519-only seal                      -> BLOCKED:", err.evaluation.violations.map((v) => v.code));
}
const hybridEnv = await seal(customerRecord, {
  recipients: [kX25519.publicKey, kMlKem768.publicKey],
  policy: transitionPolicy,
  context: "records.pii.v1",
});
console.log("NEW X25519 + ML-KEM-768 hybrid seal       -> allowed:", inspect(hybridEnv).algorithms);

console.log("\n=== PHASE 3: Lazy On-Read Upgrade -> Enforce multi-family-hedged ===");
const hedgedPolicy = POLICY_PRESETS["multi-family-hedged"];

// Re-signing vouches for the content, so the publisher reads its OWN legacy records from
// trusted storage under legacy-2025; an Ed25519 signature alone no longer proves anything.
const upgradedSig = await resign(webhookPayload, legacySig, {
  resolveKey: ring,
  readPolicy: legacyPolicy,
  targetPolicy: hedgedPolicy,
  newSigners: [kMlDsa87.privateKey, kSlh128s.privateKey],
  expectedContext: "webhook.v1",
});
const upgradedEnv = await reseal(legacyEnv, {
  resolveKey: ring,
  readPolicy: transitionPolicy,
  targetPolicy: hedgedPolicy,
  newRecipients: [kP384Kem.publicKey, kMlKem1024.publicKey],
  expectedContext: "records.pii.v1",
});

console.log("Upgraded signature:", inspect(upgradedSig).assumptionClasses, `(${inspect(upgradedSig).serializedBytes} B)`);
console.log("Upgraded envelope: ", inspect(upgradedEnv).assumptionClasses, `(${inspect(upgradedEnv).serializedBytes} B)`);
console.log("Upgraded sig needsUpgrade under hedged policy:", needsUpgrade(upgradedSig, hedgedPolicy).upgrade);
console.log("Upgraded env needsUpgrade under hedged policy:", needsUpgrade(upgradedEnv, hedgedPolicy).upgrade);

// Verify legacy un-upgraded artifacts are now hard-blocked
const legacySigCheck = await verify(webhookPayload, legacySig, {
  resolveKey: ring,
  policy: hedgedPolicy,
  expectedContext: "webhook.v1",
});
console.log("Legacy ecc-256 signature under hedged policy -> ok:", legacySigCheck.ok);

try {
  await open(legacyEnv, {
    resolveKey: ring,
    policy: hedgedPolicy,
    expectedContext: "records.pii.v1",
  });
} catch (err) {
  if (err instanceof CounterpoisePolicyError) {
    console.log("Legacy ecc-256 envelope under hedged policy  -> BLOCKED:", err.evaluation.violations.map((v) => v.code));
  } else {
    throw err;
  }
}

console.log("\n=== PHASE 4: Hypothetical Structured-Lattice Advisory (hash-only-emergency) ===");
const emergencyPolicy = POLICY_PRESETS["hash-only-emergency"];

// A lattice-only ML-DSA-87 signature is immediately blocked by policy flip:
const latticeOnlySig = await sign(webhookPayload, {
  signers: [kMlDsa87.privateKey],
  policy: POLICY_PRESETS["cnsa-2.0"],
  context: "webhook.v1",
});
const latticeCheck = await verify(webhookPayload, latticeOnlySig, {
  resolveKey: ring,
  policy: emergencyPolicy,
  expectedContext: "webhook.v1",
});
console.log("Lattice-only ML-DSA-87 under hash-only-emergency -> ok:", latticeCheck.ok, "| violations:", latticeCheck.policy?.violations.map((v) => v.code));

// The Phase 3 hedged bundle still verifies: ML-DSA is checked (anti-stripping) but distrusted,
// and the SLH-DSA leg alone satisfies the emergency policy.
const hedgedCheck = await verify(webhookPayload, upgradedSig, {
  resolveKey: ring,
  policy: emergencyPolicy,
  expectedContext: "webhook.v1",
});
console.log(
  "Hedged ML-DSA + SLH-DSA under hash-only-emergency -> ok:",
  hedgedCheck.ok,
  "| trusted:",
  hedgedCheck.policy?.trustedAlgorithms,
  "| action:",
  hedgedCheck.policy?.recommendedAction,
);

// Issuing a fresh hash-only SLH-DSA signature satisfies emergency policy with zero code changes:
const emergencySig = await sign(webhookPayload, {
  signers: [kSlh128s.privateKey],
  policy: emergencyPolicy,
  context: "webhook.v1",
});
const emergencyCheck = await verify(webhookPayload, emergencySig, {
  resolveKey: ring,
  policy: emergencyPolicy,
  expectedContext: "webhook.v1",
});
console.log("Hash-only SLH-DSA-128s under hash-only-emergency -> ok:", emergencyCheck.ok);
