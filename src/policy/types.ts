import type {
  AlgorithmFamily,
  AlgorithmId,
  AlgorithmKind,
  AssumptionClass,
  NistSecurityLevel,
} from "../registry/index.js";

/**
 * "enforce" blocks on any violation. "audit" reports violations without blocking when
 * verifying or opening existing artifacts (except NON_OVERRIDABLE_FINDINGS); creating new
 * signatures and envelopes is enforced in both modes.
 */
export type PolicyMode = "enforce" | "audit";
export type LifecycleStage = "sign" | "verify" | "seal" | "open";

export type PolicyFindingCode =
  | "EMPTY_ALGORITHM_SET"
  | "INSUFFICIENT_ASSUMPTION_DIVERSITY"
  | "MISSING_QUANTUM_RESISTANCE"
  | "NON_QUANTUM_RESISTANT_PRESENT"
  | "MISSING_CNSA2"
  | "NON_CNSA2_PRESENT"
  | "INSUFFICIENT_NIST_LEVEL"
  | "DISALLOWED_FAMILY"
  | "FAMILY_NOT_ALLOWED"
  | "DEPRECATED_FAMILY"
  | "MISSING_REQUIRED_ASSUMPTION_CLASS"
  | "DISALLOWED_ASSUMPTION_CLASS"
  | "ARTIFACT_EXCEEDS_SIZE_BUDGET"
  | "KEY_REVOKED"
  | "KEY_EXPIRED"
  | "KEY_NOT_YET_VALID"
  | "INSUFFICIENT_QUANTUM_RESISTANT_DIVERSITY"
  | "DISTRUSTED_ALGORITHM"
  | "NO_TRUSTED_ALGORITHM"
  | "MODULE_RANK_TOO_LOW";

/**
 * Findings that block an operation even when the policy runs in "audit" mode.
 * A revoked or not-yet-valid key is a key-custody decision, not a migration signal.
 * NO_TRUSTED_ALGORITHM means every algorithm present is distrusted: the policy author
 * has said none of them can be relied on, so audit mode must not accept the artifact
 * on their strength alone.
 */
export const NON_OVERRIDABLE_FINDINGS: readonly PolicyFindingCode[] = Object.freeze([
  "KEY_REVOKED",
  "KEY_NOT_YET_VALID",
  "NO_TRUSTED_ALGORITHM",
]);

export interface PolicyFinding {
  readonly code: PolicyFindingCode;
  readonly severity: "violation" | "warning";
  readonly message: string;
  readonly keyId?: string;
  readonly algorithm?: AlgorithmId;
  readonly family?: AlgorithmFamily;
  readonly assumptionClass?: AssumptionClass;
}

export interface KeyLifecycleDescriptor {
  readonly keyId: string;
  readonly alg: AlgorithmId;
  readonly notBefore?: string;
  readonly notAfter?: string;
}

export interface PolicyRuleSet {
  /**
   * Minimum number of distinct mathematical AssumptionClass values required among
   * TRUSTED algorithms. Hedges against a break of any single class by any adversary
   * (for example, P-384 + ML-KEM-1024 survives a classical break of ML-KEM).
   */
  readonly minDistinctAssumptionClasses?: number;
  /**
   * Minimum number of distinct assumption classes contributed by TRUSTED quantum-resistant
   * algorithms. This is the diversity that survives a quantum adversary: P-384 + ML-KEM-1024
   * counts 2 assumption classes but only 1 quantum-resistant class, because the same quantum
   * computer that runs a quantum lattice attack also runs Shor against ECDLP.
   */
  readonly minDistinctQuantumResistantClasses?: number;
  /** At least one primitive in the artifact must be quantum-resistant. */
  readonly requireQuantumResistant?: boolean;
  /** Every primitive in the artifact must be quantum-resistant. */
  readonly requireAllQuantumResistant?: boolean;
  /** At least one primitive must be CNSA 2.0 approved (e.g., ML-KEM-1024, ML-DSA-87). */
  readonly requireCnsa2?: boolean;
  /**
   * Every trusted primitive must be CNSA 2.0 approved, so a CNSA algorithm cannot carry a
   * non-CNSA partner (for example ML-DSA-87 + SLH-DSA-128s, or ML-KEM-1024 + ML-KEM-512).
   */
  readonly requireAllCnsa2?: boolean;
  /**
   * Minimum NIST security category achieved by at least one primitive in the set.
   * Evaluated against the strongest primitive so adding an orthogonal hedge
   * (e.g., SLH-DSA-128s alongside ML-DSA-87) never lowers effective security.
   */
  readonly minNistSecurityLevel?: NistSecurityLevel;
  /**
   * Minimum module rank for every TRUSTED module-lattice algorithm present (ML-KEM k = 2/3/4;
   * ML-DSA min(k, l) = 4/5/7). Unlike minNistSecurityLevel this applies to each lattice
   * component, not just the strongest primitive. It is a conservative knob rather than a direct
   * mitigation of any known attack: higher-rank parameter sets carry more margin in general.
   */
  readonly minModuleRank?: number;
  readonly allowedFamilies?: readonly AlgorithmFamily[];
  readonly disallowedFamilies?: readonly AlgorithmFamily[];
  /**
   * Families permitted during a migration window that emit a deprecation warning
   * and mark the artifact as needing upgrade (resign / reseal).
   */
  readonly deprecatedFamilies?: readonly AlgorithmFamily[];
  /**
   * Families whose signatures / KEM components are still checked cryptographically
   * (so stripping protection and AEAD binding are preserved) but contribute NOTHING
   * toward diversity, quantum-resistance, CNSA 2.0, NIST-level, or required-class rules.
   * Emits a DISTRUSTED_ALGORITHM warning and flags needsUpgrade.
   */
  readonly distrustedFamilies?: readonly AlgorithmFamily[];
  /**
   * Assumption classes treated as distrusted (see distrustedFamilies). Use on the
   * verification / decryption side during an emergency so existing hedged artifacts
   * keep validating on their surviving leg, e.g. ML-DSA + SLH-DSA verifies on SLH-DSA
   * alone once module-lattice is distrusted.
   */
  readonly distrustedAssumptionClasses?: readonly AssumptionClass[];
  readonly requiredAssumptionClasses?: readonly AssumptionClass[];
  /** Assumption classes that reject the artifact outright if present at all. */
  readonly disallowedAssumptionClasses?: readonly AssumptionClass[];
  /**
   * Advisory serialized artifact size budget in bytes (e.g., 8192 for HTTP headers).
   * Exceeding it emits an ARTIFACT_EXCEEDS_SIZE_BUDGET warning; it never blocks.
   */
  readonly maxArtifactBytes?: number;
}

export type UpgradeAction = "none" | "resign" | "rewrap" | "reseal";

export interface CounterpoiseAuditEvent {
  readonly type: "policy.evaluated";
  readonly operation: AlgorithmKind;
  readonly policyId: string;
  readonly mode: PolicyMode;
  readonly compliant: boolean;
  readonly allowed: boolean;
  readonly needsUpgrade: boolean;
  readonly recommendedAction: UpgradeAction;
  readonly violations: readonly PolicyFinding[];
  readonly warnings: readonly PolicyFinding[];
  readonly observedAlgorithms: readonly AlgorithmId[];
  readonly artifactBytes?: number;
}

export type PolicyObserver = (event: CounterpoiseAuditEvent) => void;

export interface CryptoPolicy {
  readonly id: string;
  readonly description?: string;
  readonly mode: PolicyMode;
  /** Rules applied when creating signatures (sign, signBatch, resign, resignRoot). */
  readonly signing?: PolicyRuleSet;
  /**
   * Rules applied when verifying existing signatures (verify, verifyRoot, verifyInclusion,
   * policy-check of signature bundles). Defaults to `signing` when omitted.
   */
  readonly verification?: PolicyRuleSet;
  /** Rules applied when creating envelopes and grants (seal, rewrap/reseal targets). */
  readonly encryption?: PolicyRuleSet;
  /**
   * Rules applied when opening existing envelopes (open, rewrap/reseal reads,
   * policy-check of envelopes). Defaults to `encryption` when omitted.
   */
  readonly decryption?: PolicyRuleSet;
  /** Key IDs that are unconditionally rejected across sign, verify, seal, and open. */
  readonly revokedKeyIds?: readonly string[];
  /**
   * Optional reference clock for evaluating key notBefore/notAfter validity windows.
   * Defaults to the current wall clock when omitted.
   */
  readonly now?: Date | string;
  /**
   * When true, expired (but unrevoked) signing keys emit a KEY_EXPIRED warning
   * rather than a hard violation during verify() / verifyRoot(), allowing historical
   * audit verification. sign() and seal() always reject expired keys.
   */
  readonly allowExpiredKeysForHistoricalVerify?: boolean;
  readonly onAuditEvent?: PolicyObserver;
}

export interface PolicyEvaluationResult {
  readonly policyId: string;
  readonly mode: PolicyMode;
  readonly operation: AlgorithmKind;
  /** True iff there are zero hard policy violations. */
  readonly compliant: boolean;
  /**
   * True iff compliant, OR policy.mode === "audit", the stage is verify or open, and no
   * NON_OVERRIDABLE_FINDINGS (revoked / not-yet-valid keys, or nothing trusted) are present.
   * Creation (sign / seal) is always enforced. When accepting under audit mode an artifact
   * can be allowed while `compliant` is false: check `compliant` to see whether the rules
   * were actually met.
   */
  readonly allowed: boolean;
  /** True iff the artifact violates the policy OR uses any deprecated family or expired key. */
  readonly needsUpgrade: boolean;
  readonly recommendedAction: UpgradeAction;
  readonly violations: readonly PolicyFinding[];
  readonly warnings: readonly PolicyFinding[];
  readonly observedAlgorithms: readonly AlgorithmId[];
  readonly observedFamilies: readonly AlgorithmFamily[];
  readonly observedAssumptionClasses: readonly AssumptionClass[];
  /** Algorithms that count toward policy rules (observed minus distrusted). */
  readonly trustedAlgorithms: readonly AlgorithmId[];
  /** Distinct assumption classes among trusted algorithms. */
  readonly trustedAssumptionClasses: readonly AssumptionClass[];
  /** Distinct assumption classes among trusted quantum-resistant algorithms. */
  readonly trustedQuantumResistantClasses: readonly AssumptionClass[];
  /** The lifecycle stage whose rule set was applied, when known. */
  readonly lifecycleStage?: LifecycleStage;
  readonly artifactBytes?: number;
}
