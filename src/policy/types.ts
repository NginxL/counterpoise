import type {
  AlgorithmFamily,
  AlgorithmId,
  AlgorithmKind,
  AssumptionClass,
  NistSecurityLevel,
} from "../registry/index.js";

export type PolicyMode = "enforce" | "audit";
export type LifecycleStage = "sign" | "verify" | "seal" | "open";

export type PolicyFindingCode =
  | "EMPTY_ALGORITHM_SET"
  | "INSUFFICIENT_ASSUMPTION_DIVERSITY"
  | "MISSING_QUANTUM_RESISTANCE"
  | "NON_QUANTUM_RESISTANT_PRESENT"
  | "MISSING_CNSA2"
  | "INSUFFICIENT_NIST_LEVEL"
  | "DISALLOWED_FAMILY"
  | "FAMILY_NOT_ALLOWED"
  | "DEPRECATED_FAMILY"
  | "MISSING_REQUIRED_ASSUMPTION_CLASS"
  | "DISALLOWED_ASSUMPTION_CLASS"
  | "ARTIFACT_EXCEEDS_SIZE_BUDGET"
  | "KEY_REVOKED"
  | "KEY_EXPIRED"
  | "KEY_NOT_YET_VALID";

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
  /** Minimum number of distinct mathematical AssumptionClass values required. */
  readonly minDistinctAssumptionClasses?: number;
  /** At least one primitive in the artifact must be quantum-resistant. */
  readonly requireQuantumResistant?: boolean;
  /** Every primitive in the artifact must be quantum-resistant. */
  readonly requireAllQuantumResistant?: boolean;
  /** At least one primitive must be CNSA 2.0 approved (e.g., ML-KEM-1024, ML-DSA-87). */
  readonly requireCnsa2?: boolean;
  /**
   * Minimum NIST security category achieved by at least one primitive in the set.
   * Evaluated against the strongest primitive so adding an orthogonal hedge
   * (e.g., SLH-DSA-128s alongside ML-DSA-87) never lowers effective security.
   */
  readonly minNistSecurityLevel?: NistSecurityLevel;
  readonly allowedFamilies?: readonly AlgorithmFamily[];
  readonly disallowedFamilies?: readonly AlgorithmFamily[];
  /**
   * Families permitted during a migration window that emit a deprecation warning
   * and mark the artifact as needing upgrade (resign / reseal).
   */
  readonly deprecatedFamilies?: readonly AlgorithmFamily[];
  readonly requiredAssumptionClasses?: readonly AssumptionClass[];
  readonly disallowedAssumptionClasses?: readonly AssumptionClass[];
  /** Optional serialized artifact size budget in bytes (e.g., 8192 for HTTP headers). */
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
  readonly signing?: PolicyRuleSet;
  readonly encryption?: PolicyRuleSet;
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
  /** True iff compliant OR policy.mode === "audit". */
  readonly allowed: boolean;
  /** True iff the artifact violates the policy OR uses any deprecated family or expired key. */
  readonly needsUpgrade: boolean;
  readonly recommendedAction: UpgradeAction;
  readonly violations: readonly PolicyFinding[];
  readonly warnings: readonly PolicyFinding[];
  readonly observedAlgorithms: readonly AlgorithmId[];
  readonly observedFamilies: readonly AlgorithmFamily[];
  readonly observedAssumptionClasses: readonly AssumptionClass[];
  readonly artifactBytes?: number;
}
