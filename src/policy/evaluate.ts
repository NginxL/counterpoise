import {
  getAlgorithm,
  getDistinctAssumptionClasses,
  getDistinctFamilies,
  type AlgorithmId,
  type AlgorithmKind,
} from "../registry/index.js";
import type {
  CryptoPolicy,
  PolicyEvaluationResult,
  PolicyFinding,
  PolicyRuleSet,
  UpgradeAction,
} from "./types.js";

export interface EvaluatePolicyInput {
  readonly operation: AlgorithmKind;
  readonly algorithms: readonly AlgorithmId[];
  readonly policy: CryptoPolicy;
  readonly artifactBytes?: number;
}

/**
 * Pure, deterministic evaluation of a set of observed cryptographic algorithms
 * against a local CryptoPolicy. Never trusts policy metadata embedded in untrusted headers.
 */
export function evaluatePolicy(input: EvaluatePolicyInput): PolicyEvaluationResult {
  const { operation, algorithms, policy, artifactBytes } = input;
  const rules: PolicyRuleSet | undefined =
    operation === "sig" ? policy.signing : policy.encryption;

  const violations: PolicyFinding[] = [];
  const warnings: PolicyFinding[] = [];

  const specs = algorithms.map((id) => getAlgorithm(id));
  const observedFamilies = getDistinctFamilies(algorithms);
  const observedAssumptionClasses = getDistinctAssumptionClasses(algorithms);

  if (specs.length === 0) {
    violations.push({
      code: "EMPTY_ALGORITHM_SET",
      severity: "violation",
      message: `No ${operation === "sig" ? "signatures" : "KEM components"} present to satisfy policy "${policy.id}".`,
    });
  }

  if (rules && specs.length > 0) {
    if (
      rules.minDistinctAssumptionClasses !== undefined &&
      observedAssumptionClasses.length < rules.minDistinctAssumptionClasses
    ) {
      violations.push({
        code: "INSUFFICIENT_ASSUMPTION_DIVERSITY",
        severity: "violation",
        message: `Policy "${policy.id}" requires at least ${rules.minDistinctAssumptionClasses} distinct mathematical assumption classes; observed ${observedAssumptionClasses.length} (${observedAssumptionClasses.join(", ")}).`,
      });
    }

    if (rules.requireQuantumResistant && !specs.some((s) => s.quantumResistant)) {
      violations.push({
        code: "MISSING_QUANTUM_RESISTANCE",
        severity: "violation",
        message: `Policy "${policy.id}" requires at least one quantum-resistant algorithm; none present.`,
      });
    }

    if (rules.requireAllQuantumResistant) {
      for (const spec of specs) {
        if (!spec.quantumResistant) {
          violations.push({
            code: "NON_QUANTUM_RESISTANT_PRESENT",
            severity: "violation",
            message: `Policy "${policy.id}" requires all algorithms to be quantum-resistant, but "${spec.id}" (${spec.family}) is classical.`,
            algorithm: spec.id,
            family: spec.family,
            assumptionClass: spec.assumptionClass,
          });
        }
      }
    }

    if (rules.requireCnsa2 && !specs.some((s) => s.cnsa2Approved)) {
      violations.push({
        code: "MISSING_CNSA2",
        severity: "violation",
        message: `Policy "${policy.id}" requires at least one CNSA 2.0 approved algorithm.`,
      });
    }

    if (rules.minNistSecurityLevel !== undefined) {
      const maxLevel = Math.max(...specs.map((s) => s.nistSecurityLevel));
      if (maxLevel < rules.minNistSecurityLevel) {
        violations.push({
          code: "INSUFFICIENT_NIST_LEVEL",
          severity: "violation",
          message: `Policy "${policy.id}" requires NIST security level >= ${rules.minNistSecurityLevel}; highest observed is ${maxLevel}.`,
        });
      }
    }

    if (rules.allowedFamilies !== undefined) {
      const allowed = new Set(rules.allowedFamilies);
      for (const spec of specs) {
        if (!allowed.has(spec.family)) {
          violations.push({
            code: "FAMILY_NOT_ALLOWED",
            severity: "violation",
            message: `Algorithm "${spec.id}" belongs to family "${spec.family}", which is not in allowedFamilies for policy "${policy.id}".`,
            algorithm: spec.id,
            family: spec.family,
            assumptionClass: spec.assumptionClass,
          });
        }
      }
    }

    if (rules.disallowedFamilies !== undefined) {
      const disallowed = new Set(rules.disallowedFamilies);
      for (const spec of specs) {
        if (disallowed.has(spec.family)) {
          violations.push({
            code: "DISALLOWED_FAMILY",
            severity: "violation",
            message: `Algorithm "${spec.id}" belongs to disallowed family "${spec.family}" under policy "${policy.id}".`,
            algorithm: spec.id,
            family: spec.family,
            assumptionClass: spec.assumptionClass,
          });
        }
      }
    }

    if (rules.deprecatedFamilies !== undefined) {
      const deprecated = new Set(rules.deprecatedFamilies);
      for (const spec of specs) {
        if (deprecated.has(spec.family)) {
          warnings.push({
            code: "DEPRECATED_FAMILY",
            severity: "warning",
            message: `Algorithm "${spec.id}" uses deprecated family "${spec.family}" under policy "${policy.id}"; schedule lazy upgrade.`,
            algorithm: spec.id,
            family: spec.family,
            assumptionClass: spec.assumptionClass,
          });
        }
      }
    }

    if (rules.requiredAssumptionClasses !== undefined) {
      const observedSet = new Set(observedAssumptionClasses);
      for (const req of rules.requiredAssumptionClasses) {
        if (!observedSet.has(req)) {
          violations.push({
            code: "MISSING_REQUIRED_ASSUMPTION_CLASS",
            severity: "violation",
            message: `Policy "${policy.id}" requires assumption class "${req}", which was not present.`,
            assumptionClass: req,
          });
        }
      }
    }

    if (rules.disallowedAssumptionClasses !== undefined) {
      const disallowedClasses = new Set(rules.disallowedAssumptionClasses);
      for (const spec of specs) {
        if (disallowedClasses.has(spec.assumptionClass)) {
          violations.push({
            code: "DISALLOWED_ASSUMPTION_CLASS",
            severity: "violation",
            message: `Algorithm "${spec.id}" relies on disallowed assumption class "${spec.assumptionClass}" under policy "${policy.id}".`,
            algorithm: spec.id,
            family: spec.family,
            assumptionClass: spec.assumptionClass,
          });
        }
      }
    }

    if (
      rules.maxArtifactBytes !== undefined &&
      artifactBytes !== undefined &&
      artifactBytes > rules.maxArtifactBytes
    ) {
      warnings.push({
        code: "ARTIFACT_EXCEEDS_SIZE_BUDGET",
        severity: "warning",
        message: `Serialized artifact is ${artifactBytes} bytes, exceeding maxArtifactBytes budget of ${rules.maxArtifactBytes} bytes.`,
      });
    }
  }

  const compliant = violations.length === 0;
  const allowed = compliant || policy.mode === "audit";
  const hasCryptoUpgradeSignal =
    !compliant || warnings.some((w) => w.code === "DEPRECATED_FAMILY");

  const recommendedAction = determineUpgradeAction(
    operation,
    hasCryptoUpgradeSignal,
    specs,
  );

  const result: PolicyEvaluationResult = {
    policyId: policy.id,
    mode: policy.mode,
    operation,
    compliant,
    allowed,
    needsUpgrade: hasCryptoUpgradeSignal,
    recommendedAction,
    violations,
    warnings,
    observedAlgorithms: [...algorithms],
    observedFamilies,
    observedAssumptionClasses,
    ...(artifactBytes !== undefined ? { artifactBytes } : {}),
  };

  if (policy.onAuditEvent) {
    policy.onAuditEvent({
      type: "policy.evaluated",
      operation,
      policyId: policy.id,
      mode: policy.mode,
      compliant,
      allowed,
      needsUpgrade: result.needsUpgrade,
      recommendedAction,
      violations,
      warnings,
      observedAlgorithms: result.observedAlgorithms,
      ...(artifactBytes !== undefined ? { artifactBytes } : {}),
    });
  }

  return result;
}

function determineUpgradeAction(
  operation: AlgorithmKind,
  needsUpgrade: boolean,
  specs: readonly ReturnType<typeof getAlgorithm>[],
): UpgradeAction {
  if (!needsUpgrade) return "none";
  if (operation === "sig") return "resign";

  // For encryption: if the grant lacks any quantum-resistant KEM (i.e. classical-only
  // and potentially vulnerable to Harvest-Now-Decrypt-Later or classical cryptanalysis),
  // recommend a full `reseal` (fresh DEK + re-encryption), not merely `rewrap`.
  const hasQuantumResistant = specs.some((s) => s.quantumResistant);
  return hasQuantumResistant ? "rewrap" : "reseal";
}
