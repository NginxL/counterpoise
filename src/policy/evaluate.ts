import {
  getAlgorithm,
  getDistinctAssumptionClasses,
  getDistinctFamilies,
  getDistinctQuantumResistantClasses,
  type AlgorithmId,
  type AlgorithmKind,
} from "../registry/index.js";
import { NON_OVERRIDABLE_FINDINGS } from "./types.js";
import type {
  CryptoPolicy,
  KeyLifecycleDescriptor,
  LifecycleStage,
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
  readonly keys?: readonly KeyLifecycleDescriptor[];
  readonly lifecycleStage?: LifecycleStage;
}

/**
 * Select the rule set that applies to an operation at a lifecycle stage.
 * verify falls back to signing, open falls back to encryption. When the stage is
 * unknown, creation-side rules (signing / encryption) apply.
 */
export function rulesForStage(
  policy: CryptoPolicy,
  operation: AlgorithmKind,
  stage?: LifecycleStage,
): PolicyRuleSet | undefined {
  if (operation === "sig") {
    return stage === "verify" ? (policy.verification ?? policy.signing) : policy.signing;
  }
  return stage === "open" ? (policy.decryption ?? policy.encryption) : policy.encryption;
}

/**
 * True when the rule set for this operation and stage distrusts the algorithm's family or
 * assumption class. Distrusted algorithms are still checked when they can be, but count
 * toward no rule.
 */
export function isAlgorithmDistrusted(
  policy: CryptoPolicy,
  operation: AlgorithmKind,
  stage: LifecycleStage | undefined,
  alg: AlgorithmId,
): boolean {
  const rules = rulesForStage(policy, operation, stage);
  if (!rules) return false;
  const spec = getAlgorithm(alg);
  return (
    (rules.distrustedFamilies ?? []).includes(spec.family) ||
    (rules.distrustedAssumptionClasses ?? []).includes(spec.assumptionClass)
  );
}

function resolveNowMs(now: Date | string | undefined): number {
  if (now === undefined) return Date.now();
  const ms = now instanceof Date ? now.getTime() : Date.parse(now);
  if (Number.isNaN(ms)) {
    throw new Error(`Invalid policy.now timestamp: "${String(now)}"`);
  }
  return ms;
}

/**
 * Pure, deterministic evaluation of observed cryptographic algorithms and optional
 * key lifecycle metadata (revocation, validity windows) against a local CryptoPolicy.
 */
export function evaluatePolicy(input: EvaluatePolicyInput): PolicyEvaluationResult {
  const { operation, algorithms, policy, artifactBytes, keys, lifecycleStage } = input;
  const rules = rulesForStage(policy, operation, lifecycleStage);

  const violations: PolicyFinding[] = [];
  const warnings: PolicyFinding[] = [];

  const specs = algorithms.map((id) => getAlgorithm(id));
  const observedFamilies = getDistinctFamilies(algorithms);
  const observedAssumptionClasses = getDistinctAssumptionClasses(algorithms);

  // Distrusted algorithms are still verified / decapsulated by callers, but are
  // excluded from every rule that measures strength, diversity, or compliance.
  const distrustedFamilySet = new Set(rules?.distrustedFamilies ?? []);
  const distrustedClassSet = new Set(rules?.distrustedAssumptionClasses ?? []);
  const isDistrusted = (id: AlgorithmId): boolean => {
    const spec = getAlgorithm(id);
    return distrustedFamilySet.has(spec.family) || distrustedClassSet.has(spec.assumptionClass);
  };
  const trustedAlgorithms = algorithms.filter((id) => !isDistrusted(id));
  const trustedSpecs = trustedAlgorithms.map((id) => getAlgorithm(id));
  const trustedAssumptionClasses = getDistinctAssumptionClasses(trustedAlgorithms);
  const trustedQuantumResistantClasses = getDistinctQuantumResistantClasses(trustedAlgorithms);

  if (specs.length === 0) {
    violations.push({
      code: "EMPTY_ALGORITHM_SET",
      severity: "violation",
      message: `No ${operation === "sig" ? "signatures" : "KEM components"} present to satisfy policy "${policy.id}".`,
    });
  }

  // Evaluate key revocation and notBefore/notAfter validity windows
  if (keys && keys.length > 0) {
    const revokedSet = new Set(policy.revokedKeyIds ?? []);
    const nowMs = resolveNowMs(policy.now);

    for (const key of keys) {
      const spec = getAlgorithm(key.alg);

      if (revokedSet.has(key.keyId)) {
        violations.push({
          code: "KEY_REVOKED",
          severity: "violation",
          message: `Key "${key.keyId}" (${key.alg}) is revoked under policy "${policy.id}".`,
          keyId: key.keyId,
          algorithm: key.alg,
          family: spec.family,
          assumptionClass: spec.assumptionClass,
        });
      }

      if (key.notBefore !== undefined) {
        const nbMs = Date.parse(key.notBefore);
        if (Number.isNaN(nbMs)) {
          throw new Error(`Invalid notBefore timestamp on key "${key.keyId}": "${key.notBefore}"`);
        }
        if (nowMs < nbMs) {
          violations.push({
            code: "KEY_NOT_YET_VALID",
            severity: "violation",
            message: `Key "${key.keyId}" (${key.alg}) is not valid before ${key.notBefore}.`,
            keyId: key.keyId,
            algorithm: key.alg,
            family: spec.family,
            assumptionClass: spec.assumptionClass,
          });
        }
      }

      if (key.notAfter !== undefined) {
        const naMs = Date.parse(key.notAfter);
        if (Number.isNaN(naMs)) {
          throw new Error(`Invalid notAfter timestamp on key "${key.keyId}": "${key.notAfter}"`);
        }
        if (nowMs > naMs) {
          // On open() (decrypting historical archives) or explicitly opted-in historical verify(),
          // an expired but unrevoked key warns + flags upgrade rather than locking out old data.
          const treatAsWarning =
            lifecycleStage === "open" ||
            (lifecycleStage === "verify" && policy.allowExpiredKeysForHistoricalVerify === true);

          if (treatAsWarning) {
            warnings.push({
              code: "KEY_EXPIRED",
              severity: "warning",
              message: `Key "${key.keyId}" (${key.alg}) expired at ${key.notAfter}; schedule upgrade.`,
              keyId: key.keyId,
              algorithm: key.alg,
              family: spec.family,
              assumptionClass: spec.assumptionClass,
            });
          } else {
            violations.push({
              code: "KEY_EXPIRED",
              severity: "violation",
              message: `Key "${key.keyId}" (${key.alg}) expired at ${key.notAfter}.`,
              keyId: key.keyId,
              algorithm: key.alg,
              family: spec.family,
              assumptionClass: spec.assumptionClass,
            });
          }
        }
      }
    }
  }

  if (rules && specs.length > 0) {
    for (const spec of specs) {
      if (isDistrusted(spec.id)) {
        warnings.push({
          code: "DISTRUSTED_ALGORITHM",
          severity: "warning",
          message: `Algorithm "${spec.id}" (${spec.family}, ${spec.assumptionClass}) is distrusted under policy "${policy.id}"; it was checked but contributes nothing toward policy requirements.`,
          algorithm: spec.id,
          family: spec.family,
          assumptionClass: spec.assumptionClass,
        });
      }
    }

    if (trustedSpecs.length === 0) {
      violations.push({
        code: "NO_TRUSTED_ALGORITHM",
        severity: "violation",
        message: `Every algorithm present (${algorithms.join(", ")}) is distrusted under policy "${policy.id}".`,
      });
    }

    if (
      rules.minDistinctAssumptionClasses !== undefined &&
      trustedAssumptionClasses.length < rules.minDistinctAssumptionClasses
    ) {
      violations.push({
        code: "INSUFFICIENT_ASSUMPTION_DIVERSITY",
        severity: "violation",
        message: `Policy "${policy.id}" requires at least ${rules.minDistinctAssumptionClasses} distinct trusted mathematical assumption classes; observed ${trustedAssumptionClasses.length} (${trustedAssumptionClasses.join(", ") || "none"}).`,
      });
    }

    if (
      rules.minDistinctQuantumResistantClasses !== undefined &&
      trustedQuantumResistantClasses.length < rules.minDistinctQuantumResistantClasses
    ) {
      violations.push({
        code: "INSUFFICIENT_QUANTUM_RESISTANT_DIVERSITY",
        severity: "violation",
        message: `Policy "${policy.id}" requires at least ${rules.minDistinctQuantumResistantClasses} distinct trusted quantum-resistant assumption classes; observed ${trustedQuantumResistantClasses.length} (${trustedQuantumResistantClasses.join(", ") || "none"}).`,
      });
    }

    if (rules.requireQuantumResistant && !trustedSpecs.some((s) => s.quantumResistant)) {
      violations.push({
        code: "MISSING_QUANTUM_RESISTANCE",
        severity: "violation",
        message: `Policy "${policy.id}" requires at least one quantum-resistant algorithm; none present.`,
      });
    }

    if (rules.requireAllQuantumResistant) {
      for (const spec of trustedSpecs) {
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

    if (rules.requireCnsa2 && !trustedSpecs.some((s) => s.cnsa2Approved)) {
      violations.push({
        code: "MISSING_CNSA2",
        severity: "violation",
        message: `Policy "${policy.id}" requires at least one CNSA 2.0 approved algorithm.`,
      });
    }

    if (rules.requireAllCnsa2) {
      for (const spec of trustedSpecs) {
        if (!spec.cnsa2Approved) {
          violations.push({
            code: "NON_CNSA2_PRESENT",
            severity: "violation",
            message: `Policy "${policy.id}" requires every algorithm to be CNSA 2.0 approved, but "${spec.id}" is not.`,
            algorithm: spec.id,
            family: spec.family,
            assumptionClass: spec.assumptionClass,
          });
        }
      }
    }

    if (rules.minNistSecurityLevel !== undefined && trustedSpecs.length > 0) {
      const maxLevel = Math.max(...trustedSpecs.map((s) => s.nistSecurityLevel));
      if (maxLevel < rules.minNistSecurityLevel) {
        violations.push({
          code: "INSUFFICIENT_NIST_LEVEL",
          severity: "violation",
          message: `Policy "${policy.id}" requires NIST security level >= ${rules.minNistSecurityLevel}; highest observed is ${maxLevel}.`,
        });
      }
    }

    if (rules.minModuleRank !== undefined) {
      for (const spec of trustedSpecs) {
        if (spec.moduleRank !== undefined && spec.moduleRank < rules.minModuleRank) {
          violations.push({
            code: "MODULE_RANK_TOO_LOW",
            severity: "violation",
            message: `Algorithm "${spec.id}" has module rank ${spec.moduleRank}; policy "${policy.id}" requires module rank >= ${rules.minModuleRank}.`,
            algorithm: spec.id,
            family: spec.family,
            assumptionClass: spec.assumptionClass,
          });
        }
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
      const observedSet = new Set(trustedAssumptionClasses);
      for (const req of rules.requiredAssumptionClasses) {
        if (!observedSet.has(req)) {
          violations.push({
            code: "MISSING_REQUIRED_ASSUMPTION_CLASS",
            severity: "violation",
            message: `Policy "${policy.id}" requires trusted assumption class "${req}", which was not present.`,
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
  const hasNonOverridable = violations.some((v) => NON_OVERRIDABLE_FINDINGS.includes(v.code));
  // Audit mode relaxes rules only when ACCEPTING existing artifacts (verify / open), so a
  // stricter policy can be measured before it is enforced. Creating artifacts (sign / seal,
  // or an unknown stage, which uses creation rules) is always enforced: audit mode never
  // produces a new non-compliant signature or envelope.
  const acceptStage = lifecycleStage === "verify" || lifecycleStage === "open";
  const allowed =
    compliant || (policy.mode === "audit" && acceptStage && !hasNonOverridable);
  const hasCryptoUpgradeSignal =
    !compliant ||
    warnings.some(
      (w) =>
        w.code === "DEPRECATED_FAMILY" ||
        w.code === "KEY_EXPIRED" ||
        w.code === "DISTRUSTED_ALGORITHM",
    );

  const recommendedAction = determineUpgradeAction(
    operation,
    hasCryptoUpgradeSignal,
    trustedSpecs,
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
    trustedAlgorithms,
    trustedAssumptionClasses,
    trustedQuantumResistantClasses,
    ...(lifecycleStage !== undefined ? { lifecycleStage } : {}),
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

  // Only trusted quantum-resistant components protect the existing DEK; if none
  // remain (classical-only grant, or every PQ component distrusted), reseal.
  const hasQuantumResistant = specs.some((s) => s.quantumResistant);
  return hasQuantumResistant ? "rewrap" : "reseal";
}
