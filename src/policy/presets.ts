import type { CryptoPolicy, PolicyMode, PolicyObserver, PolicyRuleSet } from "./types.js";

export type BuiltinPolicyPresetName =
  | "legacy-2025"
  | "nsa-dec2026-transition"
  | "cnsa-2.0"
  | "multi-family-hedged"
  | "hash-only-emergency";

/**
 * Built-in, versioned cryptographic policy presets reflecting the Dec 2026
 * post-quantum and AI-assisted cryptanalysis landscape.
 */
export const POLICY_PRESETS: Readonly<Record<BuiltinPolicyPresetName, CryptoPolicy>> = Object.freeze({
  "legacy-2025": {
    id: "legacy-2025@2025-01",
    description:
      "Baseline pre-2026 policy permitting classical 256-bit elliptic curves (Ed25519, P-256, X25519). Intended for migration baselines and demonstrations.",
    mode: "enforce",
    signing: {
      minDistinctAssumptionClasses: 1,
      minNistSecurityLevel: 1,
    },
    encryption: {
      minDistinctAssumptionClasses: 1,
      minNistSecurityLevel: 1,
    },
  },

  "nsa-dec2026-transition": {
    id: "nsa-dec2026-transition@2026-12",
    description:
      "Transition policy reflecting Dec 2026 NSA/CISA/ONCD guidance: deprecates 256-bit curves (flagging lazy upgrade/reseal) while permitting P-384 stopgaps and NIST PQC.",
    mode: "enforce",
    signing: {
      minDistinctAssumptionClasses: 1,
      deprecatedFamilies: ["ecc-256"],
    },
    encryption: {
      minDistinctAssumptionClasses: 1,
      deprecatedFamilies: ["ecc-256"],
    },
  },

  "cnsa-2.0": {
    id: "cnsa-2.0@2026-12",
    description:
      "Strict NSA CNSA 2.0 alignment requiring quantum-resistant Level 5 CNSA 2.0 algorithms (ML-KEM-1024, ML-DSA-87) and disallowing classical elliptic curves.",
    mode: "enforce",
    signing: {
      minDistinctAssumptionClasses: 1,
      requireQuantumResistant: true,
      requireAllQuantumResistant: true,
      requireCnsa2: true,
      minNistSecurityLevel: 5,
      disallowedFamilies: ["ecc-256", "ecc-384"],
    },
    encryption: {
      minDistinctAssumptionClasses: 1,
      requireQuantumResistant: true,
      requireAllQuantumResistant: true,
      requireCnsa2: true,
      minNistSecurityLevel: 5,
      disallowedFamilies: ["ecc-256", "ecc-384"],
    },
  },

  "multi-family-hedged": {
    id: "multi-family-hedged@2026-12",
    description:
      "Orthogonal assumption-diversity policy requiring >= 2 independent mathematical assumption classes plus quantum resistance, disallowing 256-bit elliptic curves.",
    mode: "enforce",
    signing: {
      minDistinctAssumptionClasses: 2,
      requireQuantumResistant: true,
      minNistSecurityLevel: 3,
      disallowedFamilies: ["ecc-256"],
    },
    encryption: {
      minDistinctAssumptionClasses: 2,
      requireQuantumResistant: true,
      minNistSecurityLevel: 3,
      disallowedFamilies: ["ecc-256"],
    },
  },

  "hash-only-emergency": {
    id: "hash-only-emergency@2026-12",
    description:
      "Emergency signing policy requiring stateless hash-based signatures (SLH-DSA) and disallowing both elliptic-curve and structured-lattice assumptions.",
    mode: "enforce",
    signing: {
      minDistinctAssumptionClasses: 1,
      requireQuantumResistant: true,
      requireAllQuantumResistant: true,
      requiredAssumptionClasses: ["hash-function"],
      disallowedAssumptionClasses: ["elliptic-curve-dlog", "module-lattice"],
    },
    encryption: {
      // Pure hash-based KEMs are not standardized; fall back to Level 5 CNSA 2.0 KEM.
      minDistinctAssumptionClasses: 1,
      requireQuantumResistant: true,
      requireCnsa2: true,
      minNistSecurityLevel: 5,
      disallowedFamilies: ["ecc-256"],
    },
  },
});

export interface CreatePolicyOptions {
  readonly id?: string;
  readonly description?: string;
  readonly mode?: PolicyMode;
  readonly extends?: BuiltinPolicyPresetName | CryptoPolicy;
  readonly signing?: PolicyRuleSet;
  readonly encryption?: PolicyRuleSet;
  readonly revokedKeyIds?: readonly string[];
  readonly now?: Date | string;
  readonly allowExpiredKeysForHistoricalVerify?: boolean;
  readonly onAuditEvent?: PolicyObserver;
}

/**
 * Create a declarative CryptoPolicy, optionally extending a built-in preset
 * or existing policy with overrides, revocation lists, and audit observers.
 */
export function createPolicy(options: CreatePolicyOptions): CryptoPolicy {
  const base =
    typeof options.extends === "string"
      ? POLICY_PRESETS[options.extends]
      : options.extends;

  const signing = mergeRuleSets(base?.signing, options.signing);
  const encryption = mergeRuleSets(base?.encryption, options.encryption);
  const description = options.description ?? base?.description;
  const revokedKeyIds =
    options.revokedKeyIds ?? base?.revokedKeyIds;
  const now = options.now ?? base?.now;
  const allowExpired =
    options.allowExpiredKeysForHistoricalVerify ?? base?.allowExpiredKeysForHistoricalVerify;
  const onAuditEvent = options.onAuditEvent ?? base?.onAuditEvent;

  return {
    id: options.id ?? (base ? `${base.id}+custom` : "custom-policy"),
    mode: options.mode ?? base?.mode ?? "enforce",
    ...(description !== undefined ? { description } : {}),
    ...(signing !== undefined ? { signing } : {}),
    ...(encryption !== undefined ? { encryption } : {}),
    ...(revokedKeyIds !== undefined ? { revokedKeyIds } : {}),
    ...(now !== undefined ? { now } : {}),
    ...(allowExpired !== undefined ? { allowExpiredKeysForHistoricalVerify: allowExpired } : {}),
    ...(onAuditEvent !== undefined ? { onAuditEvent } : {}),
  };
}

function mergeRuleSets(
  base: PolicyRuleSet | undefined,
  override: PolicyRuleSet | undefined,
): PolicyRuleSet | undefined {
  if (!base && !override) return undefined;
  if (!base) return { ...override };
  if (!override) return { ...base };
  return { ...base, ...override };
}

export function getPolicyPreset(name: BuiltinPolicyPresetName): CryptoPolicy {
  return POLICY_PRESETS[name];
}
