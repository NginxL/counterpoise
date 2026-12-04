import type { CryptoPolicy, PolicyMode, PolicyObserver, PolicyRuleSet } from "./types.js";

export type BuiltinPolicyPresetName =
  | "legacy-2025"
  | "ecc256-sunset"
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

  "ecc256-sunset": {
    id: "ecc256-sunset@2026-12",
    description:
      "Transition policy for retiring 256-bit elliptic curves (P-256, X25519, Ed25519) as classical-only protection. One possible response to the December 2026 NSA post-quantum advisory, not an official profile. New signatures and envelopes must include a quantum-resistant algorithm with module rank >= 3 (ML-KEM-512 is refused for new data); hybrids such as X25519 + ML-KEM-768 (the RFC 10024 pairing, with the cp.v1 combiner) remain allowed with a deprecation warning. Existing ecc-256-only signatures are distrusted on verify (they must be co-signed by a trusted algorithm), while existing ecc-256 envelopes still open and are flagged for upgrade.",
    mode: "enforce",
    signing: {
      minDistinctAssumptionClasses: 1,
      requireQuantumResistant: true,
      minModuleRank: 3,
      deprecatedFamilies: ["ecc-256"],
    },
    verification: {
      // A classical-only Ed25519 / P-256 signature could be forged if 256-bit curves are
      // classically weakened, and signer-supplied createdAt cannot prove it is old.
      // Distrust ecc-256 so only bundles with a trusted co-signer (P-384, ML-DSA, SLH-DSA) verify.
      minDistinctAssumptionClasses: 1,
      distrustedFamilies: ["ecc-256"],
    },
    encryption: {
      // Sealing NEW data under classical-only KEMs is exactly the harvest-now-decrypt-later risk.
      minDistinctAssumptionClasses: 1,
      requireQuantumResistant: true,
      minModuleRank: 3,
      deprecatedFamilies: ["ecc-256"],
    },
    decryption: {
      // Existing archives must stay readable so they can be resealed.
      minDistinctAssumptionClasses: 1,
      deprecatedFamilies: ["ecc-256"],
    },
  },

  "cnsa-2.0": {
    id: "cnsa-2.0@2026-12",
    description:
      "CNSA 2.0 algorithm alignment: every algorithm must be a CNSA 2.0 algorithm (ML-KEM-1024, ML-DSA-87), so no non-CNSA partner such as SLH-DSA or ML-KEM-512 is admitted, and classical elliptic curves are disallowed. Covers algorithm selection only: cp.v1 transcripts and Merkle trees use SHA3-256, which is not a CNSA 2.0 hash, and CNSA 2.0 approves LMS/XMSS rather than SLH-DSA for hash-based signatures.",
    mode: "enforce",
    signing: {
      minDistinctAssumptionClasses: 1,
      requireQuantumResistant: true,
      requireAllQuantumResistant: true,
      requireCnsa2: true,
      requireAllCnsa2: true,
      minNistSecurityLevel: 5,
      disallowedFamilies: ["ecc-256", "ecc-384"],
    },
    encryption: {
      minDistinctAssumptionClasses: 1,
      requireQuantumResistant: true,
      requireAllQuantumResistant: true,
      requireCnsa2: true,
      requireAllCnsa2: true,
      minNistSecurityLevel: 5,
      disallowedFamilies: ["ecc-256", "ecc-384"],
    },
  },

  "multi-family-hedged": {
    id: "multi-family-hedged@2026-12",
    description:
      "Assumption-diversity policy. Signatures need two independent QUANTUM-RESISTANT assumption classes (e.g. ML-DSA + SLH-DSA), so they survive a quantum or classical break of either. Envelopes need two assumption classes plus quantum resistance (e.g. P-384 + ML-KEM-1024): this hedges a classical break of ML-KEM, but against a quantum adversary only the lattice component remains, because no second standardized PQ KEM class ships in OpenSSL yet. Requires module rank >= 5 for ML-DSA and >= 3 for ML-KEM, following the CIRG advice to use the highest security level each application supports. Disallows 256-bit elliptic curves.",
    mode: "enforce",
    signing: {
      minDistinctAssumptionClasses: 2,
      minDistinctQuantumResistantClasses: 2,
      requireQuantumResistant: true,
      minNistSecurityLevel: 3,
      minModuleRank: 5,
      disallowedFamilies: ["ecc-256"],
    },
    encryption: {
      minDistinctAssumptionClasses: 2,
      requireQuantumResistant: true,
      minNistSecurityLevel: 3,
      minModuleRank: 3,
      disallowedFamilies: ["ecc-256"],
    },
  },

  "hash-only-emergency": {
    id: "hash-only-emergency@2026-12",
    description:
      "Emergency policy for a structured-lattice break. New signatures must be SLH-DSA only. On verify, module-lattice and elliptic-curve signatures are distrusted rather than rejected, so existing ML-DSA + SLH-DSA bundles keep verifying on their SLH-DSA leg (and are flagged for resign). Encryption falls back to Level 5 CNSA 2.0 ML-KEM, as no standardized non-lattice KEM ships natively yet.",
    mode: "enforce",
    signing: {
      minDistinctAssumptionClasses: 1,
      requireQuantumResistant: true,
      requireAllQuantumResistant: true,
      requiredAssumptionClasses: ["hash-function"],
      disallowedAssumptionClasses: ["elliptic-curve-dlog", "module-lattice"],
    },
    verification: {
      minDistinctAssumptionClasses: 1,
      requireQuantumResistant: true,
      requiredAssumptionClasses: ["hash-function"],
      distrustedAssumptionClasses: ["elliptic-curve-dlog", "module-lattice"],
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
  readonly verification?: PolicyRuleSet;
  readonly encryption?: PolicyRuleSet;
  readonly decryption?: PolicyRuleSet;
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
  // Stage overrides inherit from the base's stage rules when present; otherwise they
  // stay undefined so evaluation falls back to the merged signing / encryption rules.
  const verification =
    base?.verification !== undefined || options.verification !== undefined
      ? mergeRuleSets(base?.verification ?? signing, options.verification)
      : undefined;
  const decryption =
    base?.decryption !== undefined || options.decryption !== undefined
      ? mergeRuleSets(base?.decryption ?? encryption, options.decryption)
      : undefined;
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
    ...(verification !== undefined ? { verification } : {}),
    ...(encryption !== undefined ? { encryption } : {}),
    ...(decryption !== undefined ? { decryption } : {}),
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
