/**
 * Mathematical assumption classes representing independent hardness foundations.
 * Policy diversity checks count distinct AssumptionClass values, preventing
 * "fake diversity" (e.g. combining P-256 and P-384, which share ECDLP).
 */
export const ASSUMPTION_CLASSES = Object.freeze([
  "elliptic-curve-dlog",
  "integer-factoring",
  "module-lattice",
  /**
   * Plain (unstructured) LWE, e.g. FrodoKEM. Kept distinct from module-lattice: the
   * Nov 2026 quantum algorithm targets low-rank module lattices over cyclotomic rings,
   * while its companion reductions strengthened confidence in unstructured lattices.
   * No registered algorithm uses this class yet (reserved for custom providers).
   */
  "unstructured-lattice",
  /** Code-based KEMs (HQC, Classic McEliece). Reserved until runtime support lands. */
  "code-based",
  "hash-function",
] as const);

export type AssumptionClass = (typeof ASSUMPTION_CLASSES)[number];

/** Assumption classes that a cryptographically relevant quantum computer is known to break (Shor). */
export const QUANTUM_BROKEN_ASSUMPTION_CLASSES: readonly AssumptionClass[] = Object.freeze([
  "elliptic-curve-dlog",
  "integer-factoring",
]);

/**
 * Granular algorithm parameter families.
 * Allows policies to deprecate or disallow specific parameter tiers
 * (such as 256-bit elliptic curves) while permitting larger interim stopgaps (ecc-384).
 */
export const ALGORITHM_FAMILIES = Object.freeze([
  "ecc-256",
  "ecc-384",
  "rsa-3072",
  "structured-lattice",
  "hash-based",
] as const);

export type AlgorithmFamily = (typeof ALGORITHM_FAMILIES)[number];

/**
 * Informative classification of how much algebraic structure an assumption exposes
 * (rich algebraic structure, structured lattices, or minimal hash assumptions).
 */
export type MathToMuddleTier =
  | "high-algebraic"
  | "structured-algebraic"
  | "minimal-hash";

export type NistSecurityLevel = 1 | 2 | 3 | 5;

export type SigAlgorithmId =
  | "ed25519"
  | "ecdsa-p256"
  | "ecdsa-p384"
  | "ml-dsa-44"
  | "ml-dsa-65"
  | "ml-dsa-87"
  | "slh-dsa-sha2-128s"
  | "slh-dsa-sha2-128f"
  | "slh-dsa-sha2-256s"
  | "slh-dsa-shake-256f";

export type KemAlgorithmId =
  | "x25519"
  | "ecdh-p384"
  | "ml-kem-512"
  | "ml-kem-768"
  | "ml-kem-1024";

export type AlgorithmId = SigAlgorithmId | KemAlgorithmId;
export type AlgorithmKind = "sig" | "kem";

export interface AlgorithmSpec {
  readonly id: AlgorithmId;
  readonly kind: AlgorithmKind;
  readonly standard: string;
  readonly family: AlgorithmFamily;
  readonly assumptionClass: AssumptionClass;
  readonly quantumResistant: boolean;
  readonly nistSecurityLevel: NistSecurityLevel;
  readonly cnsa2Approved: boolean;
  readonly mathToMuddle: MathToMuddleTier;
  readonly approxOutputBytes: number;
  /**
   * Module rank for module-lattice schemes: k for ML-KEM (2/3/4), and min(k, l) of the
   * k x l matrix for ML-DSA (4/5/7). The Nov 2026 quantum algorithm's cost is exponential
   * in a polynomial of the module rank, so rank is the parameter that matters if it improves.
   */
  readonly moduleRank?: number;
  /** Raw module matrix dimensions (k rows, l columns) for module-lattice schemes. */
  readonly moduleDimensions?: { readonly k: number; readonly l: number };
  readonly notes: string;
}

const REGISTRY_ENTRIES: Record<AlgorithmId, AlgorithmSpec> = {
  // --- Digital Signatures ---
  ed25519: {
    id: "ed25519",
    kind: "sig",
    standard: "RFC 8032",
    family: "ecc-256",
    assumptionClass: "elliptic-curve-dlog",
    quantumResistant: false,
    nistSecurityLevel: 1,
    cnsa2Approved: false,
    mathToMuddle: "high-algebraic",
    approxOutputBytes: 64,
    notes: "256-bit Edwards curve; flagged for accelerated retirement in Dec 2026 guidance.",
  },
  "ecdsa-p256": {
    id: "ecdsa-p256",
    kind: "sig",
    standard: "FIPS 186-5",
    family: "ecc-256",
    assumptionClass: "elliptic-curve-dlog",
    quantumResistant: false,
    nistSecurityLevel: 1,
    cnsa2Approved: false,
    mathToMuddle: "high-algebraic",
    approxOutputBytes: 72,
    notes: "NIST P-256 ECDSA (SHA-256); flagged for accelerated retirement in Dec 2026 guidance.",
  },
  "ecdsa-p384": {
    id: "ecdsa-p384",
    kind: "sig",
    standard: "FIPS 186-5",
    family: "ecc-384",
    assumptionClass: "elliptic-curve-dlog",
    quantumResistant: false,
    nistSecurityLevel: 3,
    cnsa2Approved: false,
    mathToMuddle: "high-algebraic",
    approxOutputBytes: 104,
    notes: "NIST P-384 ECDSA (SHA-384); CNSA 1.0 classical stopgap, not quantum-resistant.",
  },
  "ml-dsa-44": {
    id: "ml-dsa-44",
    kind: "sig",
    standard: "FIPS 204",
    family: "structured-lattice",
    assumptionClass: "module-lattice",
    quantumResistant: true,
    nistSecurityLevel: 2,
    cnsa2Approved: false,
    mathToMuddle: "structured-algebraic",
    approxOutputBytes: 2420,
    moduleRank: 4,
    moduleDimensions: { k: 4, l: 4 },
    notes: "Module-Lattice Digital Signature Algorithm (NIST Level 2, smallest parameter set).",
  },
  "ml-dsa-65": {
    id: "ml-dsa-65",
    kind: "sig",
    standard: "FIPS 204",
    family: "structured-lattice",
    assumptionClass: "module-lattice",
    quantumResistant: true,
    nistSecurityLevel: 3,
    cnsa2Approved: false,
    mathToMuddle: "structured-algebraic",
    approxOutputBytes: 3309,
    moduleRank: 5,
    moduleDimensions: { k: 6, l: 5 },
    notes: "Module-Lattice Digital Signature Algorithm (NIST Level 3).",
  },
  "ml-dsa-87": {
    id: "ml-dsa-87",
    kind: "sig",
    standard: "FIPS 204",
    family: "structured-lattice",
    assumptionClass: "module-lattice",
    quantumResistant: true,
    nistSecurityLevel: 5,
    cnsa2Approved: true,
    mathToMuddle: "structured-algebraic",
    approxOutputBytes: 4627,
    moduleRank: 7,
    moduleDimensions: { k: 8, l: 7 },
    notes: "Module-Lattice Digital Signature Algorithm (NIST Level 5, CNSA 2.0).",
  },
  "slh-dsa-sha2-128s": {
    id: "slh-dsa-sha2-128s",
    kind: "sig",
    standard: "FIPS 205",
    family: "hash-based",
    assumptionClass: "hash-function",
    quantumResistant: true,
    nistSecurityLevel: 1,
    cnsa2Approved: false,
    mathToMuddle: "minimal-hash",
    approxOutputBytes: 7856,
    notes: "Stateless hash-based signature (small variant); conservative non-lattice hedge.",
  },
  "slh-dsa-sha2-128f": {
    id: "slh-dsa-sha2-128f",
    kind: "sig",
    standard: "FIPS 205",
    family: "hash-based",
    assumptionClass: "hash-function",
    quantumResistant: true,
    nistSecurityLevel: 1,
    cnsa2Approved: false,
    mathToMuddle: "minimal-hash",
    approxOutputBytes: 17088,
    notes: "Stateless hash-based signature (fast variant); low latency, larger output.",
  },
  "slh-dsa-sha2-256s": {
    id: "slh-dsa-sha2-256s",
    kind: "sig",
    standard: "FIPS 205",
    family: "hash-based",
    assumptionClass: "hash-function",
    quantumResistant: true,
    nistSecurityLevel: 5,
    cnsa2Approved: false,
    mathToMuddle: "minimal-hash",
    approxOutputBytes: 29792,
    notes: "Stateless hash-based signature (NIST Level 5, small variant).",
  },
  "slh-dsa-shake-256f": {
    id: "slh-dsa-shake-256f",
    kind: "sig",
    standard: "FIPS 205",
    family: "hash-based",
    assumptionClass: "hash-function",
    quantumResistant: true,
    nistSecurityLevel: 5,
    cnsa2Approved: false,
    mathToMuddle: "minimal-hash",
    approxOutputBytes: 49856,
    notes: "Stateless hash-based signature (NIST Level 5, SHAKE fast variant).",
  },

  // --- Key Encapsulation & Agreement ---
  x25519: {
    id: "x25519",
    kind: "kem",
    standard: "RFC 7748",
    family: "ecc-256",
    assumptionClass: "elliptic-curve-dlog",
    quantumResistant: false,
    nistSecurityLevel: 1,
    cnsa2Approved: false,
    mathToMuddle: "high-algebraic",
    approxOutputBytes: 32,
    notes: "256-bit Montgomery curve ECDH; flagged for accelerated retirement in Dec 2026 guidance.",
  },
  "ecdh-p384": {
    id: "ecdh-p384",
    kind: "kem",
    standard: "NIST SP 800-56A",
    family: "ecc-384",
    assumptionClass: "elliptic-curve-dlog",
    quantumResistant: false,
    nistSecurityLevel: 3,
    cnsa2Approved: false,
    mathToMuddle: "high-algebraic",
    approxOutputBytes: 97,
    notes: "NIST P-384 ECDH; CNSA 1.0 classical stopgap and classical half for P-384+ML-KEM-1024 hybrids.",
  },
  "ml-kem-512": {
    id: "ml-kem-512",
    kind: "kem",
    standard: "FIPS 203",
    family: "structured-lattice",
    assumptionClass: "module-lattice",
    quantumResistant: true,
    nistSecurityLevel: 1,
    cnsa2Approved: false,
    mathToMuddle: "structured-algebraic",
    approxOutputBytes: 768,
    moduleRank: 2,
    moduleDimensions: { k: 2, l: 2 },
    notes: "Module-Lattice KEM (NIST Level 1, rank 2). Lowest rank; avoid for long-lived data.",
  },
  "ml-kem-768": {
    id: "ml-kem-768",
    kind: "kem",
    standard: "FIPS 203",
    family: "structured-lattice",
    assumptionClass: "module-lattice",
    quantumResistant: true,
    nistSecurityLevel: 3,
    cnsa2Approved: false,
    mathToMuddle: "structured-algebraic",
    approxOutputBytes: 1088,
    moduleRank: 3,
    moduleDimensions: { k: 3, l: 3 },
    notes: "Module-Lattice Key Encapsulation Mechanism (NIST Level 3 default).",
  },
  "ml-kem-1024": {
    id: "ml-kem-1024",
    kind: "kem",
    standard: "FIPS 203",
    family: "structured-lattice",
    assumptionClass: "module-lattice",
    quantumResistant: true,
    nistSecurityLevel: 5,
    cnsa2Approved: true,
    mathToMuddle: "structured-algebraic",
    approxOutputBytes: 1568,
    moduleRank: 4,
    moduleDimensions: { k: 4, l: 4 },
    notes: "Module-Lattice Key Encapsulation Mechanism (NIST Level 5, CNSA 2.0).",
  },
};

export const ALGORITHM_REGISTRY: Readonly<Record<AlgorithmId, AlgorithmSpec>> =
  Object.freeze(REGISTRY_ENTRIES);

export function isKnownAlgorithm(id: string): id is AlgorithmId {
  return Object.prototype.hasOwnProperty.call(ALGORITHM_REGISTRY, id);
}

export function isSigAlgorithm(id: string): id is SigAlgorithmId {
  return isKnownAlgorithm(id) && ALGORITHM_REGISTRY[id].kind === "sig";
}

export function isKemAlgorithm(id: string): id is KemAlgorithmId {
  return isKnownAlgorithm(id) && ALGORITHM_REGISTRY[id].kind === "kem";
}

export function getAlgorithm(id: string): AlgorithmSpec {
  if (!isKnownAlgorithm(id)) {
    throw new Error(`Unknown Counterpoise algorithm: "${id}"`);
  }
  return ALGORITHM_REGISTRY[id];
}

export function getSigAlgorithm(id: string): AlgorithmSpec & { readonly id: SigAlgorithmId; readonly kind: "sig" } {
  if (!isSigAlgorithm(id)) {
    throw new Error(`Algorithm "${id}" is not a supported signature algorithm`);
  }
  return ALGORITHM_REGISTRY[id] as AlgorithmSpec & { readonly id: SigAlgorithmId; readonly kind: "sig" };
}

export function getKemAlgorithm(id: string): AlgorithmSpec & { readonly id: KemAlgorithmId; readonly kind: "kem" } {
  if (!isKemAlgorithm(id)) {
    throw new Error(`Algorithm "${id}" is not a supported KEM/key-agreement algorithm`);
  }
  return ALGORITHM_REGISTRY[id] as AlgorithmSpec & { readonly id: KemAlgorithmId; readonly kind: "kem" };
}

export interface AlgorithmFilter {
  readonly kind?: AlgorithmKind;
  readonly family?: AlgorithmFamily;
  readonly assumptionClass?: AssumptionClass;
  readonly quantumResistant?: boolean;
  readonly cnsa2Approved?: boolean;
}

export function listAlgorithms(filter?: AlgorithmFilter): readonly AlgorithmSpec[] {
  const all = Object.values(ALGORITHM_REGISTRY);
  if (!filter) return all;
  return all.filter((spec) => {
    if (filter.kind !== undefined && spec.kind !== filter.kind) return false;
    if (filter.family !== undefined && spec.family !== filter.family) return false;
    if (filter.assumptionClass !== undefined && spec.assumptionClass !== filter.assumptionClass) return false;
    if (filter.quantumResistant !== undefined && spec.quantumResistant !== filter.quantumResistant) return false;
    if (filter.cnsa2Approved !== undefined && spec.cnsa2Approved !== filter.cnsa2Approved) return false;
    return true;
  });
}

export function getDistinctAssumptionClasses(algs: readonly AlgorithmId[]): readonly AssumptionClass[] {
  const classes = new Set<AssumptionClass>();
  for (const id of algs) {
    classes.add(getAlgorithm(id).assumptionClass);
  }
  return [...classes];
}

/**
 * Distinct assumption classes contributed only by quantum-resistant algorithms.
 * This is the diversity that survives an adversary holding a quantum computer:
 * P-384 + ML-KEM-1024 has two assumption classes but only one quantum-resistant class.
 */
export function getDistinctQuantumResistantClasses(algs: readonly AlgorithmId[]): readonly AssumptionClass[] {
  const classes = new Set<AssumptionClass>();
  for (const id of algs) {
    const spec = getAlgorithm(id);
    if (spec.quantumResistant) classes.add(spec.assumptionClass);
  }
  return [...classes];
}

export function getDistinctFamilies(algs: readonly AlgorithmId[]): readonly AlgorithmFamily[] {
  const families = new Set<AlgorithmFamily>();
  for (const id of algs) {
    families.add(getAlgorithm(id).family);
  }
  return [...families];
}
