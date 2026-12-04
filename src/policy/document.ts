import {
  ALGORITHM_FAMILIES,
  ASSUMPTION_CLASSES,
  type AlgorithmFamily,
  type AssumptionClass,
  type NistSecurityLevel,
} from "../registry/index.js";
import { POLICY_PRESETS, createPolicy, type BuiltinPolicyPresetName } from "./presets.js";
import type { CryptoPolicy, PolicyMode, PolicyRuleSet } from "./types.js";

/** Version tag every declarative policy document must carry. */
export const POLICY_DOCUMENT_VERSION = "cp.policy.v1" as const;

/**
 * A declarative, JSON-serializable CryptoPolicy (`cp.policy.v1`). Security teams can
 * version these files and load them in CI (`counterpoise ... --policy-file`) or at
 * runtime (`parsePolicyDocument`) without writing TypeScript.
 * See `schema/cp-policy-v1.schema.json` for the published JSON Schema.
 */
export interface PolicyDocument {
  readonly $schema?: string;
  readonly v: typeof POLICY_DOCUMENT_VERSION;
  readonly id: string;
  readonly description?: string;
  readonly mode?: PolicyMode;
  /**
   * Built-in preset to inherit from; each rule set in the document is merged over the
   * preset's rule set for that stage, key by key. Without `extends`, each stage is taken
   * exactly as written (verification / decryption do not inherit signing / encryption keys;
   * an omitted verification / decryption stage falls back to signing / encryption).
   */
  readonly extends?: BuiltinPolicyPresetName;
  readonly signing?: PolicyRuleSet;
  readonly verification?: PolicyRuleSet;
  readonly encryption?: PolicyRuleSet;
  readonly decryption?: PolicyRuleSet;
  readonly revokedKeyIds?: readonly string[];
  readonly now?: string;
  readonly allowExpiredKeysForHistoricalVerify?: boolean;
}

const NIST_LEVELS: readonly NistSecurityLevel[] = [1, 2, 3, 5];

const COUNT_RULES = [
  "minDistinctAssumptionClasses",
  "minDistinctQuantumResistantClasses",
  "minModuleRank",
] as const;
const BOOLEAN_RULES = [
  "requireQuantumResistant",
  "requireAllQuantumResistant",
  "requireCnsa2",
  "requireAllCnsa2",
] as const;
const FAMILY_LIST_RULES = [
  "allowedFamilies",
  "disallowedFamilies",
  "deprecatedFamilies",
  "distrustedFamilies",
] as const;
const CLASS_LIST_RULES = [
  "distrustedAssumptionClasses",
  "requiredAssumptionClasses",
  "disallowedAssumptionClasses",
] as const;

/** Every key a `cp.policy.v1` rule set may contain. Unknown keys are rejected. */
export const POLICY_RULE_KEYS: readonly (keyof PolicyRuleSet)[] = Object.freeze([
  ...COUNT_RULES,
  ...BOOLEAN_RULES,
  ...FAMILY_LIST_RULES,
  ...CLASS_LIST_RULES,
  "minNistSecurityLevel",
  "maxArtifactBytes",
]);

const STAGE_KEYS = ["signing", "verification", "encryption", "decryption"] as const;

const TOP_LEVEL_KEYS: readonly string[] = [
  "$schema",
  "v",
  "id",
  "description",
  "mode",
  "extends",
  ...STAGE_KEYS,
  "revokedKeyIds",
  "now",
  "allowExpiredKeysForHistoricalVerify",
];

/** Thrown when a policy document fails validation; `issues` lists every problem found. */
export class CounterpoisePolicyDocumentError extends Error {
  readonly issues: readonly string[];

  constructor(issues: readonly string[]) {
    super(`Invalid ${POLICY_DOCUMENT_VERSION} policy document:\n  - ${issues.join("\n  - ")}`);
    this.name = "CounterpoisePolicyDocumentError";
    this.issues = issues;
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function validateRuleSet(value: unknown, path: string, issues: string[]): PolicyRuleSet | undefined {
  if (!isPlainObject(value)) {
    issues.push(`${path} must be an object`);
    return undefined;
  }
  const out: Record<string, unknown> = {};
  for (const [key, raw] of Object.entries(value)) {
    const at = `${path}.${key}`;
    if ((COUNT_RULES as readonly string[]).includes(key)) {
      if (!Number.isInteger(raw) || (raw as number) < 0 || (raw as number) > 64) {
        issues.push(`${at} must be an integer between 0 and 64`);
      } else out[key] = raw;
    } else if ((BOOLEAN_RULES as readonly string[]).includes(key)) {
      if (typeof raw !== "boolean") issues.push(`${at} must be a boolean`);
      else out[key] = raw;
    } else if ((FAMILY_LIST_RULES as readonly string[]).includes(key)) {
      const list = validateEnumList(raw, at, ALGORITHM_FAMILIES, issues);
      if (list) out[key] = list as AlgorithmFamily[];
    } else if ((CLASS_LIST_RULES as readonly string[]).includes(key)) {
      const list = validateEnumList(raw, at, ASSUMPTION_CLASSES, issues);
      if (list) out[key] = list as AssumptionClass[];
    } else if (key === "minNistSecurityLevel") {
      if (!NIST_LEVELS.includes(raw as NistSecurityLevel)) {
        issues.push(`${at} must be one of ${NIST_LEVELS.join(", ")}`);
      } else out[key] = raw;
    } else if (key === "maxArtifactBytes") {
      if (!Number.isInteger(raw) || (raw as number) < 1) {
        issues.push(`${at} must be a positive integer`);
      } else out[key] = raw;
    } else {
      issues.push(`${at} is not a recognized rule (allowed: ${POLICY_RULE_KEYS.join(", ")})`);
    }
  }
  return out as PolicyRuleSet;
}

function validateEnumList(
  raw: unknown,
  path: string,
  allowed: readonly string[],
  issues: string[],
): string[] | undefined {
  if (!Array.isArray(raw)) {
    issues.push(`${path} must be an array`);
    return undefined;
  }
  const out: string[] = [];
  raw.forEach((item, i) => {
    if (typeof item !== "string" || !allowed.includes(item)) {
      issues.push(`${path}[${i}] must be one of: ${allowed.join(", ")}`);
    } else if (out.includes(item)) {
      issues.push(`${path}[${i}] duplicates "${item}"`);
    } else {
      out.push(item);
    }
  });
  return out;
}

/**
 * Strictly validate a parsed `cp.policy.v1` JSON document and turn it into a CryptoPolicy.
 * Unknown keys, unknown families or assumption classes, and malformed values are all
 * rejected with a CounterpoisePolicyDocumentError listing every issue, so a typo in a
 * security policy can never silently weaken it.
 */
export function parsePolicyDocument(input: unknown): CryptoPolicy {
  const issues: string[] = [];
  if (!isPlainObject(input)) {
    throw new CounterpoisePolicyDocumentError(["document must be a JSON object"]);
  }

  for (const key of Object.keys(input)) {
    if (!TOP_LEVEL_KEYS.includes(key)) issues.push(`"${key}" is not a recognized top-level key`);
  }
  if (input["v"] !== POLICY_DOCUMENT_VERSION) {
    issues.push(`"v" must be "${POLICY_DOCUMENT_VERSION}"`);
  }
  if (input["$schema"] !== undefined && typeof input["$schema"] !== "string") {
    issues.push(`"$schema" must be a string`);
  }
  const id = input["id"];
  if (typeof id !== "string" || id.trim().length === 0) issues.push(`"id" must be a non-empty string`);
  const description = input["description"];
  if (description !== undefined && typeof description !== "string") {
    issues.push(`"description" must be a string`);
  }
  const mode = input["mode"];
  if (mode !== undefined && mode !== "enforce" && mode !== "audit") {
    issues.push(`"mode" must be "enforce" or "audit"`);
  }
  const ext = input["extends"];
  if (ext !== undefined && (typeof ext !== "string" || !(ext in POLICY_PRESETS))) {
    issues.push(`"extends" must be one of: ${Object.keys(POLICY_PRESETS).join(", ")}`);
  }

  const stages: Partial<Record<(typeof STAGE_KEYS)[number], PolicyRuleSet>> = {};
  for (const stage of STAGE_KEYS) {
    if (input[stage] !== undefined) {
      const rules = validateRuleSet(input[stage], stage, issues);
      if (rules) stages[stage] = rules;
    }
  }

  const revoked = input["revokedKeyIds"];
  if (
    revoked !== undefined &&
    (!Array.isArray(revoked) || revoked.some((k) => typeof k !== "string" || k.length === 0))
  ) {
    issues.push(`"revokedKeyIds" must be an array of non-empty strings`);
  }
  const now = input["now"];
  if (now !== undefined && (typeof now !== "string" || Number.isNaN(Date.parse(now)))) {
    issues.push(`"now" must be an ISO-8601 timestamp string`);
  }
  const allowExpired = input["allowExpiredKeysForHistoricalVerify"];
  if (allowExpired !== undefined && typeof allowExpired !== "boolean") {
    issues.push(`"allowExpiredKeysForHistoricalVerify" must be a boolean`);
  }

  if (issues.length > 0) throw new CounterpoisePolicyDocumentError(issues);

  const policy = createPolicy({
    id: id as string,
    ...(description !== undefined ? { description: description as string } : {}),
    ...(mode !== undefined ? { mode: mode as PolicyMode } : {}),
    ...(ext !== undefined ? { extends: ext as BuiltinPolicyPresetName } : {}),
    ...(stages.signing !== undefined ? { signing: stages.signing } : {}),
    ...(stages.verification !== undefined ? { verification: stages.verification } : {}),
    ...(stages.encryption !== undefined ? { encryption: stages.encryption } : {}),
    ...(stages.decryption !== undefined ? { decryption: stages.decryption } : {}),
    ...(revoked !== undefined ? { revokedKeyIds: [...(revoked as string[])] } : {}),
    ...(now !== undefined ? { now: now as string } : {}),
    ...(allowExpired !== undefined ? { allowExpiredKeysForHistoricalVerify: allowExpired as boolean } : {}),
  });
  if (ext !== undefined) return policy;
  // Without "extends", every stage written in the document is complete as written: an
  // explicit verification / decryption rule set does not inherit signing / encryption keys.
  // (A stage left out still falls back to signing / encryption at evaluation time.)
  return {
    ...policy,
    ...(stages.verification !== undefined ? { verification: stages.verification } : {}),
    ...(stages.decryption !== undefined ? { decryption: stages.decryption } : {}),
  };
}

/**
 * Serialize a CryptoPolicy (for example a built-in preset) as a standalone `cp.policy.v1`
 * document, a convenient starting point for a versioned policy file. Runtime-only fields
 * (`onAuditEvent`) are dropped.
 */
export function policyToDocument(policy: CryptoPolicy): PolicyDocument {
  const now = policy.now instanceof Date ? policy.now.toISOString() : policy.now;
  return {
    v: POLICY_DOCUMENT_VERSION,
    id: policy.id,
    ...(policy.description !== undefined ? { description: policy.description } : {}),
    mode: policy.mode,
    ...(policy.signing !== undefined ? { signing: policy.signing } : {}),
    ...(policy.verification !== undefined ? { verification: policy.verification } : {}),
    ...(policy.encryption !== undefined ? { encryption: policy.encryption } : {}),
    ...(policy.decryption !== undefined ? { decryption: policy.decryption } : {}),
    ...(policy.revokedKeyIds !== undefined ? { revokedKeyIds: policy.revokedKeyIds } : {}),
    ...(now !== undefined ? { now } : {}),
    ...(policy.allowExpiredKeysForHistoricalVerify !== undefined
      ? { allowExpiredKeysForHistoricalVerify: policy.allowExpiredKeysForHistoricalVerify }
      : {}),
  };
}
