import { decodeBase64Url } from "../encoding.js";
import { CounterpoiseCryptoError } from "../errors.js";
import {
  open,
  seal,
  unwrapEnvelopeDek,
  wrapDekForGrant,
  type EncryptedEnvelope,
  type EnvelopeGrant,
  type GrantSpec,
} from "../envelope/index.js";
import { verifyRoot } from "../merkle/index.js";
import {
  evaluatePolicy,
  type CryptoPolicy,
  type PolicyEvaluationResult,
  type UpgradeAction,
} from "../policy/index.js";
import type { Keyring } from "../provider/keyring.js";
import { defaultCryptoProvider } from "../provider/node.js";
import type {
  CryptoProvider,
  PrivateKeyRecord,
  PrivateKeyResolver,
  PublicKeyRecord,
  PublicKeyResolver,
} from "../provider/types.js";
import {
  getAlgorithm,
  getDistinctAssumptionClasses,
  getDistinctFamilies,
  type AlgorithmFamily,
  type AlgorithmId,
  type AssumptionClass,
  type KemAlgorithmId,
  type SigAlgorithmId,
} from "../registry/index.js";
import {
  sign,
  signDigestBundle,
  verify,
  type DirectSignatureBundle,
  type MerkleRootBundle,
  type SignatureBundle,
  type SignatureMode,
} from "../signing/index.js";

export type CounterpoiseArtifact = SignatureBundle | EncryptedEnvelope;

export interface ArtifactInspection {
  readonly version: "cp.sig.v1" | "cp.env.v1";
  readonly kind: "sig" | "kem";
  readonly mode?: SignatureMode;
  readonly treeSize?: number;
  readonly context: string;
  readonly declaredPolicyId: string;
  readonly createdAt: string;
  readonly serializedBytes: number;
  readonly algorithms: readonly AlgorithmId[];
  readonly families: readonly AlgorithmFamily[];
  readonly assumptionClasses: readonly AssumptionClass[];
  readonly hasQuantumResistant: boolean;
  readonly allQuantumResistant: boolean;
  readonly hasCnsa2: boolean;
  readonly grantCount?: number;
  readonly signatureCount?: number;
}

export function isSignatureBundle(artifact: CounterpoiseArtifact): artifact is SignatureBundle {
  return artifact.v === "cp.sig.v1";
}

export function isMerkleRootBundle(artifact: CounterpoiseArtifact): artifact is MerkleRootBundle {
  return artifact.v === "cp.sig.v1" && artifact.mode === "merkle-inclusion";
}

export function isEncryptedEnvelope(artifact: CounterpoiseArtifact): artifact is EncryptedEnvelope {
  return artifact.v === "cp.env.v1";
}

/**
 * Inspect a cp.sig.v1 (direct or merkle-inclusion) or cp.env.v1 artifact's
 * cryptographic posture without needing private or public keys.
 */
export function inspect(artifact: CounterpoiseArtifact): ArtifactInspection {
  const serializedBytes = Buffer.byteLength(JSON.stringify(artifact), "utf8");

  if (isSignatureBundle(artifact)) {
    const algs = artifact.signatures.map((s) => s.alg);
    const specs = algs.map((a) => getAlgorithm(a));
    return {
      version: artifact.v,
      kind: "sig",
      mode: artifact.mode,
      ...(artifact.mode === "merkle-inclusion" ? { treeSize: artifact.treeSize } : {}),
      context: artifact.context,
      declaredPolicyId: artifact.policyId,
      createdAt: artifact.createdAt,
      serializedBytes,
      algorithms: algs,
      families: getDistinctFamilies(algs),
      assumptionClasses: getDistinctAssumptionClasses(algs),
      hasQuantumResistant: specs.some((s) => s.quantumResistant),
      allQuantumResistant: specs.length > 0 && specs.every((s) => s.quantumResistant),
      hasCnsa2: specs.some((s) => s.cnsa2Approved),
      signatureCount: artifact.signatures.length,
    };
  }

  const allAlgs = artifact.grants.flatMap((g) => g.components.map((c) => c.alg));
  const uniqueAlgs = [...new Set(allAlgs)];
  const specs = uniqueAlgs.map((a) => getAlgorithm(a));
  return {
    version: artifact.v,
    kind: "kem",
    context: artifact.context,
    declaredPolicyId: artifact.policyId,
    createdAt: artifact.createdAt,
    serializedBytes,
    algorithms: uniqueAlgs,
    families: getDistinctFamilies(uniqueAlgs),
    assumptionClasses: getDistinctAssumptionClasses(uniqueAlgs),
    hasQuantumResistant: specs.some((s) => s.quantumResistant),
    allQuantumResistant: specs.length > 0 && specs.every((s) => s.quantumResistant),
    hasCnsa2: specs.some((s) => s.cnsa2Approved),
    grantCount: artifact.grants.length,
  };
}

/**
 * Evaluate a serialized artifact's declared algorithms against a local CryptoPolicy
 * without performing decryption or signature verification. Existing artifacts are
 * judged by the policy's verify / open rules (falling back to signing / encryption).
 * For multi-grant envelopes, returns the evaluation of the best-scoring grant.
 */
export function evaluateArtifact(
  artifact: CounterpoiseArtifact,
  policy: CryptoPolicy,
): PolicyEvaluationResult {
  const serializedBytes = Buffer.byteLength(JSON.stringify(artifact), "utf8");

  if (isSignatureBundle(artifact)) {
    return evaluatePolicy({
      operation: "sig",
      algorithms: artifact.signatures.map((s) => s.alg),
      policy,
      artifactBytes: serializedBytes,
      lifecycleStage: "verify",
    });
  }

  const { onAuditEvent: _ignored, ...silentPolicy } = policy;
  const scored = artifact.grants.map((grant) => {
    const preview = evaluatePolicy({
      operation: "kem",
      algorithms: grant.components.map((c) => c.alg),
      policy: silentPolicy,
      artifactBytes: serializedBytes,
      lifecycleStage: "open",
    });
    const score =
      (preview.compliant ? 1000 : 0) -
      preview.violations.length * 100 -
      preview.warnings.length * 10 +
      preview.observedAssumptionClasses.length;
    return { grant, score };
  });

  scored.sort((a, b) => b.score - a.score);
  const best = scored[0]!;
  return evaluatePolicy({
    operation: "kem",
    algorithms: best.grant.components.map((c) => c.alg),
    policy,
    artifactBytes: serializedBytes,
    lifecycleStage: "open",
  });
}

export interface UpgradeCheckResult {
  readonly upgrade: boolean;
  readonly action: UpgradeAction;
  readonly evaluation: PolicyEvaluationResult;
}

/**
 * Determine whether an existing signature bundle or encrypted envelope should
 * be upgraded (resigned, rewrapped, or resealed) under a target CryptoPolicy.
 */
export function needsUpgrade(
  artifact: CounterpoiseArtifact,
  policy: CryptoPolicy,
): UpgradeCheckResult {
  const evaluation = evaluateArtifact(artifact, policy);
  return {
    upgrade: evaluation.needsUpgrade,
    action: evaluation.recommendedAction,
    evaluation,
  };
}

export interface RewrapOptions {
  readonly resolveKey: PrivateKeyResolver | Keyring;
  readonly readPolicy: CryptoPolicy;
  readonly targetPolicy: CryptoPolicy;
  readonly newRecipients?: readonly PublicKeyRecord<KemAlgorithmId>[];
  readonly newGrants?: readonly GrantSpec[];
  readonly newGrantId?: string;
  readonly preserveExistingGrants?: boolean;
  readonly expectedContext?: string;
  readonly provider?: CryptoProvider;
}

/**
 * Re-wrap an envelope's existing DEK under new KEM grants without re-encrypting
 * the payload. Fast for key rotation when prior ciphertext was not exposed to HNDL.
 * Use reseal() when retiring a potentially compromised or harvested classical KEM.
 */
export async function rewrap(
  envelope: EncryptedEnvelope,
  options: RewrapOptions,
): Promise<EncryptedEnvelope> {
  const provider = options.provider ?? defaultCryptoProvider();

  const { dek } = await unwrapEnvelopeDek(envelope, {
    resolveKey: options.resolveKey,
    policy: options.readPolicy,
    ...(options.expectedContext !== undefined
      ? { expectedContext: options.expectedContext }
      : {}),
    provider,
  });

  const grantSpecs: readonly GrantSpec[] =
    options.newGrants && options.newGrants.length > 0
      ? options.newGrants
      : options.newRecipients && options.newRecipients.length > 0
        ? [{ grantId: options.newGrantId ?? "rewrapped", recipients: options.newRecipients }]
        : [];

  if (grantSpecs.length === 0) {
    throw new CounterpoiseCryptoError("rewrap() requires either newRecipients or newGrants");
  }

  const createdGrants: EnvelopeGrant[] = [];
  for (const spec of grantSpecs) {
    createdGrants.push(
      await wrapDekForGrant(dek, spec, envelope.context, options.targetPolicy, provider),
    );
  }

  const grants: EnvelopeGrant[] = options.preserveExistingGrants
    ? [...envelope.grants, ...createdGrants]
    : createdGrants;

  return {
    ...envelope,
    policyId: options.targetPolicy.id,
    createdAt: new Date().toISOString(),
    grants,
  };
}

export interface ResealOptions {
  readonly resolveKey: PrivateKeyResolver | Keyring;
  readonly readPolicy: CryptoPolicy;
  readonly targetPolicy: CryptoPolicy;
  readonly newRecipients?: readonly PublicKeyRecord<KemAlgorithmId>[];
  readonly newGrants?: readonly GrantSpec[];
  readonly newGrantId?: string;
  readonly expectedContext?: string;
  readonly provider?: CryptoProvider;
}

/**
 * Fully decrypt and re-encrypt an envelope with a fresh random 256-bit DEK,
 * fresh AEAD nonce, and new policy-compliant KEM grants.
 * Required when retiring a deprecated/harvested classical KEM (such as ecc-256).
 */
export async function reseal(
  envelope: EncryptedEnvelope,
  options: ResealOptions,
): Promise<EncryptedEnvelope> {
  const provider = options.provider ?? defaultCryptoProvider();

  const opened = await open(envelope, {
    resolveKey: options.resolveKey,
    policy: options.readPolicy,
    ...(options.expectedContext !== undefined
      ? { expectedContext: options.expectedContext }
      : {}),
    provider,
  });

  return seal(opened.plaintext, {
    ...(options.newRecipients !== undefined ? { recipients: options.newRecipients } : {}),
    ...(options.newGrants !== undefined ? { grants: options.newGrants } : {}),
    ...(options.newGrantId !== undefined ? { grantId: options.newGrantId } : {}),
    policy: options.targetPolicy,
    context: envelope.context,
    provider,
  });
}

export interface ResignOptions {
  readonly resolveKey: PublicKeyResolver | Keyring;
  readonly readPolicy: CryptoPolicy;
  readonly targetPolicy: CryptoPolicy;
  readonly newSigners: readonly PrivateKeyRecord<SigAlgorithmId>[];
  readonly expectedContext?: string;
  readonly provider?: CryptoProvider;
}

/**
 * Verify an existing direct cp.sig.v1 bundle under readPolicy and issue a fresh
 * DirectSignatureBundle under targetPolicy preserving the original context.
 */
export async function resign(
  payload: Uint8Array | string,
  bundle: DirectSignatureBundle,
  options: ResignOptions,
): Promise<DirectSignatureBundle> {
  const provider = options.provider ?? defaultCryptoProvider();

  const verified = await verify(payload, bundle, {
    resolveKey: options.resolveKey,
    policy: options.readPolicy,
    ...(options.expectedContext !== undefined
      ? { expectedContext: options.expectedContext }
      : {}),
    provider,
  });

  if (!verified.ok) {
    throw new CounterpoiseCryptoError(
      `Cannot resign invalid or unauthorized bundle: ${verified.reason ?? "verification failed"}`,
    );
  }

  return sign(payload, {
    signers: options.newSigners,
    policy: options.targetPolicy,
    context: bundle.context,
    provider,
  });
}

/**
 * Verify an existing MerkleRootBundle under readPolicy and re-sign its Merkle root
 * and treeSize under targetPolicy. All existing per-artifact cp.proof.v1 inclusion
 * proofs remain valid with zero regeneration and zero file re-hashing.
 */
export async function resignRoot(
  rootBundle: MerkleRootBundle,
  options: ResignOptions,
): Promise<MerkleRootBundle> {
  const provider = options.provider ?? defaultCryptoProvider();

  const verified = await verifyRoot(rootBundle, {
    resolveKey: options.resolveKey,
    policy: options.readPolicy,
    ...(options.expectedContext !== undefined
      ? { expectedContext: options.expectedContext }
      : {}),
    provider,
  });

  if (!verified.ok) {
    throw new CounterpoiseCryptoError(
      `Cannot resign invalid or unauthorized Merkle root: ${verified.reason ?? "verification failed"}`,
    );
  }

  const rootDigest = decodeBase64Url(rootBundle.payloadDigest, "rootBundle.payloadDigest");
  return (await signDigestBundle(
    rootDigest,
    {
      signers: options.newSigners,
      policy: options.targetPolicy,
      context: rootBundle.context,
      provider,
    },
    { mode: "merkle-inclusion", treeSize: rootBundle.treeSize },
  )) as MerkleRootBundle;
}
