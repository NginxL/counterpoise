import {
  compareLex,
  concatBytes,
  constantTimeEqual,
  decodeBase64Url,
  domainPrefix,
  encodeBase64Url,
  lp,
  lpStr,
  toBytes,
  u32be,
} from "../encoding.js";
import { CounterpoiseCryptoError, CounterpoisePolicyError } from "../errors.js";
import { evaluatePolicy, type CryptoPolicy, type PolicyEvaluationResult } from "../policy/index.js";
import { Keyring } from "../provider/keyring.js";
import { defaultCryptoProvider } from "../provider/node.js";
import type {
  CryptoProvider,
  PrivateKeyRecord,
  PublicKeyResolver,
} from "../provider/types.js";
import {
  getSigAlgorithm,
  isSigAlgorithm,
  type AlgorithmFamily,
  type AssumptionClass,
  type SigAlgorithmId,
} from "../registry/index.js";

export interface SignatureEntry {
  readonly keyId: string;
  readonly alg: SigAlgorithmId;
  /** Unpadded base64url signature bytes. */
  readonly sig: string;
}

export interface SignatureBundle {
  readonly v: "cp.sig.v1";
  /** "direct" in v0.1; "merkle-inclusion" reserved for v0.2 batch signing. */
  readonly mode: "direct";
  readonly context: string;
  /** Informational policy ID used when signing. Verifiers always enforce local policy. */
  readonly policyId: string;
  readonly createdAt: string;
  readonly payloadHashAlg: "sha3-256";
  /** Unpadded base64url 32-byte SHA3-256 digest of the payload. */
  readonly payloadDigest: string;
  readonly signatures: readonly SignatureEntry[];
}

export interface SignerDescriptor {
  readonly keyId: string;
  readonly alg: SigAlgorithmId;
}

export interface BuildSignatureTranscriptInput {
  readonly mode: "direct";
  readonly context: string;
  readonly policyId: string;
  readonly createdAt: string;
  readonly payloadHashAlg: "sha3-256";
  readonly payloadDigest: Uint8Array;
  readonly sortedSigners: readonly SignerDescriptor[];
  readonly targetKeyId: string;
  readonly targetAlg: SigAlgorithmId;
}

/**
 * Construct the deterministic, domain-separated binary transcript signed by
 * a specific signer within a cp.sig.v1 bundle. Commits to the complete sorted
 * signer set to prevent signature stripping and algorithm substitution.
 */
export function buildSignatureTranscript(input: BuildSignatureTranscriptInput): Uint8Array {
  const parts: Uint8Array[] = [
    domainPrefix("counterpoise.sig.v1"),
    lpStr(input.mode),
    lpStr(input.context),
    lpStr(input.policyId),
    lpStr(input.createdAt),
    lpStr(input.payloadHashAlg),
    lp(input.payloadDigest),
    u32be(input.sortedSigners.length),
  ];

  for (const signer of input.sortedSigners) {
    const spec = getSigAlgorithm(signer.alg);
    parts.push(
      lpStr(signer.keyId),
      lpStr(signer.alg),
      lpStr(spec.family),
      lpStr(spec.assumptionClass),
    );
  }

  parts.push(lpStr(input.targetKeyId), lpStr(input.targetAlg));
  return concatBytes(...parts);
}

export interface SignOptions {
  readonly signers: readonly PrivateKeyRecord<SigAlgorithmId>[];
  readonly policy: CryptoPolicy;
  readonly context?: string;
  readonly createdAt?: string;
  readonly provider?: CryptoProvider;
}

function sortSigners<T extends SignerDescriptor>(items: readonly T[]): T[] {
  const sorted = [...items].sort((a, b) => {
    const algCmp = compareLex(a.alg, b.alg);
    return algCmp !== 0 ? algCmp : compareLex(a.keyId, b.keyId);
  });
  for (let i = 1; i < sorted.length; i++) {
    const prev = sorted[i - 1]!;
    const curr = sorted[i]!;
    if (prev.alg === curr.alg && prev.keyId === curr.keyId) {
      throw new CounterpoiseCryptoError(
        `Duplicate signer (${curr.alg}, ${curr.keyId}) in signature bundle`,
      );
    }
  }
  return sorted;
}

/**
 * Sign a payload using one or more cryptographic keys, enforcing the caller's
 * local CryptoPolicy and binding all signers into a canonical transcript.
 */
export function sign(payload: Uint8Array | string, options: SignOptions): SignatureBundle {
  const provider = options.provider ?? defaultCryptoProvider();
  const context = options.context ?? "";
  const createdAt = options.createdAt ?? new Date().toISOString();

  if (options.signers.length === 0) {
    throw new CounterpoiseCryptoError("At least one signer key is required");
  }

  for (const signer of options.signers) {
    if (!isSigAlgorithm(signer.alg)) {
      throw new CounterpoiseCryptoError(
        `Key "${signer.keyId}" uses "${signer.alg}", which is not a signature algorithm`,
      );
    }
  }

  const sortedSigners = sortSigners(options.signers);
  const algs = sortedSigners.map((s) => s.alg);

  // Pre-evaluate against local signing policy before spending CPU on SLH-DSA/ML-DSA
  const preEval = evaluatePolicy({
    operation: "sig",
    algorithms: algs,
    policy: options.policy,
  });
  if (!preEval.allowed) {
    const details = preEval.violations.map((v) => v.message).join("; ");
    throw new CounterpoisePolicyError(
      `Signing blocked by policy "${options.policy.id}": ${details}`,
      preEval,
    );
  }

  const payloadDigest = provider.sha3_256(toBytes(payload));
  const descriptors: SignerDescriptor[] = sortedSigners.map((s) => ({
    keyId: s.keyId,
    alg: s.alg,
  }));

  const signatures: SignatureEntry[] = sortedSigners.map((signer) => {
    const transcript = buildSignatureTranscript({
      mode: "direct",
      context,
      policyId: options.policy.id,
      createdAt,
      payloadHashAlg: "sha3-256",
      payloadDigest,
      sortedSigners: descriptors,
      targetKeyId: signer.keyId,
      targetAlg: signer.alg,
    });
    const rawSig = provider.sign(signer.alg, transcript, signer.privateKeyDer);
    return {
      keyId: signer.keyId,
      alg: signer.alg,
      sig: encodeBase64Url(rawSig),
    };
  });

  const bundle: SignatureBundle = {
    v: "cp.sig.v1",
    mode: "direct",
    context,
    policyId: options.policy.id,
    createdAt,
    payloadHashAlg: "sha3-256",
    payloadDigest: encodeBase64Url(payloadDigest),
    signatures,
  };

  // Emit size-budget warning if maxArtifactBytes is configured
  if (options.policy.signing?.maxArtifactBytes !== undefined) {
    const artifactBytes = Buffer.byteLength(JSON.stringify(bundle), "utf8");
    if (artifactBytes > options.policy.signing.maxArtifactBytes) {
      evaluatePolicy({
        operation: "sig",
        algorithms: algs,
        policy: options.policy,
        artifactBytes,
      });
    }
  }

  return bundle;
}

export interface SignatureCheckDetail {
  readonly keyId: string;
  readonly alg: SigAlgorithmId;
  readonly family: AlgorithmFamily;
  readonly assumptionClass: AssumptionClass;
  readonly cryptographicallyValid: boolean;
  readonly reason?: string;
}

export interface VerifyOptions {
  readonly resolveKey: PublicKeyResolver | Keyring;
  readonly policy: CryptoPolicy;
  readonly expectedContext?: string;
  readonly provider?: CryptoProvider;
}

export interface VerifyResult {
  /** True iff cryptographic verification passed AND local policy allows the verified set. */
  readonly ok: boolean;
  /** True iff bundle structure, context, digest, and EVERY signature verified cleanly. */
  readonly cryptoValid: boolean;
  readonly reason?: string;
  readonly context: string;
  readonly declaredPolicyId: string;
  readonly signatures: readonly SignatureCheckDetail[];
  readonly policy?: PolicyEvaluationResult;
}

function validateBundleStructure(bundle: unknown): bundle is SignatureBundle {
  if (!bundle || typeof bundle !== "object") return false;
  const b = bundle as Record<string, unknown>;
  if (b["v"] !== "cp.sig.v1") return false;
  if (b["mode"] !== "direct") return false;
  if (typeof b["context"] !== "string") return false;
  if (typeof b["policyId"] !== "string") return false;
  if (typeof b["createdAt"] !== "string") return false;
  if (b["payloadHashAlg"] !== "sha3-256") return false;
  if (typeof b["payloadDigest"] !== "string") return false;
  if (!Array.isArray(b["signatures"]) || b["signatures"].length === 0) return false;

  for (const entry of b["signatures"]) {
    if (!entry || typeof entry !== "object") return false;
    const e = entry as Record<string, unknown>;
    if (typeof e["keyId"] !== "string" || e["keyId"].length === 0) return false;
    if (typeof e["alg"] !== "string" || !isSigAlgorithm(e["alg"])) return false;
    if (typeof e["sig"] !== "string" || e["sig"].length === 0) return false;
  }
  return true;
}

/**
 * Verify a cp.sig.v1 SignatureBundle against a payload, public key resolver,
 * and the verifier's LOCAL CryptoPolicy.
 */
export async function verify(
  payload: Uint8Array | string,
  bundle: SignatureBundle,
  options: VerifyOptions,
): Promise<VerifyResult> {
  const provider = options.provider ?? defaultCryptoProvider();

  if (!validateBundleStructure(bundle)) {
    return {
      ok: false,
      cryptoValid: false,
      reason: "Malformed cp.sig.v1 signature bundle structure",
      context: "",
      declaredPolicyId: "",
      signatures: [],
    };
  }

  // Enforce strict canonical sort order and no duplicates
  for (let i = 1; i < bundle.signatures.length; i++) {
    const prev = bundle.signatures[i - 1]!;
    const curr = bundle.signatures[i]!;
    const algCmp = compareLex(prev.alg, curr.alg);
    const cmp = algCmp !== 0 ? algCmp : compareLex(prev.keyId, curr.keyId);
    if (cmp >= 0) {
      return {
        ok: false,
        cryptoValid: false,
        reason: "Signature entries are not in strict canonical sorted order or contain duplicates",
        context: bundle.context,
        declaredPolicyId: bundle.policyId,
        signatures: [],
      };
    }
  }

  if (options.expectedContext !== undefined && bundle.context !== options.expectedContext) {
    return {
      ok: false,
      cryptoValid: false,
      reason: `Context mismatch: expected "${options.expectedContext}", got "${bundle.context}"`,
      context: bundle.context,
      declaredPolicyId: bundle.policyId,
      signatures: [],
    };
  }

  let declaredDigest: Uint8Array;
  try {
    declaredDigest = decodeBase64Url(bundle.payloadDigest, "payloadDigest");
  } catch (err) {
    return {
      ok: false,
      cryptoValid: false,
      reason: err instanceof Error ? err.message : "Invalid payloadDigest encoding",
      context: bundle.context,
      declaredPolicyId: bundle.policyId,
      signatures: [],
    };
  }

  const computedDigest = provider.sha3_256(toBytes(payload));
  if (!constantTimeEqual(declaredDigest, computedDigest)) {
    return {
      ok: false,
      cryptoValid: false,
      reason: "Payload digest mismatch",
      context: bundle.context,
      declaredPolicyId: bundle.policyId,
      signatures: [],
    };
  }

  const resolver: PublicKeyResolver =
    options.resolveKey instanceof Keyring
      ? options.resolveKey.resolvePublicKey
      : options.resolveKey;

  const descriptors: SignerDescriptor[] = bundle.signatures.map((s) => ({
    keyId: s.keyId,
    alg: s.alg,
  }));

  const details: SignatureCheckDetail[] = [];
  let allValid = true;
  let firstError: string | undefined;

  for (const entry of bundle.signatures) {
    const spec = getSigAlgorithm(entry.alg);
    const pubKey = await resolver(entry.keyId);

    if (!pubKey) {
      allValid = false;
      const reason = `Public key "${entry.keyId}" not found`;
      firstError ??= reason;
      details.push({
        keyId: entry.keyId,
        alg: entry.alg,
        family: spec.family,
        assumptionClass: spec.assumptionClass,
        cryptographicallyValid: false,
        reason,
      });
      continue;
    }

    if (pubKey.alg !== entry.alg) {
      allValid = false;
      const reason = `Algorithm mismatch for key "${entry.keyId}": bundle declares "${entry.alg}", resolved key is "${pubKey.alg}"`;
      firstError ??= reason;
      details.push({
        keyId: entry.keyId,
        alg: entry.alg,
        family: spec.family,
        assumptionClass: spec.assumptionClass,
        cryptographicallyValid: false,
        reason,
      });
      continue;
    }

    try {
      const sigBytes = decodeBase64Url(entry.sig, `sig(${entry.keyId})`);
      const transcript = buildSignatureTranscript({
        mode: bundle.mode,
        context: bundle.context,
        policyId: bundle.policyId,
        createdAt: bundle.createdAt,
        payloadHashAlg: bundle.payloadHashAlg,
        payloadDigest: declaredDigest,
        sortedSigners: descriptors,
        targetKeyId: entry.keyId,
        targetAlg: entry.alg,
      });
      const valid = provider.verify(entry.alg, transcript, pubKey.publicKeyDer, sigBytes);
      if (!valid) {
        allValid = false;
        const reason = `Cryptographic signature verification failed for "${entry.keyId}" (${entry.alg})`;
        firstError ??= reason;
        details.push({
          keyId: entry.keyId,
          alg: entry.alg,
          family: spec.family,
          assumptionClass: spec.assumptionClass,
          cryptographicallyValid: false,
          reason,
        });
      } else {
        details.push({
          keyId: entry.keyId,
          alg: entry.alg,
          family: spec.family,
          assumptionClass: spec.assumptionClass,
          cryptographicallyValid: true,
        });
      }
    } catch (err) {
      allValid = false;
      const reason = err instanceof Error ? err.message : "Signature verification error";
      firstError ??= reason;
      details.push({
        keyId: entry.keyId,
        alg: entry.alg,
        family: spec.family,
        assumptionClass: spec.assumptionClass,
        cryptographicallyValid: false,
        reason,
      });
    }
  }

  if (!allValid) {
    return {
      ok: false,
      cryptoValid: false,
      ...(firstError !== undefined ? { reason: firstError } : {}),
      context: bundle.context,
      declaredPolicyId: bundle.policyId,
      signatures: details,
    };
  }

  const artifactBytes = Buffer.byteLength(JSON.stringify(bundle), "utf8");
  const policyResult = evaluatePolicy({
    operation: "sig",
    algorithms: details.map((d) => d.alg),
    policy: options.policy,
    artifactBytes,
  });

  if (!policyResult.allowed) {
    return {
      ok: false,
      cryptoValid: true,
      reason: `Policy "${options.policy.id}" rejected bundle: ${policyResult.violations.map((v) => v.message).join("; ")}`,
      context: bundle.context,
      declaredPolicyId: bundle.policyId,
      signatures: details,
      policy: policyResult,
    };
  }

  return {
    ok: true,
    cryptoValid: true,
    context: bundle.context,
    declaredPolicyId: bundle.policyId,
    signatures: details,
    policy: policyResult,
  };
}
