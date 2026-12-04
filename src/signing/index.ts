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
import { assertExpectedString, CounterpoiseCryptoError, CounterpoisePolicyError } from "../errors.js";
import {
  evaluatePolicy,
  isAlgorithmDistrusted,
  type CryptoPolicy,
  type PolicyEvaluationResult,
} from "../policy/index.js";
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

export type SignatureMode = "direct" | "merkle-inclusion";

export interface DirectSignatureBundle {
  readonly v: "cp.sig.v1";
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

export interface MerkleRootBundle {
  readonly v: "cp.sig.v1";
  readonly mode: "merkle-inclusion";
  readonly context: string;
  /** Informational policy ID used when signing. Verifiers always enforce local policy. */
  readonly policyId: string;
  readonly createdAt: string;
  readonly payloadHashAlg: "sha3-256";
  /** Unpadded base64url 32-byte RFC 6962 SHA3-256 Merkle root. */
  readonly payloadDigest: string;
  /** Total number of leaves committed in the Merkle tree (>= 1). */
  readonly treeSize: number;
  readonly signatures: readonly SignatureEntry[];
}

export type SignatureBundle = DirectSignatureBundle | MerkleRootBundle;

export interface SignerDescriptor {
  readonly keyId: string;
  readonly alg: SigAlgorithmId;
}

export type BuildSignatureTranscriptInput =
  | {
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
  | {
      readonly mode: "merkle-inclusion";
      readonly context: string;
      readonly policyId: string;
      readonly createdAt: string;
      readonly payloadHashAlg: "sha3-256";
      readonly payloadDigest: Uint8Array;
      readonly treeSize: number;
      readonly sortedSigners: readonly SignerDescriptor[];
      readonly targetKeyId: string;
      readonly targetAlg: SigAlgorithmId;
    };

/**
 * Construct the deterministic, domain-separated binary transcript signed by
 * a specific signer within a cp.sig.v1 bundle. Commits to the complete sorted
 * signer set to prevent signature stripping and algorithm substitution.
 *
 * For mode === "direct", the binary encoding is identical to v0.1.0.
 * For mode === "merkle-inclusion", U32BE(treeSize) is bound immediately after
 * LP(payloadDigest) so an attacker cannot reinterpret a subtree as a full tree.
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
  ];

  if (input.mode === "merkle-inclusion") {
    if (!Number.isInteger(input.treeSize) || input.treeSize < 1) {
      throw new RangeError(`Invalid Merkle treeSize: ${input.treeSize}`);
    }
    parts.push(u32be(input.treeSize));
  }

  parts.push(u32be(input.sortedSigners.length));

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
 * Shared signing helper for both direct payloads and Merkle roots.
 */
export async function signDigestBundle(
  digest: Uint8Array,
  options: SignOptions,
  modeSpec: { readonly mode: "direct" } | { readonly mode: "merkle-inclusion"; readonly treeSize: number },
): Promise<SignatureBundle> {
  const provider = options.provider ?? defaultCryptoProvider();
  const context = options.context ?? "";
  const createdAt = options.createdAt ?? new Date().toISOString();

  if (digest.byteLength !== 32) {
    throw new CounterpoiseCryptoError(
      `Expected 32-byte SHA3-256 digest, got ${digest.byteLength} bytes`,
    );
  }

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

  const preEval = evaluatePolicy({
    operation: "sig",
    algorithms: algs,
    policy: options.policy,
    keys: sortedSigners.map((s) => ({
      keyId: s.keyId,
      alg: s.alg,
      ...(s.notBefore !== undefined ? { notBefore: s.notBefore } : {}),
      ...(s.notAfter !== undefined ? { notAfter: s.notAfter } : {}),
    })),
    lifecycleStage: "sign",
  });
  if (!preEval.allowed) {
    const details = preEval.violations.map((v) => v.message).join("; ");
    throw new CounterpoisePolicyError(
      `Signing blocked by policy "${options.policy.id}": ${details}`,
      preEval,
    );
  }

  const descriptors: SignerDescriptor[] = sortedSigners.map((s) => ({
    keyId: s.keyId,
    alg: s.alg,
  }));

  const signatures: SignatureEntry[] = [];
  for (const signer of sortedSigners) {
    const transcript =
      modeSpec.mode === "direct"
        ? buildSignatureTranscript({
            mode: "direct",
            context,
            policyId: options.policy.id,
            createdAt,
            payloadHashAlg: "sha3-256",
            payloadDigest: digest,
            sortedSigners: descriptors,
            targetKeyId: signer.keyId,
            targetAlg: signer.alg,
          })
        : buildSignatureTranscript({
            mode: "merkle-inclusion",
            context,
            policyId: options.policy.id,
            createdAt,
            payloadHashAlg: "sha3-256",
            payloadDigest: digest,
            treeSize: modeSpec.treeSize,
            sortedSigners: descriptors,
            targetKeyId: signer.keyId,
            targetAlg: signer.alg,
          });
    const rawSig = await provider.sign(signer.alg, transcript, signer.privateKeyDer, signer.keyId);
    signatures.push({
      keyId: signer.keyId,
      alg: signer.alg,
      sig: encodeBase64Url(rawSig),
    });
  }

  const bundle: SignatureBundle =
    modeSpec.mode === "direct"
      ? {
          v: "cp.sig.v1",
          mode: "direct",
          context,
          policyId: options.policy.id,
          createdAt,
          payloadHashAlg: "sha3-256",
          payloadDigest: encodeBase64Url(digest),
          signatures,
        }
      : {
          v: "cp.sig.v1",
          mode: "merkle-inclusion",
          context,
          policyId: options.policy.id,
          createdAt,
          payloadHashAlg: "sha3-256",
          payloadDigest: encodeBase64Url(digest),
          treeSize: modeSpec.treeSize,
          signatures,
        };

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

/**
 * Sign a payload using one or more cryptographic keys, enforcing the caller's
 * local CryptoPolicy and binding all signers into a canonical transcript.
 */
export async function sign(
  payload: Uint8Array | string,
  options: SignOptions,
): Promise<DirectSignatureBundle> {
  const provider = options.provider ?? defaultCryptoProvider();
  const payloadDigest = provider.sha3_256(toBytes(payload));
  return (await signDigestBundle(payloadDigest, options, { mode: "direct" })) as DirectSignatureBundle;
}

export interface SignatureCheckDetail {
  readonly keyId: string;
  readonly alg: SigAlgorithmId;
  readonly family: AlgorithmFamily;
  readonly assumptionClass: AssumptionClass;
  readonly cryptographicallyValid: boolean;
  /**
   * True when the verifier no longer holds this signer's public key and the local policy
   * distrusts its algorithm, so the signature was not checked. It counts toward nothing;
   * the bundle still verifies if its other signatures are valid and satisfy the policy.
   * Stripping protection is unaffected: every other signer committed to this entry.
   */
  readonly skipped?: boolean;
  readonly reason?: string;
}

export interface VerifyOptions {
  readonly resolveKey: PublicKeyResolver | Keyring;
  readonly policy: CryptoPolicy;
  /**
   * The application context the bundle must have been signed under. Required: a
   * bundle signed for one purpose must not verify for another.
   */
  readonly expectedContext: string;
  readonly provider?: CryptoProvider;
}

export interface VerifyResult {
  /** True iff cryptographic verification passed AND local policy allows the verified set. */
  readonly ok: boolean;
  /**
   * True iff bundle structure, context and digest are valid and every signature that was
   * checked verified cleanly. Only a distrusted signer whose public key the verifier no
   * longer holds is left unchecked (see SignatureCheckDetail.skipped).
   */
  readonly cryptoValid: boolean;
  readonly reason?: string;
  readonly context: string;
  readonly declaredPolicyId: string;
  readonly signatures: readonly SignatureCheckDetail[];
  readonly policy?: PolicyEvaluationResult;
}

export function validateBundleStructure(
  bundle: unknown,
  expectedMode?: SignatureMode,
): bundle is SignatureBundle {
  if (!bundle || typeof bundle !== "object") return false;
  const b = bundle as Record<string, unknown>;
  if (b["v"] !== "cp.sig.v1") return false;
  const mode = b["mode"];
  if (mode !== "direct" && mode !== "merkle-inclusion") return false;
  if (expectedMode !== undefined && mode !== expectedMode) return false;
  if (mode === "merkle-inclusion") {
    const ts = b["treeSize"];
    if (typeof ts !== "number" || !Number.isInteger(ts) || ts < 1 || ts > 0xffffffff) {
      return false;
    }
  }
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
 * Shared cryptographic and policy verification core for both direct bundles
 * and Merkle root bundles.
 */
export async function verifyBundleCore(
  bundle: SignatureBundle,
  options: VerifyOptions,
  expectedMode: SignatureMode,
  expectedPayload?: Uint8Array | string,
): Promise<VerifyResult & { readonly decodedDigest?: Uint8Array }> {
  const provider = options.provider ?? defaultCryptoProvider();
  assertExpectedString(
    options.expectedContext,
    "expectedContext",
    expectedMode === "direct" ? "verify" : "verifyRoot",
  );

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

  if (bundle.mode !== expectedMode) {
    return {
      ok: false,
      cryptoValid: false,
      reason:
        expectedMode === "direct"
          ? 'Expected mode "direct"; use verifyRoot() or verifyInclusion() for "merkle-inclusion" bundles'
          : 'Expected mode "merkle-inclusion"; use verify() for "direct" bundles',
      context: bundle.context,
      declaredPolicyId: bundle.policyId,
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

  if (bundle.context !== options.expectedContext) {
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
    if (declaredDigest.byteLength !== 32) {
      throw new Error(`Invalid payloadDigest byte length: expected 32, got ${declaredDigest.byteLength}`);
    }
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

  if (expectedPayload !== undefined) {
    const computedDigest = provider.sha3_256(toBytes(expectedPayload));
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
  const verifiedKeyDescriptors: Array<{
    readonly keyId: string;
    readonly alg: SigAlgorithmId;
    readonly notBefore?: string;
    readonly notAfter?: string;
  }> = [];
  let allValid = true;
  let firstError: string | undefined;

  for (const entry of bundle.signatures) {
    const spec = getSigAlgorithm(entry.alg);
    const pubKey = await resolver(entry.keyId);

    if (!pubKey && isAlgorithmDistrusted(options.policy, "sig", "verify", entry.alg)) {
      // The verifier removed a key whose algorithm it distrusts. Skip this leg rather than
      // fail the whole bundle; it would count for nothing even if it verified.
      details.push({
        keyId: entry.keyId,
        alg: entry.alg,
        family: spec.family,
        assumptionClass: spec.assumptionClass,
        cryptographicallyValid: false,
        skipped: true,
        reason: `Public key "${entry.keyId}" not available; ${entry.alg} is distrusted under the local policy, so this signature was not checked and counts toward nothing`,
      });
      continue;
    }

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
      const transcript =
        bundle.mode === "direct"
          ? buildSignatureTranscript({
              mode: "direct",
              context: bundle.context,
              policyId: bundle.policyId,
              createdAt: bundle.createdAt,
              payloadHashAlg: bundle.payloadHashAlg,
              payloadDigest: declaredDigest,
              sortedSigners: descriptors,
              targetKeyId: entry.keyId,
              targetAlg: entry.alg,
            })
          : buildSignatureTranscript({
              mode: "merkle-inclusion",
              context: bundle.context,
              policyId: bundle.policyId,
              createdAt: bundle.createdAt,
              payloadHashAlg: bundle.payloadHashAlg,
              payloadDigest: declaredDigest,
              treeSize: bundle.treeSize,
              sortedSigners: descriptors,
              targetKeyId: entry.keyId,
              targetAlg: entry.alg,
            });
      const valid = await provider.verify(entry.alg, transcript, pubKey.publicKeyDer, sigBytes);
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
        verifiedKeyDescriptors.push({
          keyId: pubKey.keyId,
          alg: entry.alg,
          ...(pubKey.notBefore !== undefined ? { notBefore: pubKey.notBefore } : {}),
          ...(pubKey.notAfter !== undefined ? { notAfter: pubKey.notAfter } : {}),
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
    keys: verifiedKeyDescriptors,
    lifecycleStage: "verify",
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
      decodedDigest: declaredDigest,
    };
  }

  return {
    ok: true,
    cryptoValid: true,
    context: bundle.context,
    declaredPolicyId: bundle.policyId,
    signatures: details,
    policy: policyResult,
    decodedDigest: declaredDigest,
  };
}

/**
 * Verify a direct cp.sig.v1 SignatureBundle against a payload, public key resolver,
 * and the verifier's LOCAL CryptoPolicy.
 */
export async function verify(
  payload: Uint8Array | string,
  bundle: SignatureBundle,
  options: VerifyOptions,
): Promise<VerifyResult> {
  const { decodedDigest: _digest, ...result } = await verifyBundleCore(
    bundle,
    options,
    "direct",
    payload,
  );
  return result;
}
