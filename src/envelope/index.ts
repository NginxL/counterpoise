import {
  compareLex,
  concatBytes,
  decodeBase64Url,
  domainPrefix,
  encodeBase64Url,
  lp,
  lpStr,
  toBytes,
  u32be,
} from "../encoding.js";
import { assertExpectedString, CounterpoiseCryptoError, CounterpoisePolicyError } from "../errors.js";
import { evaluatePolicy, type CryptoPolicy, type PolicyEvaluationResult } from "../policy/index.js";
import { Keyring } from "../provider/keyring.js";
import { defaultCryptoProvider } from "../provider/node.js";
import type {
  CryptoProvider,
  PrivateKeyRecord,
  PrivateKeyResolver,
  PublicKeyRecord,
} from "../provider/types.js";
import { isKemAlgorithm, type KemAlgorithmId } from "../registry/index.js";

export interface KemComponent {
  readonly keyId: string;
  readonly alg: KemAlgorithmId;
  /** Unpadded base64url ML-KEM ciphertext OR ephemeral SPKI DER public key (ECDH/X25519). */
  readonly enc: string;
}

export interface EnvelopeGrant {
  readonly grantId: string;
  readonly components: readonly KemComponent[];
  /** Unpadded base64url 12-byte GCM nonce used to wrap DEK. */
  readonly wrapNonce: string;
  /** Unpadded base64url 32-byte encrypted DEK. */
  readonly wrappedDek: string;
  /** Unpadded base64url 16-byte GCM authentication tag for wrapped DEK. */
  readonly wrapTag: string;
}

export interface EncryptedEnvelope {
  readonly v: "cp.env.v1";
  readonly context: string;
  /** Informational policy ID used at seal/rewrap time. Openers always enforce local policy. */
  readonly policyId: string;
  readonly createdAt: string;
  readonly aead: "aes-256-gcm";
  readonly kdf: "hkdf-sha384";
  readonly grants: readonly EnvelopeGrant[];
  /** Unpadded base64url 12-byte GCM nonce for payload encryption. */
  readonly nonce: string;
  /** Unpadded base64url encrypted payload bytes. */
  readonly ciphertext: string;
  /** Unpadded base64url 16-byte GCM authentication tag for payload encryption. */
  readonly tag: string;
}

export interface KemCombinerComponentInput {
  readonly keyId: string;
  readonly alg: KemAlgorithmId;
  readonly publicKeyDer: Uint8Array;
  readonly enc: Uint8Array;
}

/**
 * Derive the domain-separated binding salt for a multi-family KEM grant.
 * Commits to context, grantId, and every component's (alg, keyId, pk, enc).
 */
export function buildKemCombinerSalt(
  provider: CryptoProvider,
  context: string,
  grantId: string,
  sortedComponents: readonly KemCombinerComponentInput[],
): Uint8Array {
  const parts: Uint8Array[] = [
    domainPrefix("counterpoise.kem.v1"),
    lpStr(context),
    lpStr(grantId),
    u32be(sortedComponents.length),
  ];
  for (const c of sortedComponents) {
    parts.push(lpStr(c.alg), lpStr(c.keyId), lp(c.publicKeyDer), lp(c.enc));
  }
  return provider.sha3_256(concatBytes(...parts));
}

export function buildKemCombinerInfo(
  aead: "aes-256-gcm",
  context: string,
  grantId: string,
): Uint8Array {
  return concatBytes(
    domainPrefix("counterpoise.kek.v1"),
    lpStr(aead),
    lpStr(context),
    lpStr(grantId),
  );
}

/**
 * Construct canonical AAD binding payload encryption to protocol version,
 * application context, AEAD, and KDF identifiers.
 */
export function buildPayloadAad(
  context: string,
  aead: "aes-256-gcm",
  kdf: "hkdf-sha384",
): Uint8Array {
  return concatBytes(
    domainPrefix("counterpoise.env.v1"),
    lpStr(context),
    lpStr(aead),
    lpStr(kdf),
  );
}

export interface GrantSpec {
  readonly grantId: string;
  readonly recipients: readonly PublicKeyRecord<KemAlgorithmId>[];
}

export interface SealOptions {
  /** Single-grant shorthand: one or more recipient KEM public keys combined via KEM combiner. */
  readonly recipients?: readonly PublicKeyRecord<KemAlgorithmId>[];
  /** Multi-grant form: multiple independent recipient grants sharing the same encrypted DEK. */
  readonly grants?: readonly GrantSpec[];
  readonly grantId?: string;
  readonly policy: CryptoPolicy;
  readonly context?: string;
  readonly createdAt?: string;
  readonly provider?: CryptoProvider;
}

function sortRecipients<T extends { readonly keyId: string; readonly alg: KemAlgorithmId }>(
  items: readonly T[],
): T[] {
  const sorted = [...items].sort((a, b) => {
    const algCmp = compareLex(a.alg, b.alg);
    return algCmp !== 0 ? algCmp : compareLex(a.keyId, b.keyId);
  });
  for (let i = 1; i < sorted.length; i++) {
    const prev = sorted[i - 1]!;
    const curr = sorted[i]!;
    if (prev.alg === curr.alg && prev.keyId === curr.keyId) {
      throw new CounterpoiseCryptoError(
        `Duplicate KEM component (${curr.alg}, ${curr.keyId}) in grant`,
      );
    }
  }
  return sorted;
}

/**
 * Internal helper used by both seal() and rewrap() to wrap a 32-byte DEK
 * under a validated multi-family KEM grant.
 */
export async function wrapDekForGrant(
  dek: Uint8Array,
  grantSpec: GrantSpec,
  context: string,
  policy: CryptoPolicy,
  provider: CryptoProvider,
): Promise<EnvelopeGrant> {
  if (grantSpec.recipients.length === 0) {
    throw new CounterpoiseCryptoError(`Grant "${grantSpec.grantId}" must have at least one KEM recipient`);
  }

  for (const r of grantSpec.recipients) {
    if (!isKemAlgorithm(r.alg)) {
      throw new CounterpoiseCryptoError(
        `Recipient key "${r.keyId}" uses "${r.alg}", which is not a KEM/key-agreement algorithm`,
      );
    }
  }

  const sorted = sortRecipients(grantSpec.recipients);
  const evalResult = evaluatePolicy({
    operation: "kem",
    algorithms: sorted.map((r) => r.alg),
    policy,
    keys: sorted.map((r) => ({
      keyId: r.keyId,
      alg: r.alg,
      ...(r.notBefore !== undefined ? { notBefore: r.notBefore } : {}),
      ...(r.notAfter !== undefined ? { notAfter: r.notAfter } : {}),
    })),
    lifecycleStage: "seal",
  });

  if (!evalResult.allowed) {
    const details = evalResult.violations.map((v) => v.message).join("; ");
    throw new CounterpoisePolicyError(
      `Grant "${grantSpec.grantId}" blocked by policy "${policy.id}": ${details}`,
      evalResult,
    );
  }

  const sharedSecrets: Uint8Array[] = [];
  const combinerInputs: KemCombinerComponentInput[] = [];
  const wireComponents: KemComponent[] = [];

  for (const recipient of sorted) {
    const { enc, sharedSecret } = await provider.encapsulate(recipient.alg, recipient.publicKeyDer);
    sharedSecrets.push(sharedSecret);
    combinerInputs.push({
      keyId: recipient.keyId,
      alg: recipient.alg,
      publicKeyDer: recipient.publicKeyDer,
      enc,
    });
    wireComponents.push({
      keyId: recipient.keyId,
      alg: recipient.alg,
      enc: encodeBase64Url(enc),
    });
  }

  const ikm = concatBytes(...sharedSecrets);
  const salt = buildKemCombinerSalt(provider, context, grantSpec.grantId, combinerInputs);
  const info = buildKemCombinerInfo("aes-256-gcm", context, grantSpec.grantId);
  const kek = provider.hkdfSha384(ikm, salt, info, 32);

  const wrapNonce = provider.randomBytes(12);
  const wrapped = provider.aes256GcmSeal(kek, wrapNonce, dek, salt);

  return {
    grantId: grantSpec.grantId,
    components: wireComponents,
    wrapNonce: encodeBase64Url(wrapNonce),
    wrappedDek: encodeBase64Url(wrapped.ciphertext),
    wrapTag: encodeBase64Url(wrapped.tag),
  };
}

/**
 * Encrypt plaintext into a cp.env.v1 multi-family hybrid envelope.
 */
export async function seal(
  plaintext: Uint8Array | string,
  options: SealOptions,
): Promise<EncryptedEnvelope> {
  const provider = options.provider ?? defaultCryptoProvider();
  const context = options.context ?? "";
  const createdAt = options.createdAt ?? new Date().toISOString();

  const grantSpecs: readonly GrantSpec[] =
    options.grants && options.grants.length > 0
      ? options.grants
      : options.recipients && options.recipients.length > 0
        ? [{ grantId: options.grantId ?? "primary", recipients: options.recipients }]
        : [];

  if (grantSpecs.length === 0) {
    throw new CounterpoiseCryptoError("seal() requires either recipients or grants");
  }

  const seenGrantIds = new Set<string>();
  for (const g of grantSpecs) {
    if (seenGrantIds.has(g.grantId)) {
      throw new CounterpoiseCryptoError(`Duplicate grantId "${g.grantId}"`);
    }
    seenGrantIds.add(g.grantId);
  }

  const dek = provider.randomBytes(32);
  const nonce = provider.randomBytes(12);
  const aad = buildPayloadAad(context, "aes-256-gcm", "hkdf-sha384");
  const sealed = provider.aes256GcmSeal(dek, nonce, toBytes(plaintext), aad);

  const grants: EnvelopeGrant[] = [];
  for (const spec of grantSpecs) {
    grants.push(await wrapDekForGrant(dek, spec, context, options.policy, provider));
  }

  const envelope: EncryptedEnvelope = {
    v: "cp.env.v1",
    context,
    policyId: options.policy.id,
    createdAt,
    aead: "aes-256-gcm",
    kdf: "hkdf-sha384",
    grants,
    nonce: encodeBase64Url(nonce),
    ciphertext: encodeBase64Url(sealed.ciphertext),
    tag: encodeBase64Url(sealed.tag),
  };

  if (options.policy.encryption?.maxArtifactBytes !== undefined) {
    const artifactBytes = Buffer.byteLength(JSON.stringify(envelope), "utf8");
    if (artifactBytes > options.policy.encryption.maxArtifactBytes) {
      const firstGrant = grants[0]!;
      evaluatePolicy({
        operation: "kem",
        algorithms: firstGrant.components.map((c) => c.alg),
        policy: options.policy,
        artifactBytes,
      });
    }
  }

  return envelope;
}

export interface OpenOptions {
  readonly resolveKey: PrivateKeyResolver | Keyring;
  readonly policy: CryptoPolicy;
  /**
   * The application context the envelope must have been sealed under. Required: an
   * envelope sealed for one purpose must not open for another.
   */
  readonly expectedContext: string;
  readonly provider?: CryptoProvider;
}

export interface OpenResult {
  readonly plaintext: Uint8Array;
  readonly matchedGrantId: string;
  readonly declaredPolicyId: string;
  readonly context: string;
  readonly policy: PolicyEvaluationResult;
}

export function validateEnvelopeStructure(envelope: unknown): envelope is EncryptedEnvelope {
  if (!envelope || typeof envelope !== "object") return false;
  const e = envelope as Record<string, unknown>;
  if (e["v"] !== "cp.env.v1") return false;
  if (typeof e["context"] !== "string") return false;
  if (typeof e["policyId"] !== "string") return false;
  if (typeof e["createdAt"] !== "string") return false;
  if (e["aead"] !== "aes-256-gcm") return false;
  if (e["kdf"] !== "hkdf-sha384") return false;
  if (typeof e["nonce"] !== "string" || typeof e["ciphertext"] !== "string" || typeof e["tag"] !== "string") {
    return false;
  }
  if (!Array.isArray(e["grants"]) || e["grants"].length === 0) return false;

  for (const grant of e["grants"]) {
    if (!grant || typeof grant !== "object") return false;
    const g = grant as Record<string, unknown>;
    if (typeof g["grantId"] !== "string" || g["grantId"].length === 0) return false;
    if (typeof g["wrapNonce"] !== "string" || typeof g["wrappedDek"] !== "string" || typeof g["wrapTag"] !== "string") {
      return false;
    }
    if (!Array.isArray(g["components"]) || g["components"].length === 0) return false;
    for (let i = 0; i < g["components"].length; i++) {
      const comp = g["components"][i] as Record<string, unknown>;
      if (!comp || typeof comp !== "object") return false;
      if (typeof comp["keyId"] !== "string" || comp["keyId"].length === 0) return false;
      if (typeof comp["alg"] !== "string" || !isKemAlgorithm(comp["alg"])) return false;
      if (typeof comp["enc"] !== "string" || comp["enc"].length === 0) return false;
      if (i > 0) {
        const prev = g["components"][i - 1] as Record<string, string>;
        const algCmp = compareLex(prev["alg"]!, comp["alg"]);
        const cmp = algCmp !== 0 ? algCmp : compareLex(prev["keyId"]!, comp["keyId"]);
        if (cmp >= 0) return false;
      }
    }
  }
  return true;
}

export interface UnwrappedGrant {
  readonly grant: EnvelopeGrant;
  readonly dek: Uint8Array;
  readonly policy: PolicyEvaluationResult;
  /** The opener's private keys for this grant, in the grant's component order. */
  readonly keys: readonly PrivateKeyRecord[];
}

/**
 * Internal helper that locates the strongest decryptable grant for the caller's
 * private keys, evaluates it against the caller's policy, and returns the unwrapped DEK.
 */
export async function unwrapEnvelopeDek(
  envelope: EncryptedEnvelope,
  options: OpenOptions,
): Promise<UnwrappedGrant> {
  const provider = options.provider ?? defaultCryptoProvider();
  assertExpectedString(options.expectedContext, "expectedContext", "open");

  if (!validateEnvelopeStructure(envelope)) {
    throw new CounterpoiseCryptoError("Malformed cp.env.v1 encrypted envelope");
  }

  if (envelope.context !== options.expectedContext) {
    throw new CounterpoiseCryptoError(
      `Envelope context mismatch: expected "${options.expectedContext}", got "${envelope.context}"`,
    );
  }

  const resolver: PrivateKeyResolver =
    options.resolveKey instanceof Keyring
      ? options.resolveKey.resolvePrivateKey
      : options.resolveKey;

  const artifactBytes = Buffer.byteLength(JSON.stringify(envelope), "utf8");

  // Collect grants for which the caller holds all required private keys.
  const candidates: Array<{
    grant: EnvelopeGrant;
    keys: PrivateKeyRecord[];
    previewScore: number;
  }> = [];

  for (const grant of envelope.grants) {
    const resolvedKeys: PrivateKeyRecord[] = [];
    let hasAll = true;
    for (const comp of grant.components) {
      const priv = await resolver(comp.keyId);
      if (!priv || priv.alg !== comp.alg) {
        hasAll = false;
        break;
      }
      resolvedKeys.push(priv);
    }
    if (!hasAll) continue;

    // Score without emitting audit events yet so we evaluate the best grant cleanly
    const { onAuditEvent: _ignored, ...silentPolicy } = options.policy;
    const preview = evaluatePolicy({
      operation: "kem",
      algorithms: grant.components.map((c) => c.alg),
      policy: silentPolicy,
      artifactBytes,
      keys: resolvedKeys.map((k) => ({
        keyId: k.keyId,
        alg: k.alg,
        ...(k.notBefore !== undefined ? { notBefore: k.notBefore } : {}),
        ...(k.notAfter !== undefined ? { notAfter: k.notAfter } : {}),
      })),
      lifecycleStage: "open",
    });
    const score =
      (preview.compliant ? 1000 : 0) -
      preview.violations.length * 100 -
      preview.warnings.length * 10 +
      preview.observedAssumptionClasses.length;
    candidates.push({ grant, keys: resolvedKeys, previewScore: score });
  }

  if (candidates.length === 0) {
    throw new CounterpoiseCryptoError(
      "No decryptable grant found: private keys missing or mismatched for all envelope grants",
    );
  }

  // Prefer the highest-compliance decryptable grant first
  candidates.sort((a, b) => b.previewScore - a.previewScore);

  let lastCryptoError: unknown;
  let firstPolicyError: CounterpoisePolicyError | undefined;
  for (const candidate of candidates) {
    const { grant, keys } = candidate;
    try {
      const sharedSecrets: Uint8Array[] = [];
      const combinerInputs: KemCombinerComponentInput[] = [];

      for (let i = 0; i < grant.components.length; i++) {
        const comp = grant.components[i]!;
        const priv = keys[i]!;
        const encBytes = decodeBase64Url(comp.enc, `enc(${comp.keyId})`);
        const ss = await provider.decapsulate(comp.alg, priv.privateKeyDer, encBytes, comp.keyId);
        sharedSecrets.push(ss);
        combinerInputs.push({
          keyId: comp.keyId,
          alg: comp.alg,
          publicKeyDer: priv.publicKeyDer,
          enc: encBytes,
        });
      }

      const ikm = concatBytes(...sharedSecrets);
      const salt = buildKemCombinerSalt(provider, envelope.context, grant.grantId, combinerInputs);
      const info = buildKemCombinerInfo(envelope.aead, envelope.context, grant.grantId);
      const kek = provider.hkdfSha384(ikm, salt, info, 32);

      const wrapNonce = decodeBase64Url(grant.wrapNonce, "wrapNonce");
      const wrappedDek = decodeBase64Url(grant.wrappedDek, "wrappedDek");
      const wrapTag = decodeBase64Url(grant.wrapTag, "wrapTag");
      const dek = provider.aes256GcmOpen(kek, wrapNonce, wrappedDek, wrapTag, salt);

      const policyResult = evaluatePolicy({
        operation: "kem",
        algorithms: grant.components.map((c) => c.alg),
        policy: options.policy,
        artifactBytes,
        keys: keys.map((k) => ({
          keyId: k.keyId,
          alg: k.alg,
          ...(k.notBefore !== undefined ? { notBefore: k.notBefore } : {}),
          ...(k.notAfter !== undefined ? { notAfter: k.notAfter } : {}),
        })),
        lifecycleStage: "open",
      });

      if (!policyResult.allowed) {
        const details = policyResult.violations.map((v) => v.message).join("; ");
        // Remember the refusal and try the caller's other grants: another one may comply.
        firstPolicyError ??= new CounterpoisePolicyError(
          `Envelope grant "${grant.grantId}" rejected by policy "${options.policy.id}": ${details}`,
          policyResult,
        );
        continue;
      }

      return { grant, dek, policy: policyResult, keys };
    } catch (err) {
      lastCryptoError = err;
    }
  }

  if (firstPolicyError) {
    throw firstPolicyError;
  }

  throw new CounterpoiseCryptoError(
    "Failed to authenticate and unwrap envelope DEK",
    { cause: lastCryptoError },
  );
}

/**
 * Decrypt a cp.env.v1 envelope while enforcing the opener's LOCAL CryptoPolicy.
 */
export async function open(
  envelope: EncryptedEnvelope,
  options: OpenOptions,
): Promise<OpenResult> {
  const { result } = await openWithGrant(envelope, options);
  return result;
}

/** open() that also returns the unwrapped grant (used by openAuthenticated). */
export async function openWithGrant(
  envelope: EncryptedEnvelope,
  options: OpenOptions,
): Promise<{ result: OpenResult; unwrapped: UnwrappedGrant }> {
  const provider = options.provider ?? defaultCryptoProvider();
  const unwrapped = await unwrapEnvelopeDek(envelope, options);
  const { grant, dek, policy } = unwrapped;

  const nonce = decodeBase64Url(envelope.nonce, "nonce");
  const ciphertext = decodeBase64Url(envelope.ciphertext, "ciphertext");
  const tag = decodeBase64Url(envelope.tag, "tag");
  const aad = buildPayloadAad(envelope.context, envelope.aead, envelope.kdf);

  let plaintext: Uint8Array;
  try {
    plaintext = provider.aes256GcmOpen(dek, nonce, ciphertext, tag, aad);
  } catch (err) {
    throw new CounterpoiseCryptoError("Envelope payload AEAD authentication failed", {
      cause: err,
    });
  }

  return {
    result: {
      plaintext,
      matchedGrantId: grant.grantId,
      declaredPolicyId: envelope.policyId,
      context: envelope.context,
      policy,
    },
    unwrapped,
  };
}
