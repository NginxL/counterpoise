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
import type { CryptoPolicy } from "../policy/index.js";
import type { Keyring } from "../provider/keyring.js";
import { defaultCryptoProvider } from "../provider/node.js";
import type {
  CryptoProvider,
  PrivateKeyRecord,
  PublicKeyResolver,
} from "../provider/types.js";
import { isKemAlgorithm, type KemAlgorithmId, type SigAlgorithmId } from "../registry/index.js";
import {
  sign,
  validateBundleStructure,
  verify,
  type DirectSignatureBundle,
  type VerifyResult,
} from "../signing/index.js";
import {
  openWithGrant,
  seal,
  type EncryptedEnvelope,
  type GrantSpec,
  type OpenOptions,
  type OpenResult,
  type SealOptions,
} from "./index.js";

/** One recipient KEM key as committed to by the sender's signature. */
export interface RecipientBindingComponent {
  readonly alg: KemAlgorithmId;
  readonly keyId: string;
  /** Unpadded base64url SHA3-256 of the recipient's SPKI DER public key. */
  readonly pk: string;
}

export interface RecipientBindingGrant {
  readonly grantId: string;
  /** Sorted by (alg, keyId), exactly as the envelope grant's components are. */
  readonly components: readonly RecipientBindingComponent[];
}

/**
 * Header of the signed inner payload carried inside a sender-authenticated cp.env.v1
 * envelope. The envelope wire format itself is unchanged: authentication lives entirely
 * inside the AEAD-protected plaintext.
 */
export interface AuthenticatedPayloadHeader {
  readonly v: "cp.authpayload.v1";
  /** Every grant the sender sealed to, sorted by grantId. */
  readonly recipients: readonly RecipientBindingGrant[];
  /** A direct cp.sig.v1 bundle over the authenticated-envelope transcript (SPEC §6.5). */
  readonly signature: DirectSignatureBundle;
}

export interface SealAuthenticatedOptions extends SealOptions {
  /** The sender's signing keys. Use two families (e.g. ML-DSA-87 + SLH-DSA) to hedge. */
  readonly signers: readonly PrivateKeyRecord<SigAlgorithmId>[];
  /** Policy applied to the sender's signature. Defaults to `policy`. */
  readonly signingPolicy?: CryptoPolicy;
}

export interface OpenAuthenticatedOptions extends OpenOptions {
  /** Resolves the SENDER's signature public keys. Only keys it returns can authenticate a sender. */
  readonly senderKeys: PublicKeyResolver | Keyring;
  /** Policy applied to the sender's signature (its verification stage). Defaults to `policy`. */
  readonly senderPolicy?: CryptoPolicy;
}

export interface OpenAuthenticatedResult extends OpenResult {
  /** The sender signature's verification result (always ok when returned). */
  readonly sender: VerifyResult;
  /** Key IDs whose signatures authenticated the sender, in canonical order. */
  readonly senderKeyIds: readonly string[];
  /** Grants the sender committed to sealing for. */
  readonly recipients: readonly RecipientBindingGrant[];
}

const FRAME_PREFIX = domainPrefix("counterpoise.authpayload.v1");
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

function normalizeGrantSpecs(options: SealOptions): readonly GrantSpec[] {
  if (options.grants && options.grants.length > 0) return options.grants;
  if (options.recipients && options.recipients.length > 0) {
    return [{ grantId: options.grantId ?? "primary", recipients: options.recipients }];
  }
  throw new CounterpoiseCryptoError("sealAuthenticated() requires either recipients or grants");
}

function compareComponents(
  a: { readonly alg: string; readonly keyId: string },
  b: { readonly alg: string; readonly keyId: string },
): number {
  const algCmp = compareLex(a.alg, b.alg);
  return algCmp !== 0 ? algCmp : compareLex(a.keyId, b.keyId);
}

/** Build the sorted recipient binding the sender signs. */
function buildRecipientBinding(
  specs: readonly GrantSpec[],
  provider: CryptoProvider,
): RecipientBindingGrant[] {
  const grants = specs.map((spec) => {
    for (const r of spec.recipients) {
      if (!isKemAlgorithm(r.alg)) {
        throw new CounterpoiseCryptoError(
          `Recipient key "${r.keyId}" uses "${r.alg}", which is not a KEM/key-agreement algorithm`,
        );
      }
    }
    return {
      grantId: spec.grantId,
      components: [...spec.recipients].sort(compareComponents).map((r) => ({
        alg: r.alg,
        keyId: r.keyId,
        pk: encodeBase64Url(provider.sha3_256(r.publicKeyDer)),
      })),
    };
  });
  return grants.sort((a, b) => compareLex(a.grantId, b.grantId));
}

/** Canonical binary encoding of the recipient binding (SPEC §6.5). */
function encodeRecipientBinding(binding: readonly RecipientBindingGrant[]): Uint8Array {
  const parts: Uint8Array[] = [u32be(binding.length)];
  for (const grant of binding) {
    parts.push(lpStr(grant.grantId), u32be(grant.components.length));
    for (const c of grant.components) {
      parts.push(lpStr(c.alg), lpStr(c.keyId), lp(decodeBase64Url(c.pk, "recipient pk hash")));
    }
  }
  return concatBytes(...parts);
}

/**
 * The bytes the sender signs: they commit to the envelope context, every recipient grant
 * (so a recipient cannot strip the outer envelope and re-seal the signed payload to a third
 * party: "surreptitious forwarding"), and the plaintext body.
 */
export function buildAuthenticatedEnvelopeTranscript(
  context: string,
  binding: readonly RecipientBindingGrant[],
  body: Uint8Array,
): Uint8Array {
  return concatBytes(
    domainPrefix("counterpoise.authenv.v1"),
    lpStr(context),
    lp(encodeRecipientBinding(binding)),
    lp(body),
  );
}

function encodeFrame(header: AuthenticatedPayloadHeader, body: Uint8Array): Uint8Array {
  return concatBytes(FRAME_PREFIX, lp(textEncoder.encode(JSON.stringify(header))), lp(body));
}

function readU32(bytes: Uint8Array, offset: number): number {
  if (offset + 4 > bytes.byteLength) throw new CounterpoiseCryptoError("Truncated authenticated payload");
  return new DataView(bytes.buffer, bytes.byteOffset + offset, 4).getUint32(0, false);
}

function decodeFrame(plaintext: Uint8Array): { header: unknown; body: Uint8Array } {
  if (
    plaintext.byteLength < FRAME_PREFIX.byteLength ||
    !constantTimeEqual(plaintext.subarray(0, FRAME_PREFIX.byteLength), FRAME_PREFIX)
  ) {
    throw new CounterpoiseCryptoError(
      "Envelope is not sender-authenticated: plaintext lacks the cp.authpayload.v1 frame (it was made with seal(), not sealAuthenticated())",
    );
  }
  let offset = FRAME_PREFIX.byteLength;
  const headerLen = readU32(plaintext, offset);
  offset += 4;
  if (offset + headerLen > plaintext.byteLength) throw new CounterpoiseCryptoError("Truncated authenticated payload header");
  const headerBytes = plaintext.subarray(offset, offset + headerLen);
  offset += headerLen;
  const bodyLen = readU32(plaintext, offset);
  offset += 4;
  if (offset + bodyLen !== plaintext.byteLength) {
    throw new CounterpoiseCryptoError("Authenticated payload body length mismatch");
  }
  let header: unknown;
  try {
    header = JSON.parse(textDecoder.decode(headerBytes));
  } catch (err) {
    throw new CounterpoiseCryptoError("Authenticated payload header is not valid JSON", { cause: err });
  }
  return { header, body: plaintext.slice(offset, offset + bodyLen) };
}

function validateHeader(header: unknown): header is AuthenticatedPayloadHeader {
  if (!header || typeof header !== "object") return false;
  const h = header as Record<string, unknown>;
  if (h["v"] !== "cp.authpayload.v1") return false;
  if (!validateBundleStructure(h["signature"], "direct")) return false;
  const recipients = h["recipients"];
  if (!Array.isArray(recipients) || recipients.length === 0) return false;
  for (let i = 0; i < recipients.length; i++) {
    const g = recipients[i] as Record<string, unknown> | null;
    if (!g || typeof g !== "object") return false;
    if (typeof g["grantId"] !== "string" || g["grantId"].length === 0) return false;
    if (i > 0 && compareLex((recipients[i - 1] as { grantId: string }).grantId, g["grantId"]) >= 0) {
      return false;
    }
    const comps = g["components"];
    if (!Array.isArray(comps) || comps.length === 0) return false;
    for (let j = 0; j < comps.length; j++) {
      const c = comps[j] as Record<string, unknown> | null;
      if (!c || typeof c !== "object") return false;
      if (typeof c["alg"] !== "string" || !isKemAlgorithm(c["alg"])) return false;
      if (typeof c["keyId"] !== "string" || c["keyId"].length === 0) return false;
      if (typeof c["pk"] !== "string") return false;
      if (j > 0 && compareComponents(comps[j - 1] as RecipientBindingComponent, c as unknown as RecipientBindingComponent) >= 0) {
        return false;
      }
    }
  }
  return true;
}

/**
 * Seal a sender-authenticated envelope (sign-then-encrypt with recipient binding).
 *
 * The sender signs `buildAuthenticatedEnvelopeTranscript(context, recipients, plaintext)`
 * with `signers` under `signingPolicy` (default `policy`), frames the signature with the
 * plaintext, and seals the frame with seal(). Only recipients learn who the sender is,
 * and a recipient cannot forward the signed message to someone else as if the sender had
 * addressed it to them. The result is an ordinary cp.env.v1 envelope.
 */
export async function sealAuthenticated(
  plaintext: Uint8Array | string,
  options: SealAuthenticatedOptions,
): Promise<EncryptedEnvelope> {
  const provider = options.provider ?? defaultCryptoProvider();
  const context = options.context ?? "";
  const createdAt = options.createdAt ?? new Date().toISOString();
  if (options.signers.length === 0) {
    throw new CounterpoiseCryptoError("sealAuthenticated() requires at least one signer");
  }
  const grants = normalizeGrantSpecs(options);
  const binding = buildRecipientBinding(grants, provider);
  const body = toBytes(plaintext);

  const signature = await sign(buildAuthenticatedEnvelopeTranscript(context, binding, body), {
    signers: options.signers,
    policy: options.signingPolicy ?? options.policy,
    context,
    createdAt,
    provider,
  });

  const header: AuthenticatedPayloadHeader = { v: "cp.authpayload.v1", recipients: binding, signature };
  const { recipients: _r, grantId: _g, signers: _s, signingPolicy: _p, ...sealOptions } = options;
  return seal(encodeFrame(header, body), { ...sealOptions, grants, context, createdAt, provider });
}

/**
 * Open a sender-authenticated envelope. Decrypts with open() under `policy`, then checks
 * that (1) the sender's recipient binding names exactly the envelope's grants, (2) the
 * opener's own grant matches the committed public-key hashes, and (3) the sender's
 * signature verifies against `senderKeys` under `senderPolicy` (default `policy`).
 * Any failure throws; plain seal() envelopes are rejected.
 */
export async function openAuthenticated(
  envelope: EncryptedEnvelope,
  options: OpenAuthenticatedOptions,
): Promise<OpenAuthenticatedResult> {
  const provider = options.provider ?? defaultCryptoProvider();
  const { result, unwrapped } = await openWithGrant(envelope, options);
  const { header, body } = decodeFrame(result.plaintext);
  if (!validateHeader(header)) {
    throw new CounterpoiseCryptoError("Malformed cp.authpayload.v1 header");
  }

  // (1) The binding must name exactly the grants this envelope carries.
  const envGrants = [...envelope.grants].sort((a, b) => compareLex(a.grantId, b.grantId));
  const bindingMismatch = (): never => {
    throw new CounterpoiseCryptoError(
      "Sender authentication failed: the envelope's recipients differ from those the sender signed for (possible re-sealing or forwarding)",
    );
  };
  if (envGrants.length !== header.recipients.length) bindingMismatch();
  envGrants.forEach((g, i) => {
    const b = header.recipients[i]!;
    if (g.grantId !== b.grantId || g.components.length !== b.components.length) bindingMismatch();
    g.components.forEach((c, j) => {
      const bc = b.components[j]!;
      if (c.alg !== bc.alg || c.keyId !== bc.keyId) bindingMismatch();
    });
  });

  // (2) The opener's own keys must be the ones the sender committed to.
  const own = header.recipients.find((g) => g.grantId === unwrapped.grant.grantId)!;
  unwrapped.keys.forEach((key, i) => {
    const committed = decodeBase64Url(own.components[i]!.pk, "recipient pk hash");
    if (!constantTimeEqual(committed, provider.sha3_256(key.publicKeyDer))) bindingMismatch();
  });

  // (3) The sender's signature over context, binding and body.
  const sender = await verify(
    buildAuthenticatedEnvelopeTranscript(envelope.context, header.recipients, body),
    header.signature,
    {
      resolveKey: options.senderKeys,
      policy: options.senderPolicy ?? options.policy,
      expectedContext: envelope.context,
      provider,
    },
  );
  if (!sender.ok) {
    if (sender.cryptoValid && sender.policy) {
      throw new CounterpoisePolicyError(
        `Sender signature rejected by policy "${(options.senderPolicy ?? options.policy).id}": ${sender.policy.violations.map((v) => v.message).join("; ")}`,
        sender.policy,
      );
    }
    throw new CounterpoiseCryptoError(`Sender authentication failed: ${sender.reason ?? "invalid signature"}`);
  }

  return {
    ...result,
    plaintext: body,
    sender,
    senderKeyIds: sender.signatures.map((s) => s.keyId),
    recipients: header.recipients,
  };
}
