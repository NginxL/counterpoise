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
} from "../encoding.js";
import { assertExpectedString, CounterpoiseCryptoError } from "../errors.js";
import { defaultCryptoProvider } from "../provider/node.js";
import type { CryptoProvider } from "../provider/types.js";
import {
  signDigestBundle,
  verifyBundleCore,
  type MerkleRootBundle,
  type SignOptions,
  type VerifyOptions,
  type VerifyResult,
} from "../signing/index.js";

const LEAF_PREFIX = new Uint8Array([0x00]);
const NODE_PREFIX = new Uint8Array([0x01]);
const LEAF_DOMAIN = domainPrefix("counterpoise.merkle.leaf.v1");

export type BatchItem =
  | {
      readonly itemId: string;
      readonly payload: Uint8Array | string;
    }
  | {
      readonly itemId: string;
      /** Pre-computed 32-byte SHA3-256 digest (for streaming large files). */
      readonly payloadDigest: Uint8Array;
    };

export interface MerkleLeaf {
  readonly itemId: string;
  readonly leafIndex: number;
  readonly payloadDigest: Uint8Array;
  readonly leafHash: Uint8Array;
}

export interface MerkleInclusionProof {
  readonly v: "cp.proof.v1";
  readonly itemId: string;
  readonly leafIndex: number;
  readonly treeSize: number;
  readonly payloadHashAlg: "sha3-256";
  /** Unpadded base64url 32-byte SHA3-256 digest of the item's payload. */
  readonly payloadDigest: string;
  /** Unpadded base64url 32-byte RFC 6962 SHA3-256 Merkle root. */
  readonly rootDigest: string;
  /** Bottom-up sibling hashes (each an unpadded base64url 32-byte digest). */
  readonly auditPath: readonly string[];
}

export interface MerkleTree {
  readonly root: Uint8Array;
  readonly treeSize: number;
  readonly leaves: readonly MerkleLeaf[];
  getProof(itemId: string): MerkleInclusionProof;
  getAllProofs(): Record<string, MerkleInclusionProof>;
}

/**
 * Largest power of two strictly less than n (RFC 6962 section 2.1).
 */
export function largestPowerOfTwoLessThan(n: number): number {
  if (!Number.isInteger(n) || n < 2) {
    throw new RangeError(`largestPowerOfTwoLessThan requires integer n >= 2, got ${n}`);
  }
  let k = 1;
  while (k * 2 < n) {
    k *= 2;
  }
  return k;
}

/**
 * Domain-separated Merkle leaf hash binding itemId and payloadDigest:
 * SHA3-256(0x00 || "counterpoise.merkle.leaf.v1" || 0x00 || LP(itemId) || LP(payloadDigest))
 */
export function hashMerkleLeaf(
  itemId: string,
  payloadDigest: Uint8Array,
  provider: CryptoProvider = defaultCryptoProvider(),
): Uint8Array {
  if (payloadDigest.byteLength !== 32) {
    throw new CounterpoiseCryptoError(
      `Expected 32-byte payloadDigest for Merkle leaf, got ${payloadDigest.byteLength}`,
    );
  }
  return provider.sha3_256(
    concatBytes(LEAF_PREFIX, LEAF_DOMAIN, lpStr(itemId), lp(payloadDigest)),
  );
}

/**
 * Domain-separated Merkle internal node hash (RFC 6962 style):
 * SHA3-256(0x01 || left || right)
 */
export function hashMerkleNode(
  left: Uint8Array,
  right: Uint8Array,
  provider: CryptoProvider = defaultCryptoProvider(),
): Uint8Array {
  if (left.byteLength !== 32 || right.byteLength !== 32) {
    throw new CounterpoiseCryptoError("Merkle internal nodes require two 32-byte child hashes");
  }
  return provider.sha3_256(concatBytes(NODE_PREFIX, left, right));
}

/**
 * Compute deterministic bottom-up sibling positions ("left" or "right") for an
 * RFC 6962 binary-split tree of size `treeSize` at `leafIndex`.
 */
function expectedAuditDirections(
  leafIndex: number,
  treeSize: number,
): readonly ("left" | "right")[] {
  if (treeSize === 1) return [];
  const k = largestPowerOfTwoLessThan(treeSize);
  if (leafIndex < k) {
    return [...expectedAuditDirections(leafIndex, k), "right"];
  }
  return [...expectedAuditDirections(leafIndex - k, treeSize - k), "left"];
}

/**
 * Build a deterministic RFC 6962-style binary-split SHA3-256 Merkle tree over a
 * non-empty list of batch items (sorted canonically by itemId).
 */
export function buildMerkleTree(
  items: readonly BatchItem[],
  provider: CryptoProvider = defaultCryptoProvider(),
): MerkleTree {
  if (items.length === 0) {
    throw new CounterpoiseCryptoError("Cannot build Merkle tree from an empty batch");
  }

  const normalized = items.map((item) => {
    const payloadDigest =
      "payloadDigest" in item
        ? item.payloadDigest
        : provider.sha3_256(toBytes(item.payload));
    if (payloadDigest.byteLength !== 32) {
      throw new CounterpoiseCryptoError(
        `Invalid payloadDigest length for item "${item.itemId}": expected 32, got ${payloadDigest.byteLength}`,
      );
    }
    return { itemId: item.itemId, payloadDigest };
  });

  normalized.sort((a, b) => compareLex(a.itemId, b.itemId));

  for (let i = 1; i < normalized.length; i++) {
    if (normalized[i - 1]!.itemId === normalized[i]!.itemId) {
      throw new CounterpoiseCryptoError(
        `Duplicate itemId "${normalized[i]!.itemId}" in Merkle batch`,
      );
    }
  }

  const leaves: MerkleLeaf[] = normalized.map((entry, leafIndex) => ({
    itemId: entry.itemId,
    leafIndex,
    payloadDigest: entry.payloadDigest,
    leafHash: hashMerkleLeaf(entry.itemId, entry.payloadDigest, provider),
  }));

  const leafById = new Map<string, MerkleLeaf>();
  for (const leaf of leaves) {
    leafById.set(leaf.itemId, leaf);
  }

  // Memoize every subtree range [start, end) -> 32-byte hash (at most 2N - 1 entries)
  const subtreeCache = new Map<string, Uint8Array>();

  function computeSubtree(start: number, end: number): Uint8Array {
    const len = end - start;
    if (len === 1) {
      return leaves[start]!.leafHash;
    }
    const cacheKey = `${start}:${end}`;
    const cached = subtreeCache.get(cacheKey);
    if (cached) return cached;

    const k = largestPowerOfTwoLessThan(len);
    const left = computeSubtree(start, start + k);
    const right = computeSubtree(start + k, end);
    const hash = hashMerkleNode(left, right, provider);
    subtreeCache.set(cacheKey, hash);
    return hash;
  }

  const treeSize = leaves.length;
  const root = computeSubtree(0, treeSize);
  const rootB64 = encodeBase64Url(root);

  function buildAuditPath(index: number, start: number, end: number): Uint8Array[] {
    const len = end - start;
    if (len === 1) return [];
    const k = largestPowerOfTwoLessThan(len);
    if (index < k) {
      const sibling = computeSubtree(start + k, end);
      return [...buildAuditPath(index, start, start + k), sibling];
    }
    const sibling = computeSubtree(start, start + k);
    return [...buildAuditPath(index - k, start + k, end), sibling];
  }

  function getProof(itemId: string): MerkleInclusionProof {
    const leaf = leafById.get(itemId);
    if (!leaf) {
      throw new CounterpoiseCryptoError(`Item "${itemId}" is not in this Merkle batch`);
    }
    const siblings = buildAuditPath(leaf.leafIndex, 0, treeSize);
    return {
      v: "cp.proof.v1",
      itemId: leaf.itemId,
      leafIndex: leaf.leafIndex,
      treeSize,
      payloadHashAlg: "sha3-256",
      payloadDigest: encodeBase64Url(leaf.payloadDigest),
      rootDigest: rootB64,
      auditPath: siblings.map((s) => encodeBase64Url(s)),
    };
  }

  function getAllProofs(): Record<string, MerkleInclusionProof> {
    // Null-prototype object: an item ID such as "__proto__" is stored as an ordinary key.
    const out: Record<string, MerkleInclusionProof> = Object.create(null) as Record<
      string,
      MerkleInclusionProof
    >;
    for (const leaf of leaves) {
      out[leaf.itemId] = getProof(leaf.itemId);
    }
    return out;
  }

  return {
    root,
    treeSize,
    leaves,
    getProof,
    getAllProofs,
  };
}

export interface MerkleProofCheckOptions {
  /**
   * The item the caller means to check. Required: without it, file A's bytes could
   * be presented with a valid proof issued for file A under file B's name.
   */
  readonly expectedItemId: string;
  readonly provider?: CryptoProvider;
}

export interface MerkleProofCheckResult {
  readonly ok: boolean;
  readonly reason?: string;
}

export function validateProofStructure(proof: unknown): proof is MerkleInclusionProof {
  if (!proof || typeof proof !== "object") return false;
  const p = proof as Record<string, unknown>;
  if (p["v"] !== "cp.proof.v1") return false;
  if (typeof p["itemId"] !== "string") return false;
  if (
    typeof p["treeSize"] !== "number" ||
    !Number.isInteger(p["treeSize"]) ||
    p["treeSize"] < 1 ||
    p["treeSize"] > 0xffffffff
  ) {
    return false;
  }
  if (
    typeof p["leafIndex"] !== "number" ||
    !Number.isInteger(p["leafIndex"]) ||
    p["leafIndex"] < 0 ||
    p["leafIndex"] >= p["treeSize"]
  ) {
    return false;
  }
  if (p["payloadHashAlg"] !== "sha3-256") return false;
  if (typeof p["payloadDigest"] !== "string" || typeof p["rootDigest"] !== "string") {
    return false;
  }
  if (!Array.isArray(p["auditPath"])) return false;
  for (const h of p["auditPath"]) {
    if (typeof h !== "string" || h.length === 0) return false;
  }
  return true;
}

/**
 * RFC 6962-style inclusion verification against a known trusted root and treeSize.
 * Verifies payload digest, itemId binding, exact auditPath length, and reconstructed root.
 */
export function verifyMerkleProof(
  payload: Uint8Array | string,
  proof: MerkleInclusionProof,
  expectedRoot: Uint8Array,
  expectedTreeSize: number,
  options: MerkleProofCheckOptions,
): MerkleProofCheckResult {
  const provider = options?.provider ?? defaultCryptoProvider();
  assertExpectedString(options?.expectedItemId, "expectedItemId", "verifyMerkleProof");

  if (!validateProofStructure(proof)) {
    return { ok: false, reason: "Malformed cp.proof.v1 inclusion proof" };
  }

  if (proof.itemId !== options.expectedItemId) {
    return {
      ok: false,
      reason: `Item ID mismatch: expected "${options.expectedItemId}", got "${proof.itemId}"`,
    };
  }

  if (proof.treeSize !== expectedTreeSize) {
    return {
      ok: false,
      reason: `Merkle treeSize mismatch: proof declares ${proof.treeSize}, signed root commits to ${expectedTreeSize}`,
    };
  }

  let proofPayloadDigest: Uint8Array;
  let proofRootDigest: Uint8Array;
  const siblingHashes: Uint8Array[] = [];
  try {
    proofPayloadDigest = decodeBase64Url(proof.payloadDigest, "proof.payloadDigest");
    proofRootDigest = decodeBase64Url(proof.rootDigest, "proof.rootDigest");
    if (proofPayloadDigest.byteLength !== 32 || proofRootDigest.byteLength !== 32) {
      throw new Error("Merkle proof digests must be 32 bytes");
    }
    for (let i = 0; i < proof.auditPath.length; i++) {
      const sib = decodeBase64Url(proof.auditPath[i]!, `proof.auditPath[${i}]`);
      if (sib.byteLength !== 32) {
        throw new Error(`Merkle auditPath[${i}] must be 32 bytes, got ${sib.byteLength}`);
      }
      siblingHashes.push(sib);
    }
  } catch (err) {
    return {
      ok: false,
      reason: err instanceof Error ? err.message : "Invalid base64url encoding in proof",
    };
  }

  if (!constantTimeEqual(proofRootDigest, expectedRoot)) {
    return { ok: false, reason: "Proof rootDigest does not match signed Merkle root" };
  }

  const computedPayloadDigest = provider.sha3_256(toBytes(payload));
  if (!constantTimeEqual(computedPayloadDigest, proofPayloadDigest)) {
    return { ok: false, reason: "Payload digest mismatch against inclusion proof" };
  }

  const directions = expectedAuditDirections(proof.leafIndex, proof.treeSize);
  if (siblingHashes.length !== directions.length) {
    return {
      ok: false,
      reason: `Invalid auditPath length: expected ${directions.length} for index ${proof.leafIndex} in tree of size ${proof.treeSize}, got ${siblingHashes.length}`,
    };
  }

  let acc = hashMerkleLeaf(proof.itemId, computedPayloadDigest, provider);
  for (let i = 0; i < directions.length; i++) {
    const dir = directions[i]!;
    const sib = siblingHashes[i]!;
    acc = dir === "right" ? hashMerkleNode(acc, sib, provider) : hashMerkleNode(sib, acc, provider);
  }

  if (!constantTimeEqual(acc, expectedRoot)) {
    return { ok: false, reason: "Reconstructed Merkle root does not match signed root" };
  }

  return { ok: true };
}

export interface SignBatchResult {
  readonly rootBundle: MerkleRootBundle;
  readonly proofs: Record<string, MerkleInclusionProof>;
  readonly treeSize: number;
}

/**
 * Sign a batch of artifacts with ONE multi-family cp.sig.v1 root signature
 * (mode: "merkle-inclusion") and produce a compact cp.proof.v1 inclusion proof
 * for each item. Amortizes SLH-DSA / ML-DSA signing across N files.
 */
export async function signBatch(
  items: readonly BatchItem[],
  options: SignOptions,
): Promise<SignBatchResult> {
  const provider = options.provider ?? defaultCryptoProvider();
  const tree = buildMerkleTree(items, provider);
  const rootBundle = (await signDigestBundle(tree.root, options, {
    mode: "merkle-inclusion",
    treeSize: tree.treeSize,
  })) as MerkleRootBundle;

  return {
    rootBundle,
    proofs: tree.getAllProofs(),
    treeSize: tree.treeSize,
  };
}

export interface VerifyRootResult extends VerifyResult {
  readonly treeSize?: number;
  readonly rootDigest?: Uint8Array;
}

/**
 * Verify a MerkleRootBundle's multi-family signatures and evaluate it against
 * the caller's LOCAL CryptoPolicy. Cache and reuse a passing VerifyRootResult
 * with verifyInclusionWithVerifiedRoot() to verify many files at O(log N) hashing cost.
 */
export async function verifyRoot(
  rootBundle: MerkleRootBundle,
  options: VerifyOptions,
): Promise<VerifyRootResult> {
  const res = await verifyBundleCore(rootBundle, options, "merkle-inclusion");
  const { decodedDigest, ...base } = res;
  if (!res.ok || !decodedDigest) {
    return base;
  }
  const verified: VerifyRootResult = Object.freeze({
    ...base,
    treeSize: rootBundle.treeSize,
    rootDigest: decodedDigest,
  });
  VERIFIED_ROOTS.add(verified);
  return verified;
}

/**
 * Results returned by verifyRoot() with ok === true. verifyInclusionWithVerifiedRoot()
 * accepts only these exact objects, so a hand-built `{ ok: true, rootDigest, ... }` (or a
 * copy of a real result) cannot stand in for a verified root.
 */
const VERIFIED_ROOTS = new WeakSet<VerifyRootResult>();

export interface VerifyInclusionOptions extends VerifyOptions {
  /** The item the caller means to check (see MerkleProofCheckOptions.expectedItemId). */
  readonly expectedItemId: string;
}

export interface VerifyInclusionResult extends VerifyRootResult {
  readonly inclusionValid: boolean;
  readonly itemId?: string;
  readonly leafIndex?: number;
}

/**
 * Fast-path verification of a single artifact's inclusion proof against an
 * already-verified Merkle root (zero asymmetric signature operations).
 */
export function verifyInclusionWithVerifiedRoot(
  payload: Uint8Array | string,
  proof: MerkleInclusionProof,
  verifiedRoot: VerifyRootResult,
  options: MerkleProofCheckOptions,
): VerifyInclusionResult {
  assertExpectedString(options?.expectedItemId, "expectedItemId", "verifyInclusionWithVerifiedRoot");
  if (
    !VERIFIED_ROOTS.has(verifiedRoot) ||
    !verifiedRoot.ok ||
    !verifiedRoot.rootDigest ||
    verifiedRoot.treeSize === undefined
  ) {
    return {
      ...verifiedRoot,
      ok: false,
      inclusionValid: false,
      reason:
        verifiedRoot.reason ??
        "Merkle root is not verified: pass the object returned by verifyRoot() with ok === true",
    };
  }

  const check = verifyMerkleProof(
    payload,
    proof,
    verifiedRoot.rootDigest,
    verifiedRoot.treeSize,
    options,
  );

  if (!check.ok) {
    return {
      ...verifiedRoot,
      ok: false,
      inclusionValid: false,
      ...(check.reason !== undefined ? { reason: check.reason } : {}),
      ...(typeof proof?.itemId === "string" ? { itemId: proof.itemId } : {}),
    };
  }

  return {
    ...verifiedRoot,
    ok: true,
    inclusionValid: true,
    itemId: proof.itemId,
    leafIndex: proof.leafIndex,
  };
}

/**
 * One-shot verification of a single artifact against a cp.proof.v1 inclusion
 * proof and a cp.sig.v1 MerkleRootBundle under the verifier's LOCAL CryptoPolicy.
 */
export async function verifyInclusion(
  payload: Uint8Array | string,
  proof: MerkleInclusionProof,
  rootBundle: MerkleRootBundle,
  options: VerifyInclusionOptions,
): Promise<VerifyInclusionResult> {
  assertExpectedString(options?.expectedItemId, "expectedItemId", "verifyInclusion");
  const rootRes = await verifyRoot(rootBundle, options);
  if (!rootRes.ok) {
    return {
      ...rootRes,
      ok: false,
      inclusionValid: false,
    };
  }
  return verifyInclusionWithVerifiedRoot(payload, proof, rootRes, {
    expectedItemId: options.expectedItemId,
    ...(options.provider !== undefined ? { provider: options.provider } : {}),
  });
}
