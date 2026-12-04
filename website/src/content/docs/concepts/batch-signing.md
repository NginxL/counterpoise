---
title: Batch signing
description: Sign many artifacts with one multi-family root signature and verify each with a short inclusion proof.
---

`SLH-DSA` is the most conservative signature counterpoise offers: it rests only on hash functions.
It is also slow to sign (about 590 ms for `SLH-DSA-128s`) and large (8 to 49 KB). Signing every file
in a release with `ML-DSA-87 + SLH-DSA` directly would take minutes. Batch signing pays that cost
once.

## How it works

1. Each item has a unique `itemId` (for files, a relative path) and a payload. Items are sorted by
   the UTF-8 bytes of their `itemId`.
2. Each item becomes a domain-separated leaf hash that binds both its `itemId` and the SHA3-256
   digest of its payload:
   `H_leaf = SHA3-256(0x00 || "counterpoise.merkle.leaf.v1" || 0x00 || LP(itemId) || LP(digest))`.
3. Leaves are combined into an RFC 6962-style binary-split tree with `H_node = SHA3-256(0x01 || left || right)`.
   Odd leaves are never duplicated.
4. The root is signed once as a `cp.sig.v1` bundle with `mode: "merkle-inclusion"`. The signature
   transcript also binds `treeSize`.
5. Each item gets a `cp.proof.v1` inclusion proof: its leaf index, the tree size, the root and the
   sibling hashes on the path to the root.

```ts
const batch = await signBatch(
  [
    { itemId: 'dist/app-linux-arm64.tar.gz', payload: linuxTarball },
    { itemId: 'dist/app-darwin-arm64.tar.gz', payload: macTarball },
  ],
  { signers: [mlDsa87.privateKey, slh128s.privateKey], policy, context: 'release.v2' },
);
// batch.rootBundle: one cp.sig.v1 bundle
// batch.proofs['dist/app-linux-arm64.tar.gz']: a cp.proof.v1 proof
```

## Verifying

To check one item, verify the root and the proof together:

```ts
const result = await verifyInclusion(linuxTarball, batch.proofs['dist/app-linux-arm64.tar.gz'], batch.rootBundle, {
  resolveKey: keyring,
  policy,
  expectedContext: 'release.v2',
  expectedItemId: 'dist/app-linux-arm64.tar.gz',
});
// result.ok, result.inclusionValid, result.leafIndex
```

To check many items, verify the root once and reuse it. Each further check is only hashing:

```ts
const root = await verifyRoot(batch.rootBundle, { resolveKey: keyring, policy, expectedContext: 'release.v2' });
for (const [itemId, proof] of Object.entries(batch.proofs)) {
  const r = verifyInclusionWithVerifiedRoot(await readFile(itemId), proof, root, { expectedItemId: itemId });
}
```

Always pass `expectedItemId`. The item ID is inside the leaf hash, so presenting file A's bytes with
file B's proof fails.

## What the construction prevents

| Attack | Why it fails |
| :--- | :--- |
| Passing an internal node off as a leaf (second preimage) | Leaves start with `0x00` and nodes with `0x01` |
| Swapping files between proofs | The leaf hash includes `itemId` |
| Duplicate-leaf forgery in unbalanced trees (CVE-2012-2459) | Binary splitting never duplicates a node |
| Presenting a subtree as the whole tree | `treeSize` is signed with the root |

## Changing policy without touching proofs

Proofs depend only on SHA3-256 hashes, not on the signature algorithms. When policy changes:

- **Verifiers** can switch first. Under `hash-only-emergency`, a root signed with
  `ML-DSA-87 + SLH-DSA` keeps verifying on its `SLH-DSA` signature.
- **Publishers** then call `resignRoot(rootBundle, { resolveKey, readPolicy, targetPolicy, newSigners, expectedContext })`,
  which verifies the root and signs it again. Every existing proof stays valid; no file is re-hashed
  and no proof is regenerated.

`resignRoot()` hardens a root against future breaks. It cannot cure a root that was already
forged with a compromised key, so verify the source files independently first if that is possible.

## Cost

From the repository benchmark on a single machine (Node.js 26.13.1, OpenSSL 3.5.9, Windows on
arm64, 4 KiB items, `ML-DSA-87 + SLH-DSA-128s`):

| Items | Sign | Verify all | Total size |
| ---: | ---: | ---: | ---: |
| 1 (direct) | 593 ms | 1.1 ms | 17 KB |
| 100 | 586 ms | 6.8 ms | 75 KB (563 B per proof) |
| 1,000 | 612 ms | 53.7 ms | 742 KB (702 B per proof) |

Signing 1,000 files one by one is *extrapolated* from the single-signature time at about 10 minutes
and 17 MB. The fairer comparison is one signed manifest (`SHA256SUMS`, TUF metadata), which also
needs a single signature. Batching's advantage over a manifest is that each file's proof stands
alone at a few hundred bytes, and `resignRoot()` can move the whole release to a new policy without
touching any proof. Proofs reveal sibling hashes (there are no blinding nodes), so batch only items
whose digests may be public.

The [CLI](/counterpoise/reference/cli/#sign-batch) wraps all of this for directories; see
[Signing a release](/counterpoise/guides/signing-releases/).
