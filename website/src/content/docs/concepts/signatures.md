---
title: Signatures
description: How cp.sig.v1 bundles bind every signer, the payload and the context, and how verification decides.
---

A `cp.sig.v1` bundle holds one signature per key over a SHA3-256 digest of the payload:

```json
{
  "v": "cp.sig.v1",
  "mode": "direct",
  "context": "webhook.v1",
  "policyId": "multi-family-hedged@2026-12",
  "createdAt": "2026-12-03T17:00:00.000Z",
  "payloadHashAlg": "sha3-256",
  "payloadDigest": "base64url…",
  "signatures": [
    { "keyId": "sig-mldsa87-2026", "alg": "ml-dsa-87", "sig": "base64url…" },
    { "keyId": "sig-slh128f-2026", "alg": "slh-dsa-sha2-128f", "sig": "base64url…" }
  ]
}
```

Entries are sorted by `(alg, keyId)`, comparing UTF-8 bytes, with no duplicates. Verifiers reject anything out of order.

## What each signer signs

Every signer signs the same binary transcript, plus its own identity at the end:

```text
T_sig(i) = "counterpoise.sig.v1" || 0x00
        || LP(mode) || LP(context) || LP(policyId) || LP(createdAt)
        || LP(payloadHashAlg) || LP(payloadDigest)
        || U32BE(n) || for each signer: LP(keyId) || LP(alg) || LP(family) || LP(assumptionClass)
        || LP(keyId_i) || LP(alg_i)
```

`LP(x)` is `U32BE(length) || x`. Merkle root bundles also bind `U32BE(treeSize)` after the digest;
see [Batch signing](/counterpoise/concepts/batch-signing/).

That gives these properties:

- **No stripping.** Every signature commits to the full signer list. Deleting the `SLH-DSA` entry
  changes every remaining transcript, so the `ML-DSA` signature no longer verifies either, even under
  a permissive policy that would have accepted `ML-DSA` alone.
- **No substitution or replay.** Each signature names its own key and algorithm, and the
  application `context` is inside the transcript. A bundle made for `webhook.v1` fails when the
  verifier expects `release.v1`.
- **Header integrity.** `policyId` and `createdAt` are signed, so they can't be edited, though they
  remain what the signer claimed. `createdAt` is never evidence of when something was signed; use a
  trusted timestamp or transparency log for that.

## Signing

```ts
const bundle = await sign(payload, {
  signers: [mlDsaKey.privateKey, slhKey.privateKey],
  policy,
  context: 'webhook.v1',
});
```

`sign()` evaluates the `signing` rules against the signers' algorithms and keys first. A violation
in enforce mode throws `CounterpoisePolicyError` before any signature is made. Revoked, expired
and not-yet-valid keys are refused.

## Verifying

```ts
const result = await verify(payload, bundle, {
  resolveKey: keyring,          // a Keyring or (keyId) => PublicKeyRecord | undefined
  policy,
  expectedContext: 'webhook.v1',
});
```

| Field | Meaning |
| :--- | :--- |
| `ok` | Every signature verified **and** the local `verification` rules allow the set |
| `cryptoValid` | Structure, context, digest and every signature verified |
| `reason` | Why it failed, when it did |
| `signatures` | Per-signature `keyId`, `alg`, family, class and result |
| `policy` | The full `PolicyEvaluationResult` |

`verify()` does not throw for a bad signature; it returns `ok: false`. A key the resolver does not
know fails that signature, and so the bundle, with one exception: if the verifier's policy
distrusts that signer's algorithm, the entry is marked `skipped` and counts toward nothing. That
lets you delete keys you no longer trust without rejecting bundles that were co-signed by keys you
do trust.

## Re-signing

`resign(payload, bundle, { resolveKey, readPolicy, targetPolicy, newSigners, expectedContext })` verifies an
existing bundle under `readPolicy` and signs the payload again under `targetPolicy`, keeping the
same context. Use it when `needsUpgrade()` returns `resign`. Re-signing proves the new signers
vouch for the payload now; it cannot cure a signature that was already forged under a broken key,
so read the old bundle from storage you trust.

## Size

Post-quantum signatures are kilobytes. `ML-DSA-87` adds about 4.6 KB and `SLH-DSA` 7.8 to 49 KB per
signature. For many artifacts, use [batch signing](/counterpoise/concepts/batch-signing/). For
tight transports such as HTTP headers, set `maxArtifactBytes` so the policy reports
`ARTIFACT_EXCEEDS_SIZE_BUDGET`. The budget is advisory: it warns, and never blocks.
