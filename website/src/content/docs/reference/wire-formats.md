---
title: Wire formats
description: The JSON shapes of cp.sig.v1, cp.proof.v1, cp.env.v1 and the authenticated payload, and the encoding rules they share.
---

This page summarizes each format. [`SPEC.md`](https://github.com/gregmking/counterpoise/blob/main/SPEC.md)
is normative, and the [conformance vectors](https://github.com/gregmking/counterpoise/tree/main/vectors)
fix the exact bytes.

## Shared rules

- Artifacts are JSON. Binary fields are **unpadded base64url**; padded or non-canonical encodings
  are rejected.
- Nothing signs or authenticates JSON text. Signed and authenticated values are binary transcripts
  built from `LP(x) = U32BE(len(x)) || x` fields, each starting with an ASCII domain label and a
  `0x00` byte.
- Lists are canonically sorted, signatures and KEM components by `(alg, keyId)` and batch items by
  `itemId`, and duplicates are rejected.
- `policyId` and `createdAt` record what the creator claimed. Readers always apply their own policy.

## cp.sig.v1

| Field | Notes |
| :--- | :--- |
| `v` | `"cp.sig.v1"` |
| `mode` | `"direct"` (payload digest) or `"merkle-inclusion"` (Merkle root) |
| `context` | Application context, signed |
| `policyId`, `createdAt` | Signed, informational |
| `payloadHashAlg` | `"sha3-256"` |
| `payloadDigest` | 32-byte SHA3-256 digest, or the Merkle root |
| `treeSize` | `merkle-inclusion` only; signed |
| `signatures` | `[{ keyId, alg, sig }]`, sorted, at least one |

Transcript: see [Signatures](/counterpoise/concepts/signatures/#what-each-signer-signs).

## cp.proof.v1

| Field | Notes |
| :--- | :--- |
| `v` | `"cp.proof.v1"` |
| `itemId` | Bound into the leaf hash |
| `leafIndex`, `treeSize` | Position in the RFC 6962 tree |
| `payloadHashAlg`, `payloadDigest` | SHA3-256 of the item |
| `rootDigest` | Must equal the root bundle's `payloadDigest` |
| `auditPath` | Sibling hashes, bottom-up |

Tree construction: see [Batch signing](/counterpoise/concepts/batch-signing/#how-it-works).

## cp.env.v1

| Field | Notes |
| :--- | :--- |
| `v` | `"cp.env.v1"` |
| `context` | Bound into the payload AAD and every grant's KDF |
| `policyId`, `createdAt` | Not authenticated |
| `aead`, `kdf` | `"aes-256-gcm"`, `"hkdf-sha384"` |
| `grants` | `[{ grantId, components: [{ keyId, alg, enc }], wrapNonce, wrappedDek, wrapTag }]` |
| `nonce`, `ciphertext`, `tag` | The payload's AES-256-GCM output |

`enc` is an ML-KEM ciphertext or an ECDH/X25519 ephemeral public key (SPKI DER). Combiner: see
[Envelopes](/counterpoise/concepts/envelopes/#the-kem-combiner).

## cp.authpayload.v1

Inside a `sealAuthenticated()` envelope, the plaintext is a frame:

```text
"counterpoise.authpayload.v1" || 0x00 || LP(UTF8(JSON(header))) || LP(body)
header = { "v": "cp.authpayload.v1",
           "recipients": [{ "grantId", "components": [{ "alg", "keyId", "pk" }] }],
           "signature": <cp.sig.v1 direct bundle> }
```

`pk` is the base64url SHA3-256 of the recipient's public key. The signature covers
`"counterpoise.authenv.v1" || 0x00 || LP(context) || LP(binding) || LP(body)`, where `binding`
encodes every grant and component in canonical order. See
[SPEC.md §6.5](https://github.com/gregmking/counterpoise/blob/main/SPEC.md#65-sender-authenticated-envelopes-sealauthenticated--openauthenticated-v04).

## cp.policy.v1

Policy documents are JSON configuration rather than artifacts; see
[Policy documents](/counterpoise/reference/policy-documents/).

## Compatibility

Version strings change only with incompatible changes. Every release so far has kept `cp.sig.v1`,
`cp.proof.v1` and `cp.env.v1` unchanged, and the conformance vectors in CI enforce it.
