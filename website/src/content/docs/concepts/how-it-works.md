---
title: How it works
description: The pipeline from an application call to a wire artifact and a policy decision.
---

Every operation follows the same path: the application names a payload, keys and a policy;
counterpoise checks the policy, builds a canonical transcript, asks the crypto provider for the
primitive operations, and returns a JSON artifact. On the way back in, it verifies the
cryptography first and then judges what verified against the caller's **local** policy.

```text
payload or batch ──► canonical bytes ──► node:crypto (OpenSSL 3.5+) ──► cp.sig.v1 / cp.proof.v1 / cp.env.v1
                                                                               │
                         verified data + findings + upgrade action ◄── local policy engine
```

## The parts

1. **Algorithm registry.** Each supported primitive records its parameter `family` (`ecc-256`,
   `ecc-384`, `structured-lattice`, `hash-based`), its mathematical `assumptionClass`
   (`elliptic-curve-dlog`, `module-lattice`, `hash-function`), whether it is quantum-resistant, its
   NIST category, CNSA 2.0 status and, for lattice schemes, its module rank. Policies are written
   against these properties, not against algorithm names. See
   [Assumption classes](/counterpoise/concepts/assumption-classes/).
2. **Canonical binary transcripts.** Artifacts are readable JSON with base64url binary fields, but
   nothing ever signs or authenticates JSON text. Every signed or authenticated value is a
   deterministic length-prefixed binary encoding (`U32BE(len) || bytes`) that starts with a
   domain-separation label, so two different structures can never produce the same bytes.
3. **Multi-signatures that resist stripping (`cp.sig.v1`).** Each signer signs a transcript that
   includes the complete sorted list of signers. Removing any signature invalidates the others. See
   [Signatures](/counterpoise/concepts/signatures/).
4. **Merkle batches (`cp.proof.v1`).** Many items are hashed into an RFC 6962-style Merkle tree and
   signed once at the root; each item gets a short inclusion proof. See
   [Batch signing](/counterpoise/concepts/batch-signing/).
5. **Hybrid envelopes (`cp.env.v1`).** A random data key encrypts the payload with `AES-256-GCM`.
   Each recipient grant wraps that key under a key-encryption key derived from **all** of its KEM
   shared secrets, bound to every component's algorithm, key ID, public key and ciphertext. See
   [Envelopes](/counterpoise/concepts/envelopes/).
6. **Local, stage-aware policy.** Separate rules apply to creating (`signing`, `encryption`) and
   accepting (`verification`, `decryption`) artifacts. Algorithms can be required, disallowed,
   deprecated or *distrusted*. Every evaluation returns structured findings and a recommended
   action. See [Policies](/counterpoise/concepts/policies/).
7. **Lifecycle operations.** `needsUpgrade()` says whether an artifact needs work; `resign()`,
   `resignRoot()`, `rewrap()` and `reseal()` do it. See
   [Migrating encrypted records](/counterpoise/guides/migrating-encrypted-records/).

## Order of checks

Creating an artifact (`sign`, `signBatch`, `seal`):

1. Evaluate the creation-stage rules (`signing` or `encryption`) against the requested
   algorithms and keys. In `enforce` mode a violation throws `CounterpoisePolicyError` and
   nothing is produced.
2. Build the transcript and perform the cryptographic operations.
3. If the policy sets `maxArtifactBytes`, measure the serialized artifact against it.

Accepting an artifact (`verify`, `verifyRoot`, `verifyInclusion`, `open`):

1. Validate the structure strictly: canonical ordering, no duplicates, unpadded base64url.
2. Check the expected `context`, if given.
3. Verify every signature (or unwrap and authenticate the grant). A single bad signature fails the
   whole bundle, even if the policy would be satisfied without it.
4. Evaluate the acceptance-stage rules (`verification` or `decryption`) against what verified.
5. Only then return `ok: true` or the plaintext.

`open()` never returns plaintext from a grant that the opener's policy rejects.

## What the provider does

All asymmetric work (`sign`, `verify`, `encapsulate`, `decapsulate`) goes through a
`CryptoProvider`. The default, `NodeCryptoProvider`, calls `node:crypto` directly. A custom
provider can forward signing and decapsulation to a KMS or HSM; those calls may be async and
receive the `keyId`, so private keys never need to be exported. Hashing, HKDF, AES-GCM and
randomness stay local. See [Using a KMS or HSM](/counterpoise/guides/kms-provider/).

## Where the details live

[`SPEC.md`](https://github.com/gregmking/counterpoise/blob/main/SPEC.md) is the normative
description of every transcript, the KEM combiner and the Merkle construction.
[Wire formats](/counterpoise/reference/wire-formats/) summarizes the JSON shapes.
