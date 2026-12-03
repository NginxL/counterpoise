---
title: Guarantees and verification
description: The sixteen invariants counterpoise states, how each is tested, and what is not guaranteed.
---

| Invariant | Meaning |
| :--- | :--- |
| I-1 No signature stripping | Deleting any signature from a multi-family bundle invalidates all the others, even under a permissive policy |
| I-2 No fake diversity | Two algorithms in one assumption class (`P-256 + P-384`) never count as two, and classical classes never count as quantum-resistant (`P-384 + ML-KEM-1024` is one quantum-resistant class) |
| I-3 Local policy always wins | Editing `policyId` in an artifact cannot change how the verifier or opener judges it |
| I-4 KEM component binding | Stripping a KEM component, flipping one bit of an ML-KEM ciphertext or changing `context` fails authentication |
| I-5 No plaintext on rejection | `open()` enforces policy before returning plaintext |
| I-6 Explicit migration boundary | `rewrap()` keeps the data key; `reseal()` replaces it, and is recommended whenever a grant has no trusted quantum-resistant component |
| I-7 Merkle second-preimage resistance | Leaf (`0x00`) and node (`0x01`) prefixes keep internal nodes from posing as leaves |
| I-8 No item swapping | `itemId` is hashed into each leaf, so one file's proof can't vouch for another |
| I-9 No unbalanced-tree forgery | Binary splitting never duplicates leaves, and `treeSize` is signed |
| I-10 Policy upgrades without proof churn | `resignRoot()` re-signs a batch once; every existing proof stays valid |
| I-11 Revocation and validity windows | Revoked and not-yet-valid keys block every operation, even in audit mode; expired keys are refused for creation and verification, and only warn on `open()` |
| I-12 Distrusted classes never satisfy policy | A distrusted algorithm is still verified but never counts toward any rule; with nothing trusted, evaluation fails |
| I-13 Creation is stricter than acceptance | Stage rules can refuse new classical-only artifacts, distrust old classical signatures and still open old envelopes for resealing |
| I-14 Rank floors per lattice algorithm | `minModuleRank` checks every trusted lattice algorithm, so a strong partner can't carry a low-rank one |
| I-15 Sender authentication without forwarding | `openAuthenticated()` needs a valid sender signature **and** the exact recipient set the sender signed for |
| I-16 Policy files can't silently weaken | `cp.policy.v1` documents reject unknown keys and values, so a typo fails loudly |

## How they are checked

- **Adversarial tests.** Each invariant has tests that attempt the attack it rules out: stripping
  signatures and KEM components, flipping ciphertext bits, spoofing `policyId`, replaying across
  contexts, swapping Merkle items, forging unbalanced trees, tampering with `treeSize`, forwarding
  authenticated envelopes, and misspelling policy rules. There are 73 tests across 18 suites, run in
  CI on Node 24 and 26, Linux and Windows.
- **Conformance vectors.** [`vectors/cp-v1-conformance.json`](https://github.com/gregmking/counterpoise/blob/main/vectors/cp-v1-conformance.json)
  and [`vectors/cp-v1-merkle-conformance.json`](https://github.com/gregmking/counterpoise/blob/main/vectors/cp-v1-merkle-conformance.json)
  fix exact transcript, AAD, combiner and Merkle bytes, plus a signed bundle, an envelope and
  inclusion proofs, so another implementation can check itself byte for byte.
- **Runnable walkthroughs.** The advisory drill, batch signing and KMS examples run in CI as smoke
  tests.

These checks show the properties held on the inputs and attacks tested. They are evidence, not a
formal proof, and the security of the primitives themselves rests on OpenSSL.

## What is not guaranteed

- **An audit.** The formats and the KEM combiner have had no third-party review or formal IND-CCA2
  proof.
- **Proof of time.** `createdAt` is whatever the signer wrote. Use a trusted timestamp or a
  transparency log when you need to show something was signed before a key was compromised.
- **Repairing past compromise.** `resign()` and `resignRoot()` protect against future breaks, not a
  key that was already used to forge.
- **Sender authentication for `seal()`.** Plain envelopes are anonymous; use `sealAuthenticated()`.
  Authenticated envelopes are not deniable, and co-recipients share the data key.
- **Two quantum-resistant KEM classes.** Not possible until a second post-quantum KEM ships in the
  runtime.
- **CNSA 2.0 conformance end to end.** The `cnsa-2.0` preset selects CNSA 2.0 algorithms, but
  transcripts and Merkle trees use SHA3-256, which CNSA 2.0 does not list.
- **Side channels** inside OpenSSL, and compromise of the host or key storage.

## Performance

Medians from [`bench/index.ts`](https://github.com/gregmking/counterpoise/blob/main/bench/index.ts)
(Node.js 26.13.1, OpenSSL 3.5.9, `win32/arm64`, 4 KiB payload). They show the shape of each
trade-off, not a capacity figure:

| Profile | Classes | Sign / seal | Verify / open | Size |
| :--- | :---: | ---: | ---: | ---: |
| `Ed25519` | 1 | 0.09 ms | 0.09 ms | 363 B |
| `ML-DSA-87` | 1 | 0.64 ms | 0.21 ms | 6,449 B |
| `ML-DSA-87 + SLH-DSA-128f` | 2 | 28.98 ms | 1.93 ms | 29,288 B |
| `ML-DSA-87 + SLH-DSA-128s` | 2 | 593.06 ms | 1.10 ms | 16,979 B |
| `ML-KEM-1024` | 1 | 0.12 ms | 0.16 ms | +2,541 B |
| `ECDH P-384 + ML-KEM-1024` | 2 | 1.23 ms | 0.72 ms | +2,745 B |

`ML-KEM-1024` seals faster than `X25519` (0.17 ms) and `ECDH P-384` (1.20 ms), so hybrid envelopes
are essentially free for stored records. Batches amortize `SLH-DSA`; see
[Batch signing](/counterpoise/concepts/batch-signing/#cost).
