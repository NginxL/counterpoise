---
title: Design decisions
description: The main choices behind counterpoise, what was rejected, and why.
---

| Decision | Chosen | Instead of | Why |
| :--- | :--- | :--- | :--- |
| Cryptographic backend | `node:crypto` (OpenSSL 3.5+) | Third-party JS or WebAssembly crypto | Zero runtime dependencies, no native build, and all FIPS 203/204/205 math stays in OpenSSL |
| What policies count | Two axes: `family` and `assumptionClass` | Algorithm-name allowlists | Deprecate `ecc-256` while keeping `ecc-384`, without mistaking `P-256 + P-384` for independent math |
| Quantum diversity | A separate count of quantum-resistant classes | One diversity count | A quantum computer that attacks lattices also breaks elliptic curves |
| Which policy applies | The reader's local policy | The `policyId` in the artifact | Nobody can downgrade verification by editing a JSON field |
| Creating versus accepting | Separate stage rule sets | One rule set | New classical envelopes are a risk; old ones must still open to be resealed. Old classical signatures may be forgeries |
| Responding to a break | Distrust: verify, but count for nothing | Disallow: reject on sight | Disallowing ML-DSA would break every hedged bundle at once; distrust keeps them valid on the surviving leg |
| Lattice strength | Per-algorithm module-rank floor | NIST category of the strongest algorithm | A strong partner from another class does not raise a weak lattice component's margin |
| Signed bytes | Length-prefixed binary transcripts | Canonicalized JSON | No JSON canonicalization bugs; byte-identical across languages |
| Multi-signatures | Every signer signs the full signer list | Independent signatures in an array | Stripping one signature invalidates the rest |
| Batch signing | RFC 6962 binary-split Merkle tree, `itemId` in leaves | Per-file signatures, or padded trees | ~1,000× cheaper hedged signing, no duplicate-leaf forgery, and policy upgrades without regenerating proofs |
| Hybrid KEM | N-ary combiner binding every `(alg, keyId, pk, enc)` | A fixed `X25519 + ML-KEM-768` pair | Policies can compose any sorted set (`P-384 + ML-KEM-1024` today, `ML-KEM + HQC` later) |
| Envelope migration | Separate `rewrap()` and `reseal()` | One "rotate" helper | Re-wrapping a data key that may have been harvested protects nothing already captured |
| Sender authentication | Sign-then-encrypt with the recipient list signed | Plain sign-then-encrypt, or authenticated KEM modes | Stops surreptitious forwarding, keeps the envelope format unchanged, and lets senders hedge with two signature families |
| Policy files | Strict parsing; unknown keys are errors | Ignoring unknown fields | A typo in a security policy should fail the build |
| Key custody | Async provider calls addressed by `keyId` | Exported private keys | Real KMS and HSM APIs are network calls; keys never need to leave them |

## Further reading

- [`SPEC.md`](https://github.com/gregmking/counterpoise/blob/main/SPEC.md): the full wire format,
  transcripts, combiner equations, Merkle construction, threat model and prior art.
- [Cryptographic assumptions are dependencies](https://gregmking.com/writing/cryptographic-assumptions-are-dependencies):
  the essay behind the project.
- [Project page](https://gregmking.com/projects/counterpoise): overview and benchmark figures.
- [`CHANGELOG.md`](https://github.com/gregmking/counterpoise/blob/main/CHANGELOG.md) and
  [`SECURITY.md`](https://github.com/gregmking/counterpoise/blob/main/SECURITY.md).
