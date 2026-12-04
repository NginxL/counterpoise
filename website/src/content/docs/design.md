---
title: Design decisions
description: The main choices behind counterpoise, what was rejected, and why.
---

| Decision | Chosen | Instead of | Why |
| :--- | :--- | :--- | :--- |
| Cryptographic backend | `node:crypto` (OpenSSL 3.5+) | Third-party JS or WebAssembly crypto | Zero runtime dependencies, no native build, and all FIPS 203/204/205 math stays in OpenSSL |
| What policies count | Two axes: `family` and `assumptionClass` | Algorithm-name allowlists | Deprecate `ecc-256` while keeping `ecc-384`, without mistaking `P-256 + P-384` for independent math |
| Quantum diversity | A separate count of quantum-resistant classes | One diversity count | A quantum computer that attacks lattices also breaks elliptic curves |
| Which policy applies | The reader's local policy | The `policyId` in the artifact, or negotiation | Nobody can downgrade verification by editing a JSON field; this is not JWT-style `alg` agility |
| Audit mode | Relaxes rules only when accepting existing artifacts | Relaxing every stage | Measuring a stricter policy must never mint new weak artifacts |
| Creating versus accepting | Separate stage rule sets | One rule set | New classical envelopes are a risk; old ones must still open to be resealed. Old classical signatures may be forgeries |
| Responding to a break | Distrust: verify, but count for nothing | Disallow: reject on sight | Disallowing ML-DSA would break every hedged bundle at once; distrust keeps them valid on the surviving leg |
| Lattice strength | Per-algorithm module-rank floor | NIST category of the strongest algorithm | A strong partner from another class does not raise a weak lattice component's margin |
| Signed bytes | Length-prefixed binary transcripts | Canonicalized JSON | No JSON canonicalization bugs; byte-identical across languages |
| Multi-signatures | Every signer signs the full signer list | Independent signatures in an array | Stripping one signature invalidates the rest |
| Batch signing | RFC 6962-style binary-split Merkle tree, `itemId` in leaves | Per-file signatures, a signed manifest, or padded trees | One signature per release like a manifest, but each file gets a self-contained proof; no duplicate-leaf forgery; policy upgrades without regenerating proofs |
| Hybrid KEM | N-ary combiner binding every `(alg, keyId, pk, enc)` | A fixed `X25519 + ML-KEM-768` pair | Policies can compose any sorted set (`P-384 + ML-KEM-1024` today, `ML-KEM + HQC` later) |
| Envelope migration | Separate `rewrap()` and `reseal()` | One "rotate" helper | Records whose data key was only classically protected should stop sharing that key with future versions; neither helps copies already captured |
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
