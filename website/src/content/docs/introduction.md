---
title: Introduction
description: What counterpoise is, what problem it solves, and when to use something else.
---

counterpoise decouples application signing and encryption from hardcoded algorithms. Code calls
`sign()`, `verify()`, `seal()` and `open()` with a **policy** that says which mathematical
properties must hold. The policy, not the call site, decides whether `Ed25519`, `ML-DSA-87`,
`SLH-DSA` or a combination is acceptable, and it can change without a deploy.

## The problem

Most post-quantum migrations are planned as a one-time swap: replace RSA and elliptic curves with
`ML-KEM` and `ML-DSA`, or hardcode one hybrid such as `X25519 + ML-KEM-768`. Two events in late
2026 showed why hardcoding any single algorithm or mathematical family is fragile:

- On **30 November 2026**, Anthropic published theoretical papers, with Lean 4 proofs, including a
  quantum algorithm against structured module lattices, the foundation of `ML-KEM` and `ML-DSA`.
  It poses no practical threat at NIST parameters, but it showed that an assumption's safety
  margin can shrink faster than software release cycles.
- In **early December 2026**, an NSA advisory told national security system owners to push toward
  post-quantum cryptography and to inventory algorithms outside CNSA 1.0/2.0, naming EdDSA and
  pairing-based cryptography explicitly. P-256 has been outside CNSA since 2015; what changed is the
  urgency. A joint ONCD/NSA/CISA statement says there is no "immediate and widespread threat".

When assumptions have a lifecycle, the useful question is no longer "which algorithm?" but "what
happens to my existing signatures and ciphertexts when one assumption is in doubt?". counterpoise
answers it with policy:

- **Signatures** can require two independent quantum-resistant classes (`ML-DSA + SLH-DSA`), and a
  verifier can later *distrust* one class while the other keeps every existing signature valid.
- **Envelopes** report whether each stored record needs a cheap `rewrap` (new key grant) or a full
  `reseal` (new data key), so migration can happen lazily, on read.
- **Batches** of release artifacts share one root signature, so hedging with slow `SLH-DSA`
  signatures costs milliseconds per file, not seconds.

The essay
[Cryptographic assumptions are dependencies](https://gregmking.com/writing/cryptographic-assumptions-are-dependencies)
walks through the reasoning.

## What it is, and what it isn't

counterpoise is a **composition and policy layer**. It adds:

- an algorithm registry that records each primitive's family, assumption class, quantum
  resistance, NIST category, CNSA 2.0 status and module rank;
- canonical, domain-separated transcripts that bind every signer and every KEM component;
- a policy engine with stage-specific rules, distrust, audit mode and upgrade recommendations;
- three wire formats: `cp.sig.v1` (signatures), `cp.proof.v1` (batch inclusion proofs) and
  `cp.env.v1` (hybrid envelopes).

It does not implement cryptographic math. ML-KEM, ML-DSA, SLH-DSA, ECDSA, EdDSA, ECDH, HKDF and
AES-GCM all come from OpenSSL through `node:crypto`.

It is also **unaudited**. `cp.sig.v1` and `cp.env.v1` are new formats without a third-party review
or a formal proof of the KEM combiner. Prefer these when you need an audited, interoperable
standard today:

| Need | Use |
| :--- | :--- |
| A mature multi-language encryption SDK with KMS integrations | Google Tink |
| JWTs, OIDC, JWS/JWE across browsers and gateways | JOSE / COSE (ML-DSA in JOSE/COSE is RFC 9964) |
| X.509 or CMS hybrids, or a formally analyzed fixed hybrid KEM | LAMPS composite signatures (RFC 10073 for X.509, RFC 10082 for CMS), X-Wing, HPKE |
| File encryption | age |
| Public software-signing transparency | Sigstore |

counterpoise fits evaluation, CI policy gates, internal artifacts and reference architectures, and
teams who want to see how policy-driven assumption diversity behaves before standards catch up.

It is not JWT-style `alg` agility: the sender never chooses what the verifier accepts. The
verifier's local policy always decides, the wire formats are versioned rather than extensible, and
every signer commits to the whole signer set, so a signature cannot be dropped to downgrade. The
[prior-art section of SPEC.md](https://github.com/gregmking/counterpoise/blob/main/SPEC.md#10-prior-art--when-to-use-something-else)
compares each option in detail.

## What you need

- Node.js 24.7 or later (CI runs Node 24 and 26 on Linux and Windows). Native `ML-KEM`, `ML-DSA`
  and `SLH-DSA` come from the bundled OpenSSL 3.5+. Older runtimes and browsers need a custom
  [`CryptoProvider`](/counterpoise/guides/kms-provider/).
- TypeScript is optional; the package ships type declarations.

The package is ESM only. The API may change before 1.0; changes are listed in the
[changelog](https://github.com/gregmking/counterpoise/blob/main/CHANGELOG.md) and
[releases](https://github.com/gregmking/counterpoise/releases).

## Where to go next

- [Installation](/counterpoise/installation/) covers the package and the CLI.
- The [Quick start](/counterpoise/quick-start/) signs, verifies and encrypts under a hedged policy,
  then survives a simulated lattice break.
- [How it works](/counterpoise/concepts/how-it-works/) explains the pieces.
