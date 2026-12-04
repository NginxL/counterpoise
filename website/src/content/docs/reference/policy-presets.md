---
title: Policy presets
description: The five built-in policies, rule by rule.
---

Presets live in `POLICY_PRESETS` and are versioned in their IDs. Extend them with
`createPolicy({ extends: '<name>', … })` or in a [policy document](/counterpoise/reference/policy-documents/)
with `"extends"`. `counterpoise policy-export <name>` prints any of them in full.

All presets run in `enforce` mode.

## legacy-2025

`legacy-2025@2025-01`. The pre-2026 baseline: anything at NIST category 1 or above, including
`Ed25519`, `P-256` and `X25519`. Use it for migration baselines, benchmarks, and for publishers
re-reading their own legacy artifacts from trusted storage before `resign()`.

| Stage | Rules |
| :--- | :--- |
| signing, verification | 1 assumption class, NIST category ≥ 1 |
| encryption, decryption | 1 assumption class, NIST category ≥ 1 |

## ecc256-sunset

`ecc256-sunset@2026-12` (named `nsa-dec2026-transition` before 0.5.0). Retires 256-bit elliptic
curves as classical-only protection. It is one possible response to the December 2026 NSA
advisory, which asks national security system owners to inventory algorithms outside CNSA 1.0/2.0
and accommodates RFC 10024 hybrid key exchange; it is not an official profile. It also hedges
against the unconfirmed reading that 256-bit curves may be weakened classically.

| Stage | Rules | Effect |
| :--- | :--- | :--- |
| signing | quantum-resistant required, module rank ≥ 3, `ecc-256` deprecated | No new `Ed25519`-only signatures; `Ed25519 + ML-DSA` allowed with a warning |
| verification | `ecc-256` distrusted | `Ed25519`- or `P-256`-only signatures fail; co-signed ones pass on the trusted leg |
| encryption | quantum-resistant required, module rank ≥ 3, `ecc-256` deprecated | No new `X25519`-only or `ML-KEM-512` envelopes; `X25519 + ML-KEM-768` allowed with a warning |
| decryption | `ecc-256` deprecated | Existing classical envelopes open and are flagged for upgrade (`reseal` if classical-only, `rewrap` for hybrids) |

## cnsa-2.0

`cnsa-2.0@2026-12`. CNSA 2.0 algorithm alignment for signing and encryption: every algorithm
quantum-resistant, **every** algorithm CNSA 2.0 approved (`requireAllCnsa2`, so `ML-DSA-87 +
SLH-DSA-128s` or `ML-KEM-1024 + ML-KEM-512` are refused), NIST category 5, and no `ecc-256` or
`ecc-384`.
In practice, `ML-DSA-87` and `ML-KEM-1024`.

It covers algorithm selection only. `cp.v1` transcripts and Merkle trees use SHA3-256, while CNSA
2.0 specifies SHA-384/512, and CNSA 2.0 lists LMS/XMSS rather than `SLH-DSA` for software signing.

## multi-family-hedged

`multi-family-hedged@2026-12`. Assumption diversity.

| Stage | Rules |
| :--- | :--- |
| signing, verification | 2 assumption classes, 2 quantum-resistant classes, quantum-resistant required, NIST category ≥ 3, module rank ≥ 5, no `ecc-256` |
| encryption, decryption | 2 assumption classes, quantum-resistant required, NIST category ≥ 3, module rank ≥ 3, no `ecc-256` |

Signatures need `ML-DSA-65` or `ML-DSA-87` with `SLH-DSA`, and survive a quantum or classical break
of either. Envelopes need, for example, `ECDH P-384 + ML-KEM-1024`, which hedges a classical break of
ML-KEM; against a quantum adversary only the lattice component remains. The rank floors follow the
advice to use the highest security level each application supports, and refuse `ML-DSA-44`.

## hash-only-emergency

`hash-only-emergency@2026-12`. The response to a hypothetical structured-lattice break.

| Stage | Rules | Effect |
| :--- | :--- | :--- |
| signing | every algorithm quantum-resistant, `hash-function` required, `elliptic-curve-dlog` and `module-lattice` disallowed | New signatures are `SLH-DSA` only |
| verification | `hash-function` required, `elliptic-curve-dlog` and `module-lattice` distrusted | Hedged `ML-DSA + SLH-DSA` bundles pass on `SLH-DSA` and are flagged `resign`; lattice-only bundles fail |
| encryption, decryption | quantum-resistant and CNSA 2.0 required, NIST category 5, no `ecc-256` | `ML-KEM-1024`, since no standardized non-lattice KEM ships in the runtime |

## Choosing one

| Situation | Start with |
| :--- | :--- |
| Measuring what you have today | `legacy-2025` with an audit hook |
| Retiring 256-bit curves (for example after the December 2026 NSA advisory) | `ecc256-sunset` |
| National security systems or CNSA 2.0 procurement | `cnsa-2.0` |
| Long-lived signatures: releases, firmware, policy bundles | `multi-family-hedged` |
| A credible lattice break | `hash-only-emergency` for verifiers first, then signers |
