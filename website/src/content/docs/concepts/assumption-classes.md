---
title: Assumption classes
description: Families, assumption classes, quantum resistance and module rank, and why policies count classes instead of algorithms.
---

Two signatures are only a hedge if breaking one does not break the other. counterpoise therefore
tags every algorithm with two independent properties and lets policies count them.

## Family and assumption class

| Property | Values | What it captures |
| :--- | :--- | :--- |
| `family` | `ecc-256`, `ecc-384`, `rsa-3072`, `structured-lattice`, `hash-based` | The parameter family, the unit advisories usually name ("retire 256-bit curves") |
| `assumptionClass` | `elliptic-curve-dlog`, `integer-factoring`, `module-lattice`, `unstructured-lattice`, `code-based`, `hash-function` | The mathematical problem an attacker must solve |

`P-256` and `P-384` are different families but the same class: both fall to the same discrete-log
attack. A policy can therefore deprecate `ecc-256` while still accepting `ecc-384` as a stopgap,
without ever counting `P-256 + P-384` as two independent assumptions.

`rsa-3072`, `integer-factoring`, `unstructured-lattice` (FrodoKEM) and `code-based` (HQC, Classic
McEliece) are reserved: no built-in algorithm uses them yet, but policies and custom providers can
name them.

## Counting diversity

Two rules count distinct classes among the algorithms a policy **trusts**:

- `minDistinctAssumptionClasses` hedges against a break of one class by *any* adversary.
  `ECDH P-384 + ML-KEM-1024` counts 2: it survives a classical break of ML-KEM.
- `minDistinctQuantumResistantClasses` counts only quantum-resistant classes. Against an adversary
  with a large quantum computer, the machine that might run a lattice attack also runs Shor's
  algorithm against elliptic curves, so `P-384 + ML-KEM-1024` counts 1.

| Combination | Classes | Quantum-resistant classes |
| :--- | :---: | :---: |
| `Ed25519` | 1 | 0 |
| `P-256 + P-384` | 1 | 0 |
| `ECDH P-384 + ML-KEM-1024` | 2 | 1 |
| `ML-DSA-87 + SLH-DSA` | 2 | 2 |

Signatures can reach two quantum-resistant classes today (`module-lattice` + `hash-function`).
Envelopes cannot, because every post-quantum KEM in OpenSSL is `module-lattice`; that changes when a
`code-based` or `unstructured-lattice` KEM ships in the runtime.

`elliptic-curve-dlog` and `integer-factoring` are the classes counterpoise treats as broken by a
quantum adversary (`QUANTUM_BROKEN_ASSUMPTION_CLASSES`).

## Strength: NIST category, CNSA 2.0 and module rank

- `minNistSecurityLevel` is met by the **strongest** trusted primitive, so adding an orthogonal
  hedge (`SLH-DSA-128s`, category 1, next to `ML-DSA-87`, category 5) never lowers the result.
- `requireCnsa2` asks for at least one CNSA 2.0 algorithm (`ML-KEM-1024`, `ML-DSA-87`), and
  `requireAllCnsa2` for every trusted algorithm to be one.
- `minModuleRank` applies to **every** trusted module-lattice algorithm on its own.

Module rank is ML-KEM's `k` (2, 3, 4 for 512, 768, 1024) and ML-DSA's `min(k, l)` for its `k × l`
matrix (4, 5, 7 for 44, 65, 87). A rank floor is a conservative knob, not a mitigation of any known
attack: the quantum algorithm in Anthropic's 30 November 2026 papers targets the ring structure (the
CIRG assessment notes its speedup grows with ring degree, which ML-KEM and ML-DSA fix at 256), and
higher-rank parameter sets simply carry more margin in general. Unlike the NIST category, a strong partner from another
class does not raise a weak lattice component's rank, which is why the rule is checked per
algorithm. Rank is metadata for policy, not a security estimate.

## Trusted, distrusted and observed

Every policy evaluation reports three views:

- `observedAlgorithms`: everything present in the artifact.
- `trustedAlgorithms`: observed minus anything the policy distrusts.
- `trustedAssumptionClasses` and `trustedQuantumResistantClasses`: what the rules actually counted.

Diversity, quantum-resistance, CNSA, NIST-level, rank and required-class rules only see trusted
algorithms. See [Policies](/counterpoise/concepts/policies/#distrust-is-not-disallow).

The full table of algorithms, sizes and ranks is in
[Algorithms](/counterpoise/reference/algorithms/).
