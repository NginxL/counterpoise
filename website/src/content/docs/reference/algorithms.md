---
title: Algorithms
description: Every supported algorithm with its family, assumption class, strength, module rank and size.
---

All algorithms come from `node:crypto` (OpenSSL 3.5+). Sizes are the signature, or the KEM
ciphertext or ephemeral public key, in bytes before base64url encoding.

## Signatures

| ID | Standard | Family | Assumption class | PQ | NIST | CNSA 2.0 | Rank | Size |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: | ---: |
| `ed25519` | RFC 8032 | `ecc-256` | `elliptic-curve-dlog` | No | 1 | No | | 64 |
| `ecdsa-p256` | FIPS 186-5 | `ecc-256` | `elliptic-curve-dlog` | No | 1 | No | | ~72 |
| `ecdsa-p384` | FIPS 186-5 | `ecc-384` | `elliptic-curve-dlog` | No | 3 | No | | ~104 |
| `ml-dsa-44` | FIPS 204 | `structured-lattice` | `module-lattice` | Yes | 2 | No | 4 | 2,420 |
| `ml-dsa-65` | FIPS 204 | `structured-lattice` | `module-lattice` | Yes | 3 | No | 5 | 3,309 |
| `ml-dsa-87` | FIPS 204 | `structured-lattice` | `module-lattice` | Yes | 5 | Yes | 7 | 4,627 |
| `slh-dsa-sha2-128s` | FIPS 205 | `hash-based` | `hash-function` | Yes | 1 | No | | 7,856 |
| `slh-dsa-sha2-128f` | FIPS 205 | `hash-based` | `hash-function` | Yes | 1 | No | | 17,088 |
| `slh-dsa-sha2-256s` | FIPS 205 | `hash-based` | `hash-function` | Yes | 5 | No | | 29,792 |
| `slh-dsa-shake-256f` | FIPS 205 | `hash-based` | `hash-function` | Yes | 5 | No | | 49,856 |

`SLH-DSA` "s" variants are smaller and much slower to sign; "f" variants are faster and larger.

## Key encapsulation and agreement

| ID | Standard | Family | Assumption class | PQ | NIST | CNSA 2.0 | Rank | Size |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: | ---: |
| `x25519` | RFC 7748 | `ecc-256` | `elliptic-curve-dlog` | No | 1 | No | | 32 |
| `ecdh-p384` | SP 800-56A | `ecc-384` | `elliptic-curve-dlog` | No | 3 | No | | 97 |
| `ml-kem-512` | FIPS 203 | `structured-lattice` | `module-lattice` | Yes | 1 | No | 2 | 768 |
| `ml-kem-768` | FIPS 203 | `structured-lattice` | `module-lattice` | Yes | 3 | No | 3 | 1,088 |
| `ml-kem-1024` | FIPS 203 | `structured-lattice` | `module-lattice` | Yes | 5 | Yes | 4 | 1,568 |

`ecdsa-p384` and `ecdh-p384` were CNSA 1.0 algorithms and serve as classical stopgaps.
`ml-dsa-44` and `ml-kem-512` are in the registry so policies can name and refuse them; no preset
accepts them for new artifacts.

## Symmetric and hash primitives

- **AEAD:** `aes-256-gcm` (256-bit key, 96-bit random nonce, 128-bit tag).
- **Digest and transcripts:** `sha3-256`.
- **KDF:** `hkdf-sha384`.

## Reserved

The families `rsa-3072` and the classes `integer-factoring`, `unstructured-lattice` (FrodoKEM) and
`code-based` (HQC, Classic McEliece) exist so policies can name them before any built-in algorithm
uses them.

## In code

```ts
import { ALGORITHM_REGISTRY, getAlgorithm, listAlgorithms } from 'counterpoise';

getAlgorithm('ml-kem-768').moduleRank;                  // 3
listAlgorithms({ kind: 'sig', quantumResistant: true });  // PQ signature specs
```

`npx counterpoise algorithms` prints the same table.
