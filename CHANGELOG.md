# Changelog

All notable changes to `counterpoise` are documented in this file.

## [0.2.1] - 2026-12-03

### Added
- **Key lifecycle enforcement (`I-11`):**
  - Optional `notBefore` and `notAfter` ISO-8601 validity windows on `PublicKeyRecord`, `PrivateKeyRecord`, and `Keyring.generate()`.
  - `revokedKeyIds`, injectable `now` clock, and `allowExpiredKeysForHistoricalVerify` on `CryptoPolicy`.
  - Revoked keys are unconditionally blocked across `sign`, `verify`, `verifyRoot`, `seal`, and `open`. Expired keys are blocked on `sign`, `verify`, and `seal`, while `open` emits a `KEY_EXPIRED` warning and flags `needsUpgrade: true` so archived ciphertexts can still be decrypted and `reseal()`ed.
- **KMS / HSM provider support:**
  - `CryptoProvider.sign()` and `CryptoProvider.decapsulate()` now receive `keyId` alongside `privateKeyDer`, enabling non-exportable KMS/HSM handles (`privateKeyDer: new Uint8Array(0)`).
  - Added `examples/custom-kms-provider.ts` (`npm run demo:kms`) and `test/lifecycle-keys.test.ts` (39 tests total).
- **Documentation & positioning:** Added "Prior art and when to use something else" to `README.md` and `SPEC.md`, explicit unaudited reference-implementation notice, KEM combiner rationale (NIST SP 800-56C / X-Wing / Chempat), and `resignRoot()` provenance caveat.

## [0.2.0] - 2026-12-03

### Added
- **Merkle-amortized multi-family batch signing (`mode: "merkle-inclusion"`):**
  - RFC 6962 binary-split `SHA3-256` Merkle tree (`buildMerkleTree`, `hashMerkleLeaf`, `hashMerkleNode`, `verifyMerkleProof`) with `0x00`/`0x01` domain separation, `itemId` leaf binding, deterministic lexicographic sorting, and zero node duplication.
  - High-level policy-gated batch APIs: `signBatch`, `verifyRoot`, `verifyInclusion`, and `verifyInclusionWithVerifiedRoot` (for O(log N) verification across large batches with a cached verified root).
  - Support for pre-hashed streaming `BatchItem` inputs (`{ itemId, payloadDigest }`).
  - Zero-proof-churn policy upgrades via `resignRoot()` — re-sign a single 32-byte Merkle root under a new policy without regenerating any `cp.proof.v1` inclusion proof.
- **CLI batch commands:** `counterpoise sign-batch` (with optional `--split-proofs` sidecars) and `counterpoise verify-batch` (single-file `--item` or full-directory verification).
- **Conformance vectors & verification:** `vectors/cp-v1-merkle-conformance.json`, 11 new Merkle & CLI tests (36 total), `examples/release-batch-signing.ts`, and `N = 1..1,000` batch amortization benchmarks.

### Compatibility
- 100% backward-compatible with `v0.1.0` `cp.sig.v1` (`mode: "direct"`) bundles, `cp.env.v1` envelopes, and `CryptoProvider` implementations.

## [0.1.0] - 2026-12-03

### Added
- Initial release: zero-dependency policy-driven, assumption-diverse signing (`cp.sig.v1`) and hybrid envelope encryption (`cp.env.v1`) on Node.js 26 native OpenSSL 3.5+ (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `P-384`, `Ed25519`, `X25519`, `AES-256-GCM`).
- Two-axis algorithm taxonomy (`family` vs `assumptionClass`), 5 built-in policy presets, `inspect`/`evaluateArtifact`/`needsUpgrade`/`rewrap`/`reseal`/`resign`, companion CLI, `SPEC.md`, and `vectors/cp-v1-conformance.json`.
