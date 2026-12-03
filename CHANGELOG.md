# Changelog

All notable changes to `counterpoise` are documented in this file.

## [0.4.1] - 2026-12-03

### Changed
- Package `homepage` and README now point to the Starlight + TypeDoc documentation site (`https://gregmking.github.io/counterpoise/`).
- Tightened README prose, normalized line endings via `.gitattributes`, and trimmed duplicated benchmark tables in favor of `npx counterpoise bench` and the documentation site.

## [0.4.0] - 2026-12-03

### Breaking (CLI only)
- **`keygen` requires `--out`** and never prints private keys to stdout. The key file is created owner-only (`0600` on POSIX) and is not overwritten unless `--force` is given. The new `--public-out` writes a shareable public-key file.
- **`sign-batch` rejects unsafe item IDs**: absolute paths, drive letters, backslashes, and empty, `.` or `..` segments (for example a file target outside the working directory). Split-proof sidecars are also checked to stay inside `--out-dir/proofs`.

### Added
- **Sender-authenticated envelopes (I-15):** `sealAuthenticated()` / `openAuthenticated()` sign the plaintext together with a binding of every recipient grant (grant IDs, key IDs, `SHA3-256` public-key hashes), then seal it as an ordinary `cp.env.v1` envelope. Openers verify the sender against their own sender-key resolver and policy, and reject envelopes whose recipients differ from those the sender signed for, which detects surreptitious forwarding (SPEC §6.5). Also exports `buildAuthenticatedEnvelopeTranscript()`.
- **Policy documents (I-16):** `cp.policy.v1` JSON with a published JSON Schema (`schema/cp-policy-v1.schema.json`, exported as `counterpoise/schema/cp-policy-v1.schema.json`), `parsePolicyDocument()` (strict: unknown keys and values are errors), `policyToDocument()`, `CounterpoisePolicyDocumentError`, `POLICY_RULE_KEYS`, and `POLICY_DOCUMENT_VERSION`. Example: `examples/policies/release-signing.policy.json`.
- **CLI `--policy-file <policy.json>`** wherever `--policy <preset>` is accepted (exactly one is required), and **`policy-export <preset>`**.
- **Rank-aware rules (I-14):** `minModuleRank`, checked for every trusted module-lattice algorithm (`MODULE_RANK_TOO_LOW`), with `moduleRank` / `moduleDimensions` registry metadata. `nsa-dec2026-transition` sets `minModuleRank: 3` for new signatures and envelopes, and `multi-family-hedged` sets 5 for signing and 3 for encryption.
- **`ml-dsa-44` and `ml-kem-512`** in the registry so policies can name and refuse them. No preset accepts them for new artifacts.
- `ALGORITHM_FAMILIES` and `ASSUMPTION_CLASSES` constant arrays.
- **Node.js 24 support:** `engines` is now `>=24.7.0`, and CI runs Node 24 and 26 on Linux and Windows.
- `test/authenticated-envelope.test.ts` and `test/policy-document.test.ts` (19 tests; 73 total).

### Changed
- README and SPEC document sender authentication, rank floors, policy documents, and the CLI hardening. The threat model now lists surreptitious forwarding, policy-file typos, and CLI key leakage.
- The `cp.sig.v1`, `cp.proof.v1`, and `cp.env.v1` wire formats and conformance vectors are unchanged.

## [0.3.0] - 2026-12-03

### Breaking
- **Async signing and sealing.** `sign()`, `seal()`, `signBatch()`, `signDigestBundle()`, and `wrapDekForGrant()` now return Promises. `CryptoProvider.sign`, `verify`, `encapsulate`, and `decapsulate` may return Promises and are always awaited, so providers can call AWS KMS, GCP Cloud KMS, Azure Key Vault, Vault Transit, or PKCS#11 bridges. Synchronous providers such as `NodeCryptoProvider` keep working unchanged.
- **Revocation is non-overridable.** `KEY_REVOKED` and `KEY_NOT_YET_VALID` now block `sign`, `verify`, `seal`, and `open` even when `policy.mode === "audit"`. Previously audit mode allowed revoked keys, contradicting I-11.
- **`nsa-dec2026-transition` is stage-aware.** New `Ed25519`-only signatures and `X25519`-only envelopes are refused (a quantum-resistant algorithm is required; RFC 10024-style hybrids remain allowed). Existing `ecc-256`-only signatures are distrusted on verify. Existing `ecc-256` envelopes still open with a `reseal` recommendation. Re-sign legacy artifacts by reading them under `legacy-2025` from trusted storage.
- **`multi-family-hedged` signatures** now also require two quantum-resistant assumption classes, so `P-384 + ML-DSA-87` no longer qualifies.
- `evaluateArtifact()`, `needsUpgrade()`, and `counterpoise policy-check` judge existing artifacts with the `verification` / `decryption` rules.

### Added
- **Stage-specific rule sets:** optional `verification` and `decryption` on `CryptoPolicy` (defaulting to `signing` / `encryption`), merged by `createPolicy()`, plus the `rulesForStage()` helper.
- **Distrusted algorithms (I-12):** `distrustedFamilies` and `distrustedAssumptionClasses`. Distrusted signatures and KEM components are still checked cryptographically but contribute nothing toward policy rules (`DISTRUSTED_ALGORITHM` warning, `NO_TRUSTED_ALGORITHM` violation).
- **`hash-only-emergency` failover without re-signing:** on verify, module-lattice and ECDLP signatures are distrusted rather than rejected, so existing `ML-DSA + SLH-DSA` bundles and Merkle roots keep verifying on the `SLH-DSA` leg.
- **Quantum-resistant diversity (I-2):** the `minDistinctQuantumResistantClasses` rule, `getDistinctQuantumResistantClasses()`, `QUANTUM_BROKEN_ASSUMPTION_CLASSES`, and the `trustedAlgorithms` / `trustedAssumptionClasses` / `trustedQuantumResistantClasses` result fields.
- Reserved `unstructured-lattice` (FrodoKEM) and `code-based` (HQC, Classic McEliece) assumption classes.
- `test/policy-semantics.test.ts` (15 tests; 54 total), a truly async remote-KMS example, and updated advisory-drill and batch demos showing distrust-based failover.

### Changed
- Preset descriptions, README, and SPEC now describe `nsa-dec2026-transition` as an interpretation of the advisory, note that `cnsa-2.0` covers algorithm selection only (`cp.v1` uses `SHA3-256`), state that `P-384 + ML-KEM-1024` is one quantum-resistant class, and document that `cp.env.v1` is not sender-authenticated.
- The `cp.sig.v1`, `cp.proof.v1`, and `cp.env.v1` wire formats and conformance vectors are unchanged.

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
