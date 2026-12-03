# Counterpoise Protocol & Policy Specification (`cp.v1`)

**Status:** Active Reference Implementation (`v0.2.1` — **unaudited**; see Section 2)  
**Target Runtime Reference:** Node.js ≥ 26.0.0 (OpenSSL ≥ 3.5 native `node:crypto`, zero runtime dependencies)  
**Portability:** Wire formats, canonical transcripts, KEM combiners, Merkle trees, policy schemas, and conformance vectors are language-agnostic.

---

## 1. Motivation & Design Philosophy

Most post-quantum cryptography (PQC) migration libraries assume a static, one-time swap from classical public-key algorithms (RSA, ECDSA, ECDH) to a single post-quantum suite (ML-KEM, ML-DSA).

The cryptographic events of late November and early December 2026 demonstrated why static algorithm selection is no longer sufficient:

1. **Accelerated classical pressure:** Coordinated NSA, CISA, and ONCD advisories (*"Immediate Actions to Push Toward Post-Quantum"*, December 2026) cited frontier-AI disclosures affecting deployed cryptography and prioritized rapid retirement of non-CNSA elliptic curves (notably 256-bit curves such as `P-256`, `X25519`, and `Ed25519`) ahead of CNSA 2.0 milestones.
2. **Eroding asymptotic margins on structured math:** Theoretical lattice cryptanalysis produced with frontier AI (Anthropic's November 30, 2026 module-lattice papers and formal Lean 4 proofs) posed zero practical threat at standardized NIST parameters, yet demonstrated that structured algebraic assumptions can lose asymptotic safety margin faster than multi-year software lifecycles can react.
3. **Orthogonal mathematical diversity ("math-to-muddle"):** Public-key schemes based on elliptic curves, factoring, and structured lattices expose rich algebraic structure, whereas hash-based signatures (`SLH-DSA`, FIPS 205) and symmetric ciphers (`AES-256`) rely on minimal algebraic assumptions.

**Counterpoise** formalizes an architectural layer *above* standardized cryptographic primitives:

* **Treat mathematical assumptions as revocable dependencies, not hardcoded constants.**
* **Distinguish algorithm families from underlying assumption classes** so policy rules cannot be satisfied by two parameter sets sharing the same mathematical foundation (e.g., `P-256` + `P-384` are distinct curve families, but share the `elliptic-curve-dlog` assumption class).
* **Decouple application code from cryptographic policy** so emergency advisories can be enforced via versioned policy updates, audit telemetry, and lazy on-read migration (`rewrap` / `reseal`).

---

## 2. Explicit Non-Goals & Cryptographic Honesty

Counterpoise **does not**:

* Implement custom cryptographic primitives, finite-field arithmetic, lattice math, or hash functions. All primitives are delegated to audited FIPS/IETF implementations (OpenSSL ≥ 3.5 via Node.js `node:crypto` in the reference package, or an external `CryptoProvider`).
* Replace TLS, SSH, or WebPKI transport protocols. Counterpoise targets **application-layer signing and envelope encryption** (tokens, webhooks, secrets, database records, configuration bundles, and release artifacts).
* Claim "AI-proof" or "unbreakable" cryptography. Its guarantee is strictly compositional: *if a policy requires $k$ independent assumption classes, an adversary must break all $k$ classes (or compromise all $k$ keys) to forge a signature or recover a combined key.*
* Substitute for an independent cryptographic audit. **`v0.2.x` is an unaudited reference implementation** intended for evaluation, prototyping, CI policy gates, and architectural reference; teams should require independent review before protecting high-value production secrets in a new wire format.

---

## 3. Algorithm Registry & Assumption Taxonomy

Every primitive supported by Counterpoise carries structured metadata separating **parameter family** (for granular deprecation, e.g., retiring 256-bit curves while allowing `P-384` as an interim stopgap) from **assumption class** (for true mathematical independence).

### 3.1 Assumption Classes (`AssumptionClass`)

| Class ID | Mathematical Foundation | Quantum-Resistant | Algebraic Surface |
| :--- | :--- | :---: | :--- |
| `elliptic-curve-dlog` | Elliptic Curve Discrete Logarithm Problem (ECDLP) | No | High algebraic |
| `integer-factoring` | Integer Factorization / RSA Problem | No | High algebraic |
| `module-lattice` | Module-LWE / Module-SIS over cyclotomic rings | Yes | Structured algebraic |
| `hash-function` | Collision / second-preimage resistance of SHA-2 / SHAKE | Yes | Minimal hash |

*(Future extension point: `code-based` for NIST HQC once OpenSSL/runtime support lands.)*

### 3.2 Supported Algorithms (`v0.1`)

#### Digital Signatures (`kind: "sig"`)

| Algorithm ID | Standard | Family | Assumption Class | PQ | NIST Cat | CNSA 2.0 | Approx. Sig Size |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | ---: |
| `ed25519` | RFC 8032 | `ecc-256` | `elliptic-curve-dlog` | No | 1 | No | 64 B |
| `ecdsa-p256` | FIPS 186-5 | `ecc-256` | `elliptic-curve-dlog` | No | 1 | No | ~72 B |
| `ecdsa-p384` | FIPS 186-5 | `ecc-384` | `elliptic-curve-dlog` | No | 3 | No *(CNSA 1.0 stopgap)* | ~104 B |
| `ml-dsa-65` | FIPS 204 | `structured-lattice` | `module-lattice` | Yes | 3 | No | 3,309 B |
| `ml-dsa-87` | FIPS 204 | `structured-lattice` | `module-lattice` | Yes | 5 | Yes | 4,627 B |
| `slh-dsa-sha2-128s` | FIPS 205 | `hash-based` | `hash-function` | Yes | 1 | No | 7,856 B |
| `slh-dsa-sha2-128f` | FIPS 205 | `hash-based` | `hash-function` | Yes | 1 | No | 17,088 B |
| `slh-dsa-sha2-256s` | FIPS 205 | `hash-based` | `hash-function` | Yes | 5 | No | 29,792 B |
| `slh-dsa-shake-256f` | FIPS 205 | `hash-based` | `hash-function` | Yes | 5 | No | 49,856 B |

#### Key Encapsulation & Agreement (`kind: "kem"`)

| Algorithm ID | Standard | Family | Assumption Class | PQ | NIST Cat | CNSA 2.0 | Approx. CT / EPK Size |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | ---: |
| `x25519` | RFC 7748 | `ecc-256` | `elliptic-curve-dlog` | No | 1 | No | 32 B |
| `ecdh-p384` | SP 800-56A | `ecc-384` | `elliptic-curve-dlog` | No | 3 | No *(CNSA 1.0 stopgap)* | 97 B |
| `ml-kem-768` | FIPS 203 | `structured-lattice` | `module-lattice` | Yes | 3 | No | 1,088 B |
| `ml-kem-1024` | FIPS 203 | `structured-lattice` | `module-lattice` | Yes | 5 | Yes | 1,568 B |

#### Symmetric & Hash Primitives
* **AEAD:** `aes-256-gcm` (256-bit key, 96-bit random nonce, 128-bit authentication tag).
* **Digest / Transcript Hash:** `sha3-256` (32-byte digest).
* **KDF:** `hkdf-sha384` (RFC 5869, 384-bit PRK / 256-bit derived KEK).

---

## 4. Canonical Binary Encoding (`LP`)

To guarantee cross-language determinism and eliminate JSON canonicalization bugs, **signatures and AAD bindings NEVER hash raw JSON text**. All authenticated transcripts use deterministic length-prefixed binary encoding:

* `U32BE(n)`: 4-byte unsigned big-endian integer (`0 <= n <= 2^32 - 1`).
* `LP(bytes)`: `U32BE(bytes.length) || bytes`.
* `LP_STR(str)`: `LP(UTF8(str))`.
* Binary fields serialized in JSON envelopes use **unpadded `base64url`** (RFC 4648 §5).

---

## 5. Multi-Family Signing Protocol (`cp.sig.v1`)

### 5.1 Wire Format

```json
{
  "v": "cp.sig.v1",
  "mode": "direct",
  "context": "webhook.v1",
  "policyId": "multi-family-hedged@2026-12",
  "createdAt": "2026-12-03T14:00:00.000Z",
  "payloadHashAlg": "sha3-256",
  "payloadDigest": "<base64url 32-byte digest>",
  "signatures": [
    {
      "keyId": "sign-lattice-2026",
      "alg": "ml-dsa-87",
      "sig": "<base64url signature bytes>"
    },
    {
      "keyId": "sign-hash-2026",
      "alg": "slh-dsa-sha2-128s",
      "sig": "<base64url signature bytes>"
    }
  ]
}
```

* **`mode`:** `"direct"` in `v0.1`. The value `"merkle-inclusion"` is reserved for `v0.2` (where `payloadDigest` binds a SHA-256 Merkle root and each artifact carries a compact inclusion proof, amortizing `SLH-DSA` cost across release bundles).
* **`signatures` ordering:** Signer entries MUST be sorted lexicographically by `(alg, keyId)` before transcript construction and serialization. Duplicate `(alg, keyId)` pairs MUST be rejected.

### 5.2 Canonical Signature Transcript (`T_sig`)

For each signer entry $i$ with `(keyId_i, alg_i)`:

```text
T_sig(i) =
    ASCII("counterpoise.sig.v1") || 0x00
 || LP_STR(mode)
 || LP_STR(context)
 || LP_STR(policyId)
 || LP_STR(createdAt)
 || LP_STR(payloadHashAlg)
 || LP(payloadDigest)
 || U32BE(signatures.length)
 || for each s in sorted(signatures):
        LP_STR(s.keyId) || LP_STR(s.alg) || LP_STR(registry[s.alg].family) || LP_STR(registry[s.alg].assumptionClass)
 || LP_STR(keyId_i)
 || LP_STR(alg_i)
```

### 5.3 Verification Rules

Verification takes `(payload, bundle, keyResolver, policy)` and MUST execute in this order:

1. **Structural validation:** Check `v === "cp.sig.v1"`, `mode === "direct"`, `payloadHashAlg === "sha3-256"`, non-empty `signatures`, strict sort order, no duplicate `(alg, keyId)`, all `alg` values known in registry.
2. **Context check:** If the caller specifies an `expectedContext`, verify exact match (`bundle.context === expectedContext`).
3. **Payload digest check:** Compute `SHA3-256(payload)` and compare in constant time against `bundle.payloadDigest`.
4. **Cryptographic verification:** For **every** entry in `bundle.signatures`:
   * Reconstruct `T_sig(i)` (including the full declared signer set).
   * Resolve the public key by `keyId` and assert the resolved key's algorithm matches `entry.alg`.
   * Verify `entry.sig` over `T_sig(i)`.
   * **Strict binding invariant:** Because `T_sig(i)` commits to the complete sorted `signatures` array, stripping *any* signature invalidates *every remaining* signature.
   * **Behavior on unknown/untrusted keys or revoked families:** Each entry records `{ valid, keyId, alg, family, assumptionClass }`. A signature whose cryptographic verification fails is **always invalid** and causes bundle verification to fail (no partial acceptance of forged entries).
5. **Policy evaluation:** Evaluate the set of verified signatures against the verifier's **local** `policy` (ignoring `bundle.policyId`, which is informational only). Verification succeeds if and only if all signatures are cryptographically valid **and** the verified set satisfies the local policy (or emits structured audit violations when `policy.mode === "audit"`).

---

## 6. Multi-Family Hybrid Envelope Encryption (`cp.env.v1`)

### 6.1 Wire Format

```json
{
  "v": "cp.env.v1",
  "context": "records.pii.v1",
  "policyId": "multi-family-hedged@2026-12",
  "createdAt": "2026-12-03T14:00:00.000Z",
  "aead": "aes-256-gcm",
  "kdf": "hkdf-sha384",
  "grants": [
    {
      "grantId": "primary-2026",
      "components": [
        {
          "keyId": "kem-p384-2026",
          "alg": "ecdh-p384",
          "enc": "<base64url ephemeral public key (SPKI DER)>"
        },
        {
          "keyId": "kem-mlkem1024-2026",
          "alg": "ml-kem-1024",
          "enc": "<base64url ML-KEM ciphertext>"
        }
      ],
      "wrapNonce": "<base64url 12-byte nonce>",
      "wrappedDek": "<base64url 32-byte encrypted DEK>",
      "wrapTag": "<base64url 16-byte GCM tag>"
    }
  ],
  "nonce": "<base64url 12-byte payload nonce>",
  "ciphertext": "<base64url encrypted payload>",
  "tag": "<base64url 16-byte payload GCM tag>"
}
```

* **`grants`:** Each grant represents a key-encapsulation group protecting the random 256-bit Data Encryption Key (`DEK`). A single grant combines $k \ge 1$ independent KEM components (e.g., `ecdh-p384` + `ml-kem-1024`). Multiple grants allow multi-recipient envelopes or staged key rotation.
* **`components` ordering:** Within each grant, `components` MUST be sorted lexicographically by `(alg, keyId)`. Duplicate `(alg, keyId)` within a grant MUST be rejected.

### 6.2 Multi-Family KEM Combiner (`KEK` Derivation)

Following NIST SP 800-56C and the ciphertext-binding principles of IETF LAMPS composite KEMs and X-Wing (`draft-connolly-cfrg-xwing-kem`), Counterpoise binds **all shared secrets, all ciphertexts/ephemeral keys, all recipient public keys, algorithm IDs, and context**:

1. For each component $i \in \{1 \dots k\}$ in sorted order:
   * If `ml-kem-*`: `(enc_i, ss_i) = Encapsulate(pk_i)`.
   * If `x25519` or `ecdh-p384`: generate fresh ephemeral key pair `(esk_i, epk_i)`, set `enc_i = SPKI_DER(epk_i)`, compute `ss_i = DiffieHellman(esk_i, pk_i)`.
   * `pk_bytes_i = SPKI_DER(pk_i)`.
2. Concatenate shared secrets in component order:
   ```text
   IKM = ss_1 || ss_2 || ... || ss_k
   ```
3. Compute domain-separated binding salt:
   ```text
   Salt = SHA3-256(
       ASCII("counterpoise.kem.v1") || 0x00
    || LP_STR(context)
    || LP_STR(grantId)
    || U32BE(k)
    || for each i in 1..k:
           LP_STR(alg_i) || LP_STR(keyId_i) || LP(pk_bytes_i) || LP(enc_i)
   )
   ```
4. Derive 32-byte `KEK`:
   ```text
   Info = ASCII("counterpoise.kek.v1") || 0x00 || LP_STR(aead) || LP_STR(context) || LP_STR(grantId)
   KEK  = HKDF-SHA-384(ikm = IKM, salt = Salt, info = Info, length = 32)
   ```
5. Wrap the 32-byte `DEK` with `AES-256-GCM(key = KEK, nonce = wrapNonce, plaintext = DEK, aad = Salt)`.

> **Combiner rationale & audit status:** This N-ary combiner generalizes the ciphertext- and public-key-binding structure of X-Wing (`draft-connolly-cfrg-xwing-kem`), Chempat, and IETF LAMPS Composite KEM (`draft-ietf-lamps-pq-composite-kem`) under NIST SP 800-56C HKDF extraction so a single policy engine can compose arbitrary sorted KEM pairs (for example `ecdh-p384 + ml-kem-1024` today and `ml-kem-1024 + hqc` in the future) rather than hardcoding `X25519 + ML-KEM-768`. It has **not** undergone an independent formal IND-CCA2 proof; if you only need a fixed `X25519 + ML-KEM-768` hybrid or standardized CMS/X.509 interoperability, prefer X-Wing, HPKE (`draft-ietf-hpke-pq`), or IETF LAMPS Composite directly.

### 6.3 Payload AEAD & Header Binding (`AAD_payload`)

The payload is encrypted with `AES-256-GCM(key = DEK, nonce = nonce, plaintext = payload, aad = AAD_payload)` where:

```text
AAD_payload =
    ASCII("counterpoise.env.v1") || 0x00
 || LP_STR(context)
 || LP_STR(aead)
 || LP_STR(kdf)
```

*(Note: `grants` and `policyId` are intentionally excluded from `AAD_payload` so authorized `rewrap` operations can add/replace grants without decrypting and re-encrypting large payloads. Each grant's own `wrappedDek` is cryptographically bound to its exact component list and context via `Salt` as the wrap AAD, preventing any component stripping or swapping inside a grant. When full forward security against a compromised or harvested old grant is required, callers MUST use `reseal`, which generates a fresh `DEK` and fresh `nonce`.)*

### 6.4 Critical Lifecycle Distinction: `rewrap` vs. `reseal`

| Operation | Generates Fresh DEK? | Re-Encrypts Payload? | When to Use |
| :--- | :---: | :---: | :--- |
| **`rewrap`** | No | No | Fast key rotation, adding recipients, or adding a PQ grant when prior ciphertext was **not** exposed to an untrusted network or compromised key. |
| **`reseal`** | **Yes** | **Yes** | **Required** when migrating away from a potentially harvested or weakened KEM (e.g., retiring `ecc-256` under Harvest-Now-Decrypt-Later), because re-wrapping the same `DEK` cannot protect plaintext if the old `DEK` was already captured. |

Counterpoise exposes **both** operations explicitly and defaults `needsUpgrade()` recommendations to `action: "reseal"` whenever an envelope's grant relies on a disallowed or deprecated classical KEM family.

---

## 7. Declarative Policy Engine (`cp.policy.v1`)

### 7.1 Policy Schema

```ts
interface PolicyRuleSet {
  minDistinctAssumptionClasses?: number;   // e.g., 2 -> requires orthogonal math foundations
  requireQuantumResistant?: boolean;       // at least one verified/used primitive must be PQ
  requireAllQuantumResistant?: boolean;    // every primitive must be PQ
  requireCnsa2?: boolean;                  // at least one primitive must be CNSA 2.0 approved
  minNistSecurityLevel?: 1 | 2 | 3 | 5;
  allowedFamilies?: AlgorithmFamily[];
  disallowedFamilies?: AlgorithmFamily[];  // hard failure in enforce mode
  deprecatedFamilies?: AlgorithmFamily[];  // passes verification, sets needsUpgrade = true + audit warning
  requiredAssumptionClasses?: AssumptionClass[];
  disallowedAssumptionClasses?: AssumptionClass[];
  maxArtifactBytes?: number;               // operational size budget (e.g. 8192 B for HTTP headers)
}

interface CryptoPolicy {
  id: string;                              // e.g. "nsa-dec2026-transition@2026-12"
  mode: "enforce" | "audit";
  signing?: PolicyRuleSet;
  encryption?: PolicyRuleSet;
}
```

### 7.2 Built-In Versioned Policy Presets (`v0.1`)

1. **`legacy-2025`** — Baseline permissive preset allowing `ecc-256` (`Ed25519`, `X25519`, `P-256`). Useful for demos, migration baselines, and comparative benchmarks.
2. **`nsa-dec2026-transition`** — Reflects December 2026 NSA/CISA/ONCD triage:
   * Marks `ecc-256` as **deprecated** (passes in transition while flagging `needsUpgrade: true` with `recommendedAction: "reseal" | "resign"` and firing deprecation telemetry).
   * Accepts `ecc-384` stopgaps and NIST PQC (`ML-KEM-768/1024`, `ML-DSA-65/87`, `SLH-DSA-*`).
3. **`cnsa-2.0`** — Strict CNSA 2.0 alignment:
   * `requireQuantumResistant: true`, `requireCnsa2: true`, `minNistSecurityLevel: 5`, `disallowedFamilies: ["ecc-256", "ecc-384"]`.
   * Signing: `ml-dsa-87` (plus optional `slh-dsa-*` hedge). Encryption: `ml-kem-1024` + `aes-256-gcm`.
4. **`multi-family-hedged`** — Synthesizes the full Nov 30 – Dec 3, 2026 dual-threat lesson:
   * `minDistinctAssumptionClasses: 2`, `requireQuantumResistant: true`, `disallowedFamilies: ["ecc-256"]`.
   * Signing requires ≥ 2 independent assumption classes (e.g., `ml-dsa-87` [`module-lattice`] + `slh-dsa-sha2-128s` [`hash-function`]).
   * Encryption requires ≥ 2 independent assumption classes (e.g., `ecdh-p384` [`elliptic-curve-dlog`] + `ml-kem-1024` [`module-lattice`]).
5. **`hash-only-emergency`** — Signing emergency preset (`requiredAssumptionClasses: ["hash-function"]`, `disallowedAssumptionClasses: ["elliptic-curve-dlog", "module-lattice"]`) demonstrating zero-code survivability if a future breakthrough ever invalidated structured lattices.

---

## 8. Threat Model

| Threat | Mitigation in Counterpoise `cp.v1` |
| :--- | :--- |
| **Signature stripping** (attacker deletes `SLH-DSA` entry from a dual-signed bundle) | Every signature signs the full sorted `declaredSigners` set in `T_sig`. Removing any entry invalidates all remaining signatures *and* fails policy evaluation. |
| **Algorithm substitution / cross-protocol replay** | Per-signer `(keyId, alg)` and application `context` are bound directly into `T_sig` and KEM `Salt`/`Info`. |
| **Policy downgrade via untrusted header** | `bundle.policyId` / `envelope.policyId` is strictly informational metadata; verifiers and openers always evaluate against the caller's **local** policy. |
| **KEM component stripping or substitution** | `KEK` binds every `(alg_i, keyId_i, pk_i, enc_i)` into `Salt`, and `Salt` is passed as AEAD `AAD` when wrapping `DEK`. Altering any component causes wrap authentication failure. |
| **Fake diversity (`P-256` + `P-384`)** | Diversity rules count distinct `assumptionClass` values, not distinct algorithm names or curve sizes. |
| **Silent HNDL exposure after `rewrap`** | Explicit API separation between `rewrap` (DEK preserved) and `reseal` (fresh DEK + re-encryption), with `needsUpgrade` explicitly recommending `reseal` for deprecated classical KEMs. |
| **Transport / header blowup (`431`)** | Optional `maxArtifactBytes` budget checks surface size violations during signing/verification and audit telemetry before production rollout. |

### Out-of-Scope Threats
* Compromise of the host OS, Node.js/OpenSSL runtime, or private key storage (KMS/HSM integration is supported via the `CryptoProvider` / key-resolver hooks, not enforced by the library).
* Side-channel attacks inside the underlying OpenSSL primitives (delegated to OpenSSL 3.5+ constant-time implementations).

---

## 9. Merkle-Amortized Batch Signing (`mode: "merkle-inclusion"`, `v0.2`)

To support high-volume software, firmware, and container signing without paying `SLH-DSA` latency (~590 ms) and wire size (17–49 KB) per file, `cp.sig.v1` defines `mode: "merkle-inclusion"` paired with compact `cp.proof.v1` inclusion proofs.

### 9.1 RFC 6962 Binary-Split `SHA3-256` Merkle Tree

Given a non-empty set of items with unique `itemId` strings and 32-byte `SHA3-256` payload digests:

1. **Canonical ordering:** Sort items lexicographically by `itemId` (strict UTF-16 code-unit order). Duplicate `itemId`s MUST be rejected.
2. **Domain-separated leaf hash (prevents second-preimage and file-swap attacks):**
   ```text
   H_leaf(itemId, payloadDigest) =
       SHA3-256(0x00 || ASCII("counterpoise.merkle.leaf.v1") || 0x00 || LP_STR(itemId) || LP(payloadDigest))
   ```
3. **Domain-separated internal node hash:**
   ```text
   H_node(left, right) = SHA3-256(0x01 || left || right)   // left and right strictly 32 bytes
   ```
4. **Binary split (no node duplication, prevents CVE-2012-2459):**
   * For $n = 1$: `MTH([d_0]) = H_leaf(d_0)`.
   * For $n \ge 2$: let $k$ be the largest power of two strictly less than $n$. Then `MTH(D[0..n]) = H_node(MTH(D[0..k]), MTH(D[k..n]))`.

### 9.2 `MerkleRootBundle` (`cp.sig.v1`, `mode: "merkle-inclusion"`)

```json
{
  "v": "cp.sig.v1",
  "mode": "merkle-inclusion",
  "context": "release.v2",
  "policyId": "multi-family-hedged@2026-12",
  "createdAt": "2026-12-03T15:00:00.000Z",
  "payloadHashAlg": "sha3-256",
  "payloadDigest": "<base64url 32-byte Merkle root>",
  "treeSize": 100,
  "signatures": [
    { "keyId": "sig-lattice-2026", "alg": "ml-dsa-87", "sig": "<base64url>" },
    { "keyId": "sig-hash-2026", "alg": "slh-dsa-sha2-128s", "sig": "<base64url>" }
  ]
}
```

* **Transcript extension:** When `mode === "merkle-inclusion"`, `U32BE(treeSize)` is appended immediately after `LP(payloadDigest)` in `T_sig(i)` (Section 5.2). For `mode === "direct"`, `T_sig(i)` is unchanged.

### 9.3 `MerkleInclusionProof` (`cp.proof.v1`)

```json
{
  "v": "cp.proof.v1",
  "itemId": "dist/app-linux-arm64.tar.gz",
  "leafIndex": 14,
  "treeSize": 100,
  "payloadHashAlg": "sha3-256",
  "payloadDigest": "<base64url 32-byte SHA3-256(file)>",
  "rootDigest": "<base64url 32-byte Merkle root>",
  "auditPath": ["<base64url 32-byte sibling>", "..."]
}
```

* **Deterministic path directions:** Bottom-up left/right sibling positions and the exact expected `auditPath.length` are derived deterministically from `(leafIndex, treeSize)` per RFC 6962 §2.1.3; proofs carry no untrusted direction bits.
* **Zero-proof-churn policy upgrades (`resignRoot`):** Because `cp.proof.v1` depends solely on `SHA3-256` hashes and `(leafIndex, treeSize, rootDigest)`, re-signing a `MerkleRootBundle` under a stricter or emergency policy upgrades all $N$ artifacts in one signing operation without modifying any inclusion proof.
  * **Provenance caveat:** `resignRoot()` strengthens *future* cryptographic resistance against post-quantum or later cryptanalytic breaks, but it trusts the `readPolicy` check on the incoming root. If a legacy signing key was *already* compromised before `resignRoot()` runs, re-signing the root does not cure forged roots—operators must re-hash or independently verify source artifacts whenever prior key compromise is suspected.

### 9.4 Additional Merkle Threat Mitigations

| Threat | Mitigation |
| :--- | :--- |
| **Second-preimage internal-node-as-leaf** | Leaf hashes start with `0x00 \|\| "counterpoise.merkle.leaf.v1" \|\| 0x00`; internal nodes start with `0x01`. |
| **Item swap within a release batch** | `itemId` is hashed into `H_leaf`; verifiers enforce `expectedItemId`. |
| **Duplicate-leaf / subtree truncation** | RFC 6962 binary split never duplicates leaves, and `treeSize` is bound inside `T_sig`. |
| **Mode confusion (`direct` vs `merkle-inclusion`)** | `mode` is bound into `T_sig`; `verify()` rejects `merkle-inclusion` bundles and `verifyRoot()` rejects `direct` bundles. |
| **Key revocation & expiry (`I-11`)** | `revokedKeyIds` hard-blocks `sign`, `verify`, `verifyRoot`, `seal`, and `open`. `notBefore`/`notAfter` hard-blocks `sign`, `verify`, and `seal`, while `open` emits a `KEY_EXPIRED` warning + `needsUpgrade` so archived ciphertexts can still be decrypted and `reseal()`ed. |

---

## 10. Prior Art & When to Use Something Else

Counterpoise is an exploration of **policy-driven assumption diversity** in application code, not a replacement for established internet standards. Use existing tools directly when they fit your constraints:

| Existing Standard / Tool | What It Solves Better | Where Counterpoise Differs |
| :--- | :--- | :--- |
| **Google Tink** | Mature, audited multi-language keysets, KMS integrations, and key rotation. | Tink models algorithm-specific key templates rather than two-axis `family` vs. `assumptionClass` diversity, `rewrap` vs. `reseal` HNDL recommendations, or RFC 6962 Merkle batching. |
| **JOSE / COSE (`RFC 9964`)** | Interoperable OIDC/JWT/JWS tokens across browsers, gateways, and existing libraries (`panva/jose`). | Standard JOSE signs with a single algorithm per JWS signature and has no native anti-stripping multi-assumption combiner or policy-driven assumption taxonomy. |
| **IETF LAMPS Composite (`RFC 10082`) & X-Wing** | Standardized PKIX/CMS composite certificates and a formally analyzed fixed `X25519 + ML-KEM-768` hybrid. | Fixed composite OIDs/pairs cannot dynamically enforce "any two independent assumption classes, excluding `ecc-256`" or swap policies via config. |
| **age** | Minimal, widely audited file encryption with a clean UX and emerging PQ plugins. | `age` targets file encryption rather than programmable policy evaluation, multi-family signing, or database/record `rewrap` vs. `reseal` lifecycles. |
| **Sigstore / Cosign & Cloudflare MTCs** | Full transparency-log infrastructure and WebPKI Merkle Tree Certificates at internet scale. | Counterpoise brings the MTC Merkle-amortization pattern down to a standalone, zero-infrastructure library and CLI for offline release/firmware batches. |


