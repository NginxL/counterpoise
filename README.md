# counterpoise

[![CI](https://github.com/gregmking/counterpoise/actions/workflows/ci.yml/badge.svg)](https://github.com/gregmking/counterpoise/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/counterpoise)](https://www.npmjs.com/package/counterpoise)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Decouples application-layer signing and encryption from hardcoded cryptographic algorithms,
enforcing assumption diversity, Merkle-amortized batch signing, and live advisory transitions
through declarative local policies.**

Instead of scattering `"Ed25519"` or `"ML-DSA-87"` across a codebase, applications sign and seal
against a policy that names *what mathematical properties must hold*—such as requiring two
independent assumption classes, deprecating 256-bit elliptic curves with audit telemetry, enforcing
CNSA 2.0, or failing over to stateless hash-based signatures. Every primitive runs inside Node.js's
native `node:crypto` (Node 24.7+ or 26, OpenSSL 3.5+ FIPS 203/204/205), with zero runtime
dependencies and zero custom cryptography.

- **[Documentation](https://gregmking.github.io/counterpoise/):** quick start, concepts, guides
  (release signing, policy files in CI, advisory response, record migration, authenticated
  messages, KMS providers), CLI and policy reference, and the generated API reference.
- **[Project page](https://gregmking.com/projects/counterpoise):** overview, design trade-offs, and
  benchmark figures.
- **[Essay](https://gregmking.com/writing/cryptographic-assumptions-are-dependencies):** why
  one-time post-quantum swaps aren't enough after the December 2026 advisories, and how policy-gated
  assumption diversity handles live migrations.

In engineering, a *counterpoise* is a balancing mass or reference ground plane that keeps a
structure stable when external loads shift. Here, the application code stays still while the
cryptographic ground shifts underneath it.

## The problem it solves

Most post-quantum migration libraries assume a static, one-time swap: replace RSA or ECC with
`ML-KEM` and `ML-DSA`, or hardcode a fixed hybrid pair like `X25519 + ML-KEM-768`.

The events of late November and early December 2026 showed why static algorithm selection is a
liability:

| Event (Nov–Dec 2026) | What shifted | Why hardcoded algorithms fail |
| :--- | :--- | :--- |
| **NSA advisory + ONCD/NSA/CISA joint statement** (Dec 1–2) | Citing private frontier-AI disclosures, NSA told national security system owners to move to PQC immediately and to inventory algorithms outside CNSA 1.0/2.0. Among elliptic curves only `P-384`/`P-521` are approved, which leaves out `P-256`, `X25519`, and `Ed25519`. The joint statement says there is no "immediate and widespread threat"; cryptographers read the list as a possible classical weakness in 256-bit curves. | Rotating off a deprecated curve family requires code edits, wire-format changes, and risky big-bang data migrations. |
| **Anthropic lattice papers** (Nov 30) | AI-assisted theoretical quantum attacks targeted structured module lattices (`ML-KEM` / `ML-DSA`). Zero practical impact today, yet asymptotic margins moved faster than software lifecycles. | Betting exclusively on one algebraic family leaves no clean path to hedge with hash-based signatures (`SLH-DSA`) or fail over if confidence erodes further. |
| **Fake diversity in ad-hoc hybrids** | Pairing `P-256 + P-384` looks like two algorithms, yet both reduce to the same elliptic-curve discrete logarithm problem. | Algorithm-name allowlists cannot express mathematical independence. |

Counterpoise separates **parameter family** (`ecc-256` vs. `ecc-384`, so a policy can deprecate
256-bit curves while keeping `P-384` as an interim stopgap) from **assumption class**
(`elliptic-curve-dlog`, `module-lattice`, `hash-function`), so diversity rules count truly
independent mathematical foundations.

## What it looks like

```bash
npm install counterpoise
# Or run the local OpenSSL 3.5+ benchmark directly:
npx counterpoise bench
```

### Dual-family signing & Merkle-amortized release batches

Sign a single manifest—or amortize one `ML-DSA-87 + SLH-DSA` root signature across hundreds of
release artifacts with compact ~560–700 B inclusion proofs (`mode: "merkle-inclusion"`):

```ts
import { Keyring, POLICY_PRESETS, resignRoot, signBatch, verifyInclusion, verifyRoot } from 'counterpoise';

const ring = new Keyring();
const latticeKey = ring.generate('ml-dsa-87', 'sig-lattice-2026');
const hashKey = ring.generate('slh-dsa-sha2-128s', 'sig-hash-2026');
const policy = POLICY_PRESETS['multi-family-hedged'];

// Pay ML-DSA-87 + SLH-DSA signing cost ONCE for the entire batch:
const batch = await signBatch(
  [
    { itemId: 'dist/app-linux-arm64.tar.gz', payload: linuxTarball },
    { itemId: 'dist/app-darwin-arm64.tar.gz', payload: macTarball },
  ],
  { signers: [latticeKey.privateKey, hashKey.privateKey], policy, context: 'release.v2' },
);

// Verify any single artifact with its ~400–700 B cp.proof.v1 inclusion proof:
const res = await verifyInclusion(
  linuxTarball,
  batch.proofs['dist/app-linux-arm64.tar.gz']!,
  batch.rootBundle,
  {
    resolveKey: ring,
    policy,
    expectedContext: 'release.v2',
    expectedItemId: 'dist/app-linux-arm64.tar.gz',
  },
);
// res.ok === true, res.inclusionValid === true

// Lattices fall on a Tuesday? Verifiers flip to hash-only-emergency, which DISTRUSTS ML-DSA
// rather than rejecting it: this hedged root keeps verifying on its SLH-DSA leg right away.
const stillValid = await verifyRoot(batch.rootBundle, {
  resolveKey: ring,
  policy: POLICY_PRESETS['hash-only-emergency'],
  expectedContext: 'release.v2',
});
// stillValid.ok === true, stillValid.policy.trustedAlgorithms === ['slh-dsa-sha2-128s']

// Publishers then re-sign ONE root at their own pace; all existing proofs stay valid:
const emergencyRoot = await resignRoot(batch.rootBundle, {
  resolveKey: ring,
  readPolicy: policy,
  targetPolicy: POLICY_PRESETS['hash-only-emergency'],
  newSigners: [hashKey.privateKey],
  expectedContext: 'release.v2',
});
```

### Live advisory transition & lazy on-read `reseal`

When an advisory flags `ecc-256`, flip the policy configuration without rewriting application
code. Policies apply different rules to *creating* and *accepting* artifacts. Under
`nsa-dec2026-transition`, new `X25519`-only envelopes and `Ed25519`-only signatures are refused,
while `X25519 + ML-KEM-768` hybrids are still allowed. Existing envelopes still open, emit
deprecation telemetry, and trigger lazy on-read migration with an explicit `reseal` (fresh DEK and
nonce, so the stored copy no longer depends on the classical KEM). Existing `Ed25519`-only
signatures are *distrusted* on verify, because a forged one would look identical and `createdAt`
cannot prove its age:

```ts
import { POLICY_PRESETS, createPolicy, open, reseal } from 'counterpoise';

const transition = createPolicy({
  extends: 'nsa-dec2026-transition',
  onAuditEvent: (evt) => {
    if (evt.warnings.length > 0) console.warn(evt);
  },
});

const opened = await open(storedEnvelope, {
  resolveKey: ring,
  policy: transition,
  expectedContext: 'records.pii.v1',
});

if (opened.policy.needsUpgrade && opened.policy.recommendedAction === 'reseal') {
  const upgraded = await reseal(storedEnvelope, {
    resolveKey: ring,
    readPolicy: transition,
    targetPolicy: POLICY_PRESETS['multi-family-hedged'],
    newRecipients: [p384.publicKey, mlKem1024.publicKey],
    expectedContext: 'records.pii.v1',
  });
  // Persist `upgraded` back to storage
}
```

Two runnable walkthroughs ship in [`examples/`](examples/): `npm run demo` runs the four-phase
advisory drill (`legacy-2025` -> `nsa-dec2026-transition` -> `multi-family-hedged` ->
`hash-only-emergency`), and `npm run demo:batch` signs and fails over a 100-artifact release batch.

## How it works

```mermaid
flowchart LR
  A[Application payload<br/>or N-item batch] --> B[Canonical LP bytes<br/>or RFC 6962 Merkle root]
  B --> C[Node native OpenSSL 3.5+<br/>ML-KEM, ML-DSA, SLH-DSA, P-384]
  C --> D[Wire artifacts<br/>cp.sig.v1 / cp.proof.v1 / cp.env.v1]
  D --> E[Local Policy Engine<br/>family + assumptionClass rules]
  E -->|enforce / audit| F[Verified data +<br/>needsUpgrade / telemetry]
```

1. **Registry.** Every supported primitive carries metadata naming its `family` (`ecc-256`,
   `ecc-384`, `structured-lattice`, `hash-based`), `assumptionClass` (`elliptic-curve-dlog`,
   `module-lattice`, `hash-function`), quantum resistance, NIST category, and CNSA 2.0 status.
2. **Canonical binary binding.** Wire artifacts serialize as inspectable JSON with unpadded
   base64url binary fields, but signatures and AEAD AADs never hash raw JSON text. They hash
   deterministic length-prefixed binary encodings (`U32BE(len) || bytes`).
3. **Anti-stripping multi-signatures (`cp.sig.v1`).** Every signer signs the same canonical
   transcript committing to the **entire sorted signer set** plus per-signer `(keyId, alg)` and
   application `context`. Stripping one signature invalidates every remaining signature.
4. **RFC 6962 Merkle batching (`mode: "merkle-inclusion"`).** Batch items are sorted by `itemId`,
   hashed with domain-separated `SHA3-256` leaf (`0x00`) and node (`0x01`) prefixes (binding
   `itemId` and `treeSize` into the signed root), and verified with compact `cp.proof.v1` proofs.
5. **Ciphertext-bound KEM combiner (`cp.env.v1`).** Payload encryption uses `AES-256-GCM` with a
   random 256-bit `DEK`. Each grant derives its `KEK` via `HKDF-SHA-384` over concatenated shared
   secrets with `Salt = SHA3-256(context || grantId || all (alg, keyId, pk, enc))`, and passes
   `Salt` as the wrap AEAD's `AAD`.
6. **Local policy & lazy lifecycle.** Verifiers and openers ignore the untrusted `policyId` in the
   header and evaluate verified algorithms against the caller's local `CryptoPolicy`, returning
   structured violations, deprecation warnings, size-budget alerts, and `needsUpgrade` guidance
   (`resign`, `resignRoot`, `rewrap`, or `reseal`).

## What it guarantees, and how that is checked

| Invariant | Meaning |
| :--- | :--- |
| I-1 No signature stripping | Deleting any signature entry from a multi-family bundle invalidates all remaining signatures, even under a permissive verifier policy |
| I-2 No fake diversity | Two algorithms sharing an `AssumptionClass` (e.g. `P-256 + P-384`) never satisfy `minDistinctAssumptionClasses >= 2`, and classical classes never satisfy `minDistinctQuantumResistantClasses` (`P-384 + ML-KEM-1024` counts as one quantum-resistant class) |
| I-3 Local policy always wins | Spoofing `policyId` in a wire header cannot bypass the verifier's or opener's local policy |
| I-4 KEM component binding | Stripping a KEM component, flipping 1 bit in ML-KEM ciphertext, or swapping `context` fails wrap/payload authentication |
| I-5 No plaintext leak on rejection | `open()` enforces policy before returning plaintext; rejected grants throw `CounterpoisePolicyError` |
| I-6 Explicit HNDL migration boundary | `rewrap()` preserves `DEK` and payload ciphertext for fast rotation; `reseal()` generates a fresh `DEK` and nonce and is recommended whenever retiring classical-only KEMs |
| I-7 Merkle second-preimage resistance | `0x00` domain-separated leaf hashes and `0x01` internal node hashes prevent internal-node-as-leaf confusion |
| I-8 No item swapping in batches | `itemId` is hashed directly into each leaf; presenting file A's bytes + proof under file B's `expectedItemId` fails |
| I-9 No unbalanced-tree forgery | RFC 6962 binary splitting never duplicates odd leaves (CVE-2012-2459) and binds `treeSize` into `T_sig` |
| I-10 Zero-proof-churn policy upgrade | `resignRoot()` upgrades an entire batch's signing policy with one signature while every original `cp.proof.v1` remains valid |
| I-11 Key revocation & validity windows | `revokedKeyIds` and not-yet-valid keys hard-block all operations, even in `audit` mode; expired keys are rejected on `sign`/`verify`/`seal`, while `open()` warns and flags `needsUpgrade` so archives can still be `reseal()`ed |
| I-12 Distrusted classes never satisfy policy | A distrusted family or assumption class is still verified (stripping protection holds) but never counts toward diversity, quantum-resistance, CNSA, NIST-level, or required-class rules; a bundle with nothing trusted fails with `NO_TRUSTED_ALGORITHM` |
| I-13 Creation is stricter than acceptance | Stage-specific `signing` / `verification` / `encryption` / `decryption` rules let a policy refuse new classical-only artifacts, distrust existing classical-only signatures, and still open existing classical envelopes for `reseal()` |
| I-14 Rank floors per lattice algorithm | `minModuleRank` checks every trusted module-lattice algorithm (ML-KEM `k` = 2/3/4, ML-DSA `min(k,l)` = 4/5/7), so a strong partner cannot carry a low-rank one: `ML-KEM-512` is refused for new envelopes under `nsa-dec2026-transition`, and `ML-DSA-44` for hedged signatures |
| I-15 Sender authentication without forwarding | `openAuthenticated()` accepts a `sealAuthenticated()` envelope only if the sender's `cp.sig.v1` signature verifies under local policy **and** the envelope's grants are exactly the recipients the sender signed for, with the opener's own public-key hashes matching; a recipient who re-seals the signed message to a third party is detected |
| I-16 Policy files cannot silently weaken | `cp.policy.v1` documents reject unknown keys, unknown families and classes, duplicates, and malformed values, so a typo such as `requireQuantumResistent` fails loudly instead of being ignored |

Every invariant has unit and adversarial tests in [`test/`](test/) (73 tests across 18 suites), plus
language-agnostic conformance fixtures in
[`vectors/cp-v1-conformance.json`](vectors/cp-v1-conformance.json) and
[`vectors/cp-v1-merkle-conformance.json`](vectors/cp-v1-merkle-conformance.json).

These checks show the properties held on the inputs and attacks tested. They are evidence, not a
formal security proof, and underlying primitive security is delegated to OpenSSL 3.5+.
[`SPEC.md`](SPEC.md) documents the complete wire format, combiner equations, Merkle construction,
and threat model.

## Prior art and when to use something else

Counterpoise explores a specific layer—policy-driven assumption diversity and lifecycle agility in
application code—and is **not** a drop-in replacement for audited, standardized protocols:

- **Need an audited multi-language encryption SDK today?** Use **Google Tink** (mature KMS/HSM
  integrations and keyset rotation). Counterpoise adds two-axis `family` vs. `assumptionClass`
  policies, `rewrap` vs. `reseal` HNDL recommendations, and Merkle batching on top of Node's
  native FIPS primitives.
- **Need interoperable OIDC / JWT / JWS tokens across browsers and gateways?** Use **JOSE/COSE
  (`RFC 9964`, `panva/jose`)**. Counterpoise's `cp.sig.v1` targets multi-assumption anti-stripping
  bundles rather than single-algorithm JWTs.
- **Need standardized X.509/CMS hybrids or a formally analyzed fixed pair?** Use **IETF LAMPS
  Composite (`RFC 10082`)**, **X-Wing**, or **HPKE (`draft-ietf-hpke-pq`)**. Counterpoise uses an
  N-ary HKDF-SHA-384 combiner inspired by SP 800-56C / X-Wing / Chempat so policies can compose
  arbitrary KEM pairs (such as `P-384 + ML-KEM-1024`) without hardcoding `X25519`.
- **Need simple CLI file encryption or full transparency-log PKI?** Use **age** for files, or
  **Sigstore / Cloudflare MTCs** for hosted transparency infrastructure. Counterpoise brings the
  MTC Merkle-amortization pattern down to a standalone, zero-infrastructure library and CLI.

## Performance

From [`bench/index.ts`](bench/index.ts) (Node.js `v26.13.1`, OpenSSL `3.5.9`, `win32/arm64`, 4 KiB
payload). They show the shape of each trade-off, not a capacity figure:

- **`ML-KEM-1024` is faster than `X25519` and `P-384`:** `0.12 ms` seal / `0.16 ms` open. Hedging
  `ECDH P-384 + ML-KEM-1024` costs `1.23 ms` seal, `0.72 ms` open, and `+2.7 KB` of wire overhead.
- **`ML-DSA-87` matches `ECDSA P-384` in latency:** `0.64 ms` sign / `0.21 ms` verify (`6.4 KB`).
- **Merkle batching amortizes `SLH-DSA` by ~1,000×:** Signing 1,000 release artifacts with
  `ML-DSA-87 + SLH-DSA-128s` drops from an estimated **~593 s / 17.0 MB** (direct) to **612 ms /
  742 KB total** (`702 B` per proof), and verifying all 1,000 files takes **53.7 ms** total.

<details>
<summary>Full measured benchmark tables (4 KiB payload)</summary>

#### Merkle batch amortization (`ML-DSA-87 + SLH-DSA-128s`, 4 KiB per artifact)

| Batch Size | Merkle Sign (total) | Direct Est. Sign | Merkle Verify All | Total Merkle Size | Direct Size | Sample Proof |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 588.8 ms | 593 ms | 1.13 ms | 17,275 B | 16,979 B | 240 B |
| 10 | 585.7 ms | 5,931 ms | 1.67 ms | 21,290 B | 169,790 B | 424 B |
| 100 | 585.6 ms | 59,306 ms | 6.84 ms | 75,053 B | 1,697,900 B | 563 B |
| 1,000 | 611.7 ms | 593,061 ms | 53.74 ms | 742,170 B | 16,979,000 B | 702 B |

#### Direct signing (`cp.sig.v1`, 4 KiB payload)

| Profile | Assumption Classes | Sign (median) | Verify (median) | Wire Size |
| :--- | :--- | ---: | ---: | ---: |
| `Ed25519` (`ecc-256`) | 1 (`elliptic-curve-dlog`) | 0.09 ms | 0.09 ms | 363 B |
| `ECDSA P-256` (`ecc-256`) | 1 (`elliptic-curve-dlog`) | 0.31 ms | 0.25 ms | 372 B |
| `ECDSA P-384` (CNSA 1.0) | 1 (`elliptic-curve-dlog`) | 0.63 ms | 0.47 ms | 415 B |
| `ML-DSA-65` (FIPS 204 L3) | 1 (`module-lattice`) | 0.61 ms | 0.15 ms | 4,691 B |
| `ML-DSA-87` (CNSA 2.0 L5) | 1 (`module-lattice`) | 0.64 ms | 0.21 ms | 6,449 B |
| `P-384 + ML-DSA-87` | 2 (`ECDLP + Lattice`) | 1.33 ms | 0.70 ms | 6,632 B |
| `ML-DSA-87 + SLH-DSA-128f` (hedged fast) | 2 (`Lattice + Hash`) | 28.98 ms | 1.93 ms | 29,288 B |
| `ML-DSA-87 + SLH-DSA-128s` (hedged small) | 2 (`Lattice + Hash`) | 593.06 ms | 1.10 ms | 16,979 B |
| `ML-DSA-87 + SLH-DSA-256s` (L5 hedged) | 2 (`Lattice + Hash`) | 898.51 ms | 1.88 ms | 46,227 B |

#### Envelope encryption (`cp.env.v1`, 4 KiB plaintext)

| Profile | Assumption Classes | Seal (median) | Open (median) | Wire Overhead |
| :--- | :--- | ---: | ---: | ---: |
| `X25519` (`ecc-256`) | 1 (`elliptic-curve-dlog`) | 0.17 ms | 0.15 ms | +501 B |
| `ECDH P-384` (CNSA 1.0) | 1 (`elliptic-curve-dlog`) | 1.20 ms | 0.67 ms | +603 B |
| `ML-KEM-768` (FIPS 203 L3) | 1 (`module-lattice`) | 0.11 ms | 0.13 ms | +1,899 B |
| `ML-KEM-1024` (CNSA 2.0 L5) | 1 (`module-lattice`) | 0.12 ms | 0.16 ms | +2,541 B |
| `X25519 + ML-KEM-768` (hybrid L3) | 2 (`ECDLP + Lattice`) | 0.19 ms | 0.20 ms | +2,001 B |
| `ECDH P-384 + ML-KEM-1024` (hedged L5) | 2 (`ECDLP + Lattice`) | 1.23 ms | 0.72 ms | +2,745 B |

</details>

## Built-in policies and CLI

Five versioned presets ship out of the box and can be extended via `createPolicy(...)`:

| Preset | Purpose |
| :--- | :--- |
| `legacy-2025` | Pre-2026 baseline permitting `ecc-256` for migration tests and benchmarks |
| `nsa-dec2026-transition` | One interpretation of the Dec 2026 NSA advisory: new artifacts must include a PQ algorithm (RFC 10024-style `X25519 + ML-KEM-768` hybrids allowed); `ecc-256`-only signatures distrusted on verify; `ecc-256` envelopes still open and are flagged for `reseal` |
| `cnsa-2.0` | CNSA 2.0 *algorithm* alignment (`ML-KEM-1024`, `ML-DSA-87`, Level 5, no classical curves). `cp.v1` transcripts use `SHA3-256`, so artifacts are not CNSA 2.0-conformant end to end |
| `multi-family-hedged` | Signatures need `>= 2` quantum-resistant assumption classes (`ML-DSA + SLH-DSA`); envelopes need `>= 2` classes + PQ (`P-384 + ML-KEM-1024`, which hedges a classical ML-KEM break only); disallows `ecc-256` |
| `hash-only-emergency` | Lattice-break response: new signatures `SLH-DSA` only; on verify, lattice and ECDLP signatures are distrusted, so hedged bundles keep verifying on their `SLH-DSA` leg |

Each preset can set separate `signing` / `verification` and `encryption` / `decryption` rules, and
`createPolicy({ extends, verification: {...} })` overrides any of them, for example to opt back
into warn-only legacy verification during a rollout.

Security teams can also keep policies as versioned JSON files (`cp.policy.v1`, with a published
[JSON Schema](schema/cp-policy-v1.schema.json)) and load them with `--policy-file` in CI or
`parsePolicyDocument()` at runtime. See
[`examples/policies/release-signing.policy.json`](examples/policies/release-signing.policy.json):

```json
{
  "$schema": "https://github.com/gregmking/counterpoise/blob/main/schema/cp-policy-v1.schema.json",
  "v": "cp.policy.v1",
  "id": "example-release-signing@2026-12",
  "extends": "multi-family-hedged",
  "signing": { "minNistSecurityLevel": 5, "minModuleRank": 7, "maxArtifactBytes": 65536 },
  "revokedKeyIds": ["release-2025-compromised"]
}
```

The companion CLI inspects artifacts, batch-signs release directories, and acts as a CI policy gate:

```bash
counterpoise algorithms
counterpoise policies
counterpoise policy-export multi-family-hedged --out team.policy.json
counterpoise keygen --alg ml-dsa-87 --id release-2026 --out keys.json --public-out keys.pub.json
counterpoise inspect artifact.json
counterpoise policy-check artifact.json --policy-file team.policy.json
counterpoise verify payload.txt bundle.json --keys keys.pub.json --policy multi-family-hedged --context release.v1
counterpoise sign-batch ./dist --keys keys.json --policy multi-family-hedged --out-dir ./signed --context release.v2 --split-proofs
counterpoise verify-batch ./dist --root ./signed/root.cp.sig.json --proofs ./signed/proofs.cp.json --keys keys.pub.json --policy multi-family-hedged --context release.v2
counterpoise bench
```

Every command that takes `--policy <preset>` also takes `--policy-file <policy.json>` (exactly one).
`keygen` never prints private keys: it writes them to `--out` with owner-only permissions (`0600`
on POSIX; on Windows the file inherits the folder's ACL) and refuses to overwrite an existing file
without `--force`. `sign-batch` rejects item IDs that are absolute or contain `..`, empty segments,
or backslashes, so split-proof sidecars always stay inside `--out-dir/proofs`.

## Status

`0.4.0` is an **unaudited reference implementation** (ESM-only, zero runtime dependencies). It is
built for evaluation, prototyping, CI policy checks, and architectural reference; seek independent
cryptographic review before relying on a new wire format (`cp.sig.v1` / `cp.env.v1`) for high-value
production secrets.

Known costs and boundaries:

- **Requires Node.js 24.7+ (CI-tested on Node 24 LTS and 26).** Native `ML-KEM`, `ML-DSA`, and
  `SLH-DSA` in `node:crypto` depend on the bundled OpenSSL 3.5+. Older runtimes or browsers require
  supplying a custom `CryptoProvider`.
- **Key custody belongs in a KMS/HSM.** `Keyring` is a convenience helper for tests, demos, and
  CLIs. Production keys should stay inside AWS KMS, GCP Cloud KMS, Vault, or an HSM via a custom
  `CryptoProvider`. Provider `sign`, `verify`, `encapsulate`, and `decapsulate` may be async (the
  library awaits them), and `sign()` / `decapsulate()` receive `keyId`, so raw private keys never
  need to be exported (see [`examples/custom-kms-provider.ts`](examples/custom-kms-provider.ts),
  which signs and decapsulates over a simulated network boundary).
- **`seal()` envelopes are not sender-authenticated; `sealAuthenticated()` envelopes are.** Like
  HPKE base mode, anyone with the recipients' public keys can create a plain `cp.env.v1` envelope,
  and its `createdAt` / `policyId` are unauthenticated. Use `sealAuthenticated()` /
  `openAuthenticated()` (sign-then-encrypt with recipient binding, SPEC §6.5) when the recipient
  must know who sent it. The sender's identity is visible only to recipients, and the signature is
  transferable proof to them (no deniability). `rewrap()` / `reseal()` by anyone other than the
  sender change the recipient set, so the result no longer authenticates.
- **Single-artifact `SLH-DSA` cost.** When payloads cannot be batched (e.g., an individual HTTP
  request or cookie), `ML-DSA-87 + SLH-DSA` still adds 17–29 KB per signature; use `signBatch`
  whenever signing releases, container layers, or manifests of multiple files.
- **`resignRoot()` provenance boundary.** Upgrading a Merkle root under a stricter policy hardens
  it against future attacks with zero proof churn, but cannot cure an already-compromised legacy
  key unless source artifacts are independently verified or re-hashed.
- **One post-quantum KEM class today.** Every registered PQ KEM is `module-lattice`, so envelope
  diversity against a *quantum* adversary is one class (`P-384 + ML-KEM-1024` hedges a classical
  ML-KEM break only). `hash-only-emergency` removes lattice assumptions for *signing*, while
  encryption falls back to `ML-KEM-1024`. The `unstructured-lattice` (FrodoKEM) and `code-based`
  (HQC) classes are reserved for when runtime support lands.
- **Application-layer scope.** Counterpoise secures envelopes, tokens, webhooks, and artifacts, not
  TLS or SSH transport handshakes.

Next: a second post-quantum KEM class (`HQC` or FrodoKEM) once available in the runtime, and
ready-to-use Cloud KMS `CryptoProvider` packages.

## Documentation

- **Documentation site:** [gregmking.github.io/counterpoise](https://gregmking.github.io/counterpoise/),
  built from [`website/`](website/) with Starlight and TypeDoc.
- **Specification & threat model:** [`SPEC.md`](SPEC.md) (wire formats, canonical `LP` encoding,
  KEM combiner equations, RFC 6962 Merkle batching, `rewrap` vs. `reseal`, prior art, and threat
  model).
- **Conformance vectors:** [`vectors/cp-v1-conformance.json`](vectors/cp-v1-conformance.json) and
  [`vectors/cp-v1-merkle-conformance.json`](vectors/cp-v1-merkle-conformance.json).
- **Walkthroughs:** [`examples/tuesday-advisory-drill.ts`](examples/tuesday-advisory-drill.ts),
  [`examples/release-batch-signing.ts`](examples/release-batch-signing.ts), and
  [`examples/custom-kms-provider.ts`](examples/custom-kms-provider.ts).
- **Changelog & Security:** [`CHANGELOG.md`](CHANGELOG.md) and [`SECURITY.md`](SECURITY.md).

## Development

```bash
npm install
npm run build
npm run typecheck
npm test            # 73 unit, adversarial, key-lifecycle, conformance-vector, and CLI tests
npm run demo        # 4-phase Tuesday Advisory Drill
npm run demo:batch  # 100-artifact Merkle batch signing + resignRoot failover
npm run demo:kms    # non-exportable KMS/HSM CryptoProvider boundary demo
npm run bench       # reproduces the latency, batch amortization, and wire-overhead tables above
```

Requires Node.js 24.7+ (CI runs Node 24 and 26 on Linux and Windows).

## License

[MIT](LICENSE) © 2026 Gregory King
