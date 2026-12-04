# counterpoise

[![CI](https://github.com/gregmking/counterpoise/actions/workflows/ci.yml/badge.svg)](https://github.com/gregmking/counterpoise/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/counterpoise)](https://www.npmjs.com/package/counterpoise)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Policy-as-code for which math you trust.** Sign and encrypt against rules such as "two independent post-quantum assumption classes", then stop trusting a broken family with a config change while artifacts that were co-signed with something else keep verifying.

> **Status: unaudited.** Counterpoise is a reference implementation and a proposal for review. Its wire formats (`cp.sig.v1`, `cp.env.v1`, `cp.proof.v1`) and key combiner have not been independently analysed. Use it for evaluation, prototypes, release signing on low-stakes projects and CI policy checks, not yet for high-value production secrets. Reports of anything broken are very welcome ([SECURITY.md](SECURITY.md)).

Every primitive comes from Node.js's built-in `node:crypto` (OpenSSL 3.5+, FIPS 203/204/205). There are zero runtime dependencies and no custom cryptographic math.

## Thirty seconds

```ts
import { Keyring, POLICY_PRESETS, sign, verify } from 'counterpoise';

const ring = new Keyring();
const lattice = ring.generate('ml-dsa-87', 'sig-lattice');
const hash = ring.generate('slh-dsa-sha2-128s', 'sig-hash');
const hedged = POLICY_PRESETS['multi-family-hedged']; // two independent PQ assumption classes

const bundle = await sign(manifest, { signers: [lattice.privateKey, hash.privateKey], policy: hedged, context: 'release.v1' });
const res = await verify(manifest, bundle, { resolveKey: ring, policy: hedged, expectedContext: 'release.v1' });
res.ok; // true. Signing with ML-DSA alone would have thrown: one assumption class is not enough.
```

Now suppose module lattices are broken. Verifiers change one line of configuration, and nobody re-signs anything first:

```ts
const after = await verify(manifest, bundle, {
  resolveKey: ring,
  policy: POLICY_PRESETS['hash-only-emergency'], // distrusts module-lattice and elliptic-curve signatures
  expectedContext: 'release.v1',
});
after.ok;                        // true: it verifies on the SLH-DSA signature alone
after.policy?.trustedAlgorithms; // ['slh-dsa-sha2-128s']
after.policy?.recommendedAction; // 'resign'
```

A bundle signed with ML-DSA alone now fails with `NO_TRUSTED_ALGORITHM`. Distrusted signatures are still checked, so nobody can strip or swap them, but they count toward nothing.

## The idea

Cryptographic algorithms behave like dependencies: they get advisories, and occasionally they break. Most code names its algorithms directly (`Ed25519` here, `X25519 + ML-KEM-768` there), so responding to an advisory means finding every call site and migrating stored data at once.

Counterpoise labels every algorithm with two things: its **parameter family** (`ecc-256`, `ecc-384`, `structured-lattice`, `hash-based`) and the **hardness assumption** it rests on (`elliptic-curve-dlog`, `module-lattice`, `hash-function`). Policies are written against those labels rather than algorithm names:

- **Diversity rules count assumptions, not names.** `P-256 + P-384` looks like two algorithms but is one assumption, so it never satisfies "two independent classes". `P-384 + ML-KEM-1024` is two classes but only one that survives a quantum computer, so it never satisfies "two quantum-resistant classes".
- **Distrust is not reject.** A distrusted family is still verified but no longer counts, so a hedged artifact keeps working on its other leg.
- **Creating is stricter than accepting.** A policy can refuse new classical-only artifacts, distrust existing classical-only signatures, and still open existing classical envelopes so they can be upgraded.
- **Reading tells you what to upgrade.** Every result carries `needsUpgrade` and a recommended action (`resign`, `rewrap`, `reseal`, or `resignRoot` for batches), so data migrates lazily, as it is touched.

The longer argument, with the December 2026 advisories as context, is in the essay [*Cryptographic assumptions are dependencies*](https://gregmking.com/writing/cryptographic-assumptions-are-dependencies).

### This is not JWT-style `alg` agility

Algorithm agility has a bad track record ([agl](https://www.imperialviolet.org/2016/05/16/agility.html), JWT `alg: none`, PGP downgrades), because the *sender* chose the algorithm and the receiver followed. Counterpoise never negotiates:

- **The verifier's local policy always decides.** The `policyId` written in an artifact is informational only and cannot change how it is judged (I-3).
- **Formats are versioned, not extensible.** `cp.sig.v1`, `cp.env.v1` and `cp.proof.v1` have fixed transcripts. There is no in-band algorithm menu.
- **Downgrade by deletion fails.** Every signer commits to the whole signer set, so removing a signature invalidates the rest (I-1).
- **Policy is the single joint.** Policies are code or strict JSON documents that reject unknown or misspelled rules (I-16).

## What is new, and what is borrowed

As far as we could find, the new part is making hardness-assumption diversity a machine-checked local policy, with distrust as its own state. Almost everything else has a named ancestor:

| Feature | Prior art |
| :--- | :--- |
| Algorithms chosen by configuration | Google Tink keysets, AWS Encryption SDK algorithm suites |
| Stricter rules for creating than for accepting | AWS Encryption SDK commitment policy (`RequireEncryptAllowDecrypt`), Vault `min_encryption_version` / `min_decryption_version` |
| Distrust instead of reject | NIST SP 800-131A "legacy use"; browser root-store distrust |
| Policy files with `extends` | Red Hat system-wide crypto-policies |
| Pairing classical and post-quantum, or two different foundations | BSI TR-02102 and ANSSI hybrid requirements; the CIRG statement on the November 2026 lattice papers recommends hybrids "combining different mathematical foundations" |
| Signatures that cannot be stripped from a bundle | Bindel, Herath, McKague and Stebila, ePrint 2017/460; the IETF PQUIP hybrid-signature-spectrums draft; RFC 10073 composite signatures |
| Combining several KEMs | Giacon, Heuer and Poettering, ePrint 2018/024; X-Wing; the CFRG hybrid-KEM combiner draft |
| Merkle-batched signatures | Certificate Transparency (RFC 6962/9162); TLS batch signing (Benjamin); "Batch Signatures, Revisited" (ePrint 2023/492); Merkle Tree Certificates; TUF |
| Rewrap without exposing plaintext | Vault Transit `rewrap`, AWS KMS `ReEncrypt` |

Counterpoise's contribution is combining these behind one policy engine: N-signer bundles, an N-component KEM combiner, and per-read upgrade recommendations.

## Encryption and lazy migration

`seal()` encrypts the payload once with AES-256-GCM under a random data key (DEK), and wraps the DEK for each recipient grant with a combiner over every KEM component. `open()` checks the opener's local policy before returning plaintext:

```ts
import { POLICY_PRESETS, createPolicy, open, reseal } from 'counterpoise';

const transition = createPolicy({ extends: 'ecc256-sunset' }); // refuses new classical-only data
const opened = await open(storedEnvelope, { resolveKey: ring, policy: transition, expectedContext: 'records.pii.v1' });

if (opened.policy.needsUpgrade) {
  // 'reseal' when no trusted quantum-resistant component protected the DEK, else 'rewrap'
  const upgraded = await reseal(storedEnvelope, {
    resolveKey: ring,
    readPolicy: transition,
    targetPolicy: POLICY_PRESETS['multi-family-hedged'],
    newRecipients: [p384.publicKey, mlKem1024.publicKey],
    expectedContext: 'records.pii.v1',
  });
  // persist `upgraded`
}
```

Neither `rewrap()` nor `reseal()` protects a copy that an attacker already harvested. They change what future copies depend on. `rewrap()` replaces the grants and keeps the DEK and ciphertext. `reseal()` also re-encrypts under a fresh DEK and nonce, so later versions of the record share nothing with the old classical grant.

**Envelopes and diversity.** Every post-quantum KEM that OpenSSL ships today is a module lattice. So `P-384 + ML-KEM-1024` gives the same protection as a BSI or ANSSI classical-plus-PQ hybrid: it hedges a classical break of ML-KEM, but against a quantum adversary only one class remains. Two-PQ-class hedging is real for signatures today and will reach envelopes when HQC or FrodoKEM land in the runtime.

## Batch signing

`signBatch()` puts many artifacts in an RFC 6962-style Merkle tree (SHA3-256 with domain-separated leaves that bind each item ID) and signs only the root. Each artifact then gets a self-contained inclusion proof of about 400–700 bytes:

```ts
const batch = await signBatch(files.map((f) => ({ itemId: f.path, payload: f.bytes })), {
  signers: [lattice.privateKey, hash.privateKey], policy: hedged, context: 'release.v2',
});
const ok = await verifyInclusion(bytes, batch.proofs['dist/app.tar.gz'], batch.rootBundle, {
  resolveKey: ring, policy: hedged, expectedContext: 'release.v2', expectedItemId: 'dist/app.tar.gz',
});
```

Compared with one signed manifest (`SHA256SUMS`, TUF), batching costs about the same: one signature for N files. The difference is that each artifact's proof stands alone and stays small. `resignRoot()` can also move a whole release to a stricter policy with one new signature, while every existing proof stays valid.

## Design properties (tested, not proven)

Each property below has adversarial tests in [`test/`](test/). Unless noted, it holds in `enforce` mode. `audit` mode is covered by I-17.

| Property | Meaning |
| :--- | :--- |
| I-1 No signature stripping | Deleting any signature from a bundle invalidates all remaining signatures, even under a permissive policy |
| I-2 No fake diversity | Algorithms sharing an assumption class (`P-256 + P-384`) never satisfy `minDistinctAssumptionClasses >= 2`, and classical classes never count toward `minDistinctQuantumResistantClasses` |
| I-3 Local policy always wins | Editing `policyId` in an artifact cannot bypass the verifier's or opener's local policy |
| I-4 KEM component binding | Stripping a KEM component, flipping a ciphertext bit, or changing `context` makes unwrapping fail |
| I-5 No plaintext on rejection | `open()` enforces policy before returning plaintext; a rejected grant throws `CounterpoisePolicyError` |
| I-6 Explicit migration boundary | `rewrap()` keeps the DEK and payload ciphertext; `reseal()` uses a fresh DEK and nonce. Neither protects copies already harvested |
| I-7 Merkle second-preimage resistance | `0x00` leaf and `0x01` node prefixes prevent passing an internal node off as a leaf |
| I-8 No item or context swapping | Item IDs are hashed into leaves and contexts into transcripts. `expectedItemId` and `expectedContext` are required arguments, so a verifier cannot skip these checks by omission |
| I-9 No unbalanced-tree forgery | RFC 6962 splitting never duplicates odd leaves (CVE-2012-2459), and `treeSize` is signed |
| I-10 Policy upgrade without proof churn | `resignRoot()` re-signs a batch root under a new policy; every existing proof stays valid |
| I-11 Revocation and validity windows | Revoked and not-yet-valid keys block every operation, even in audit mode. Expired keys are refused for creation and verification, while `open()` only warns so archives can still be resealed |
| I-12 Distrusted classes never satisfy policy | A distrusted algorithm is still verified (or skipped if the verifier deleted its key) but never counts toward any rule. With nothing trusted, `NO_TRUSTED_ALGORITHM` blocks, even in audit mode |
| I-13 Creation is stricter than acceptance | Separate `signing` / `verification` / `encryption` / `decryption` rules |
| I-14 Rank floors for every lattice component | `minModuleRank` applies to each trusted module-lattice algorithm, so a strong partner cannot carry a weak one |
| I-15 Sender authentication without forwarding | `openAuthenticated()` accepts a `sealAuthenticated()` envelope only if the sender's signature verifies under local policy and the recipients match those the sender signed for |
| I-16 Policy files fail loudly | `cp.policy.v1` documents reject unknown keys and values, so `requireQuantumResistent` is an error, not a silent no-op |
| I-17 Audit mode never creates weak artifacts | Audit mode reports instead of blocking only when verifying or opening existing artifacts (check `policy.compliant`). `sign()` and `seal()` are always enforced |

There are 121 tests across 28 suites, plus [reference vectors](vectors/): positive vectors for signatures, envelopes and Merkle proofs, and 27 [reject vectors](vectors/cp-v1-reject-vectors.json) (stripped signers, wrong context, flipped bits, wrong tree size, swapped items, policy refusals). Tests check the implemented rules against known attacks. They are not a security proof, and the vectors come from a single implementation.

## Known limitations and shared dependencies

A library whose selling point is independent assumptions has to say what the assumptions share:

- **SHA3-256 is common to every leg.** Each signature signs a transcript containing the SHA3-256 hash of the payload, and Merkle trees use SHA3-256. A SHA3-256 collision would break every "independent" class at once, and it caps collision resistance at about 128 bits, whatever the NIST level of the signature algorithms. RFC 10073 composite signatures share the same pre-hash structure. SLH-DSA-SHA2 additionally depends on SHA-2.
- **AES-GCM is not key-committing.** A malicious sender who controls several grants could give different recipients different DEKs and one ciphertext that decrypts under both ("invisible salamanders", ePrint 2019/016). Recipients of a multi-grant envelope should not assume that they all see the same plaintext. A DEK commitment is planned for the next wire-format version.
- **The KEM combiner has no proof.** KEK = HKDF-SHA-384 over the concatenated shared secrets, salted with SHA3-256 over the context, grant and every component's algorithm, key ID, public key and ciphertext. That binds more than X-Wing, but its security when only one component holds rests on HMAC behaving as a dual PRF. The CFRG combiner draft covers exactly two components with a single KDF call, so the N-component version is outside every standard.
- **Transcripts commit to key IDs, not key hashes,** and do not use the FIPS 204/205 context string. Key binding therefore relies on the caller's key resolver. Both are candidates for the next wire-format version.
- **Envelope headers are partly unauthenticated.** An envelope's `policyId` and `createdAt` are informational and not authenticated. `seal()` envelopes are not sender-authenticated (like HPKE base mode); use `sealAuthenticated()` when the recipient must know who sent the message.
- **Security level after a failover.** `multi-family-hedged` pairs ML-DSA-87 (category 5) with SLH-DSA-128s (category 1). Once lattices are distrusted, the effective level is category 1.
- **`cnsa-2.0` covers algorithm selection only.** The cp.v1 transcripts use SHA3-256, and CNSA 2.0 approves LMS and XMSS, not SLH-DSA, for hash-based signatures.
- **Merkle trees have no blinding.** Proofs reveal sibling hashes, which is fine for public releases but leaks information about confidential batch items.
- **Platform.** Node.js 24.7+ only (no browser build), and keys belong in a KMS or HSM through a custom `CryptoProvider`, for which only a mock example ships today.

## Built-in policies

| Preset | Purpose |
| :--- | :--- |
| `legacy-2025` | Pre-2026 baseline that permits 256-bit curves, for migration tests and benchmarks |
| `ecc256-sunset` | Retires 256-bit curves as classical-only protection: new artifacts must include a PQ algorithm (hybrids such as `X25519 + ML-KEM-768`, the RFC 10024 pairing with the cp.v1 combiner, are allowed), `ecc-256`-only signatures are distrusted on verify, and `ecc-256` envelopes still open and are flagged for upgrade. One possible response to the December 2026 NSA advisory, not an official profile |
| `cnsa-2.0` | Every algorithm must be CNSA 2.0 (`ML-KEM-1024`, `ML-DSA-87`); no classical curves, no non-CNSA partners |
| `multi-family-hedged` | Signatures need two quantum-resistant assumption classes (`ML-DSA + SLH-DSA`); envelopes need two classes plus PQ (`P-384 + ML-KEM-1024`) |
| `hash-only-emergency` | Lattice-break response: new signatures `SLH-DSA` only; on verify, lattice and elliptic-curve signatures are distrusted, so hedged bundles keep verifying on their `SLH-DSA` leg |

`createPolicy({ extends, ... })` overrides any stage's rules. `mode: 'audit'` measures a stricter policy against real traffic before you enforce it. Policies can also live in versioned JSON files (`cp.policy.v1`, with a [JSON Schema](schema/cp-policy-v1.schema.json)), loaded with `parsePolicyDocument()` or the CLI's `--policy-file`:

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

## CLI

```bash
npm install counterpoise
npx counterpoise keygen --alg ml-dsa-87 --id release-2026 --out keys.json --public-out keys.pub.json
npx counterpoise sign-batch ./dist --keys keys.json --policy multi-family-hedged --out-dir ./signed --context release.v2 --split-proofs
npx counterpoise verify-batch ./dist --root ./signed/root.cp.sig.json --proofs ./signed/proofs.cp.json --keys keys.pub.json --policy multi-family-hedged --context release.v2
npx counterpoise verify payload.txt bundle.json --keys keys.pub.json --policy-file team.policy.json --context release.v1
npx counterpoise policy-check artifact.json --policy-file team.policy.json
npx counterpoise inspect artifact.json
npx counterpoise bench
```

`--context` is required wherever an artifact is signed or checked. `keygen` never prints private keys: it writes them with owner-only permissions (`0600` on POSIX) and does not overwrite without `--force`. `sign-batch` rejects item IDs that could escape the output directory.

## Performance

These are medians from [`bench/index.ts`](bench/index.ts) on a single machine (Node.js 26.13.1, OpenSSL 3.5.9, Windows on arm64, 4 KiB payloads). They time the full `seal`/`open`/`sign`/`verify` pipeline, not raw primitives. Run `npx counterpoise bench` for your own hardware.

- **Envelopes.** `ML-KEM-1024` alone: 0.12 ms seal, 0.16 ms open. Hedged `P-384 + ML-KEM-1024`: 1.23 ms seal, 0.72 ms open, about 2.7 KB more on the wire.
- **Signatures.** `ML-DSA-87`: 0.64 ms sign, 0.21 ms verify, 6.4 KB.
- **Batches.** 1,000 artifacts signed with `ML-DSA-87 + SLH-DSA-128s` took 612 ms and 742 KB in total (702 B per proof), and verifying all 1,000 took 53.7 ms. Signing each file separately is *extrapolated* from the single-signature time at about 593 s and 17 MB. A single signed manifest is the fairer comparison: the same one signature, but no self-contained per-file proofs.

## When to use something else

- **An audited, multi-language encryption SDK with KMS integrations:** Google Tink or the AWS Encryption SDK.
- **Interoperable tokens:** JOSE/COSE (ML-DSA in JOSE/COSE is RFC 9964; `panva/jose`).
- **Standardized X.509 or CMS hybrids, or a formally analysed fixed pair:** LAMPS composite signatures (RFC 10073 for X.509, RFC 10082 for CMS), X-Wing, or HPKE with post-quantum KEMs.
- **File encryption:** age. **Hosted transparency logs:** Sigstore, or Merkle Tree Certificates.

## Wire-format stability

`cp.sig.v1`, `cp.env.v1` and `cp.proof.v1` will not change incompatibly within a `v1` label. Each change in the limitations above (DEK commitment, key hashes and FIPS context strings in transcripts) will ship as a new version label next to `v1`, with readers for both during a migration. Before 1.0, the JavaScript API may still change in minor versions, and the changelog marks every break.

## Documentation

- **[Documentation site](https://gregmking.github.io/counterpoise/):** quick start, concepts, guides (release signing, policy files in CI, responding to an advisory, migrating records, authenticated messages, KMS providers), CLI and policy reference, and the generated API reference.
- **[`SPEC.md`](SPEC.md):** wire formats, canonical encoding, combiner equations, Merkle construction and threat model.
- **[Project page](https://gregmking.com/projects/counterpoise)** and **[essay](https://gregmking.com/writing/cryptographic-assumptions-are-dependencies)**.
- **Walkthroughs:** [`examples/advisory-drill.ts`](examples/advisory-drill.ts), [`examples/release-batch-signing.ts`](examples/release-batch-signing.ts), [`examples/custom-kms-provider.ts`](examples/custom-kms-provider.ts).
- **[`CHANGELOG.md`](CHANGELOG.md)**, **[`SECURITY.md`](SECURITY.md)**, **[`CONTRIBUTING.md`](CONTRIBUTING.md)**.

## Development

```bash
npm install
npm test               # build, then unit, adversarial, fuzz, vector and CLI tests
npm run typecheck
npm run demo           # four-phase advisory drill
npm run demo:batch     # 100-artifact batch signing and failover
npm run demo:kms       # non-exportable KMS/HSM CryptoProvider boundary
npm run vectors:reject # regenerate the reject vectors from the positive ones
npm run bench
```

Requires Node.js 24.7+. CI runs Node 24 and 26 on Linux and Windows.

## License

[MIT](LICENSE) © 2026 Gregory King
