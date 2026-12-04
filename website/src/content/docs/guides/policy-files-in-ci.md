---
title: Policy files in CI
description: Keep a crypto policy as a versioned JSON file and enforce it in CI with --policy-file and policy-check.
---

A policy written in code changes only when the code is deployed. A `cp.policy.v1` JSON file can be
reviewed, versioned and owned by a security team, and loaded the same way by CI and by
applications.

## 1. Start from a preset

```bash
npx counterpoise policy-export multi-family-hedged --out crypto-policy.json
```

That writes the whole preset as a standalone document. Alternatively, write a short file that
extends a preset and overrides only what differs:

```json
{
  "$schema": "https://github.com/gregmking/counterpoise/blob/main/schema/cp-policy-v1.schema.json",
  "v": "cp.policy.v1",
  "id": "acme-release@2026-12",
  "description": "Release artifacts: two quantum-resistant classes, Level 5, ML-DSA-87 only.",
  "extends": "multi-family-hedged",
  "signing": { "minNistSecurityLevel": 5, "minModuleRank": 7, "maxArtifactBytes": 65536 },
  "revokedKeyIds": ["release-2025-compromised"]
}
```

With `extends`, each rule set is merged over the preset's rules for the same stage, key by key.
Without it, each stage is exactly what you write. The `$schema` line gives editors completion and
validation. Every field is described in [Policy documents](/counterpoise/reference/policy-documents/).

## 2. Typos fail

Unknown keys, unknown families or classes, duplicates and out-of-range values are errors, and every
problem is reported at once:

```text
Invalid cp.policy.v1 policy document:
  - signing.requireQuantumResistent is not a recognized rule (allowed: …)
```

A misspelled rule never silently drops a requirement.

## 3. Gate artifacts in CI

Every command that takes `--policy <preset>` also takes `--policy-file <path>`; give exactly one.

```yaml
# .github/workflows/release.yml (excerpt)
- name: Check signatures against the security team's policy
  run: |
    npx counterpoise verify-batch ./dist \
      --root signed/root.cp.sig.json --proofs signed/proofs.cp.json \
      --keys release-keys.pub.json \
      --policy-file security/crypto-policy.json \
      --context "release.${{ github.ref_name }}"
```

To check an artifact's algorithms without verifying signatures (for example, to inventory stored
bundles or envelopes), use `policy-check`. It prints the evaluation and an upgrade recommendation,
and exits 1 if the policy would not allow the artifact:

```bash
npx counterpoise policy-check bundle.cp.sig.json --policy-file security/crypto-policy.json
```

## 4. Load the same file in applications

```ts
import { readFile } from 'node:fs/promises';
import { parsePolicyDocument, verify } from 'counterpoise';

const policy = parsePolicyDocument(JSON.parse(await readFile('security/crypto-policy.json', 'utf8')));
const result = await verify(payload, bundle, { resolveKey, policy, expectedContext: 'release.v2' });
```

`parsePolicyDocument()` throws `CounterpoisePolicyDocumentError` with an `issues` array. To add
telemetry, wrap the result: `createPolicy({ extends: policy, onAuditEvent })`.

## Rolling out a stricter policy

1. Copy the current file and tighten it, but set `"mode": "audit"`.
2. Deploy it to verifiers and collect `onAuditEvent` events: every verify or open reports what it
   *would* have rejected, without blocking. Revoked and not-yet-valid keys, and artifacts with
   nothing trusted, still block, and signing or sealing under the stricter rules is enforced
   immediately.
3. Fix what shows up: re-sign bundles, reseal envelopes, rotate keys.
4. Switch `"mode"` to `"enforce"` in a reviewed change.
