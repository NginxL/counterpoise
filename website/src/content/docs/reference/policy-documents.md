---
title: Policy documents
description: The cp.policy.v1 JSON format, its JSON Schema, and how documents are parsed and merged.
---

A policy document is a `CryptoPolicy` as JSON. Load it with `--policy-file` in the CLI or
`parsePolicyDocument()` in code. The JSON Schema is
[`schema/cp-policy-v1.schema.json`](https://github.com/gregmking/counterpoise/blob/main/schema/cp-policy-v1.schema.json),
also published in the package as `counterpoise/schema/cp-policy-v1.schema.json`.

```json
{
  "$schema": "https://github.com/gregmking/counterpoise/blob/main/schema/cp-policy-v1.schema.json",
  "v": "cp.policy.v1",
  "id": "acme-release@2026-12",
  "description": "Release signing policy",
  "mode": "enforce",
  "extends": "multi-family-hedged",
  "signing": { "minNistSecurityLevel": 5, "minModuleRank": 7 },
  "verification": {},
  "encryption": {},
  "decryption": {},
  "revokedKeyIds": ["release-2025-compromised"],
  "now": "2026-12-03T00:00:00Z",
  "allowExpiredKeysForHistoricalVerify": false
}
```

## Top-level fields

| Field | Type | Notes |
| :--- | :--- | :--- |
| `v` | `"cp.policy.v1"` | Required |
| `id` | non-empty string | Required. Recorded in artifacts as `policyId` (informational) |
| `$schema` | string | Ignored; for editors |
| `description` | string | |
| `mode` | `"enforce"` or `"audit"` | Default: the preset's, or `"enforce"` |
| `extends` | preset name | See [merging](#merging) |
| `signing`, `verification`, `encryption`, `decryption` | rule set | See below |
| `revokedKeyIds` | array of non-empty strings | Blocked for every operation, even in audit mode |
| `now` | ISO-8601 timestamp | Fixed clock for key validity windows |
| `allowExpiredKeysForHistoricalVerify` | boolean | |

## Rule set fields

| Field | Type |
| :--- | :--- |
| `minDistinctAssumptionClasses`, `minDistinctQuantumResistantClasses`, `minModuleRank` | integer 0–64 |
| `requireQuantumResistant`, `requireAllQuantumResistant`, `requireCnsa2`, `requireAllCnsa2` | boolean |
| `minNistSecurityLevel` | 1, 2, 3 or 5 |
| `allowedFamilies`, `disallowedFamilies`, `deprecatedFamilies`, `distrustedFamilies` | array of families, no duplicates |
| `requiredAssumptionClasses`, `disallowedAssumptionClasses`, `distrustedAssumptionClasses` | array of classes, no duplicates |
| `maxArtifactBytes` | positive integer |

Families: `ecc-256`, `ecc-384`, `rsa-3072`, `structured-lattice`, `hash-based`. Classes:
`elliptic-curve-dlog`, `integer-factoring`, `module-lattice`, `unstructured-lattice`, `code-based`,
`hash-function`. What each rule means is in [Policies](/counterpoise/concepts/policies/#rules).

## Strict parsing

Unknown keys (at the top level or in a rule set), unknown families or classes, duplicates and
out-of-range values are all errors. `parsePolicyDocument()` collects every problem and throws one
`CounterpoisePolicyDocumentError` whose `issues` array lists them. A misspelled rule therefore fails
instead of being ignored.

## Merging

- **With `extends`**, each rule set in the document is merged over the preset's rule set for the
  same stage, key by key. A stage the preset defines but the document omits is inherited.
- **Without `extends`**, each stage is taken exactly as written. An explicit `verification` does
  **not** inherit keys from `signing`.
- At evaluation time, a missing `verification` falls back to `signing`, and a missing `decryption`
  to `encryption`.

## In code

```ts
import { parsePolicyDocument, policyToDocument, POLICY_PRESETS } from 'counterpoise';

const policy = parsePolicyDocument(JSON.parse(text));          // CryptoPolicy
const doc = policyToDocument(POLICY_PRESETS['cnsa-2.0']);       // PolicyDocument
```

`policyToDocument()` serializes any policy; runtime-only `onAuditEvent` is dropped. Every built-in
preset round-trips exactly. `POLICY_RULE_KEYS` lists the valid rule keys.
