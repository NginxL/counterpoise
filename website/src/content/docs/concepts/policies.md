---
title: Policies
description: Rule sets, lifecycle stages, distrust, audit mode, findings and upgrade recommendations.
---

A `CryptoPolicy` is a plain object. Every operation takes one, and the caller's policy is the only
one that counts: the `policyId` written into an artifact is a label, never an instruction.

```ts
interface CryptoPolicy {
  id: string;                      // e.g. "acme-release@2026-12"
  mode: 'enforce' | 'audit';
  signing?: PolicyRuleSet;         // sign, signBatch, resign, resignRoot
  verification?: PolicyRuleSet;    // verify, verifyRoot, verifyInclusion; defaults to signing
  encryption?: PolicyRuleSet;      // seal, rewrap/reseal targets
  decryption?: PolicyRuleSet;      // open, rewrap/reseal reads; defaults to encryption
  revokedKeyIds?: string[];
  now?: Date | string;             // reference clock for key validity windows
  allowExpiredKeysForHistoricalVerify?: boolean;
  onAuditEvent?: (event) => void;  // telemetry for every evaluation
}
```

Start from a [preset](/counterpoise/reference/policy-presets/), extend one with `createPolicy()`,
or load a JSON [policy document](/counterpoise/reference/policy-documents/).

## Rules

| Rule | Passes when |
| :--- | :--- |
| `minDistinctAssumptionClasses` | Trusted algorithms span at least this many assumption classes |
| `minDistinctQuantumResistantClasses` | Trusted quantum-resistant algorithms span at least this many classes |
| `requireQuantumResistant` | At least one trusted algorithm is quantum-resistant |
| `requireAllQuantumResistant` | Every trusted algorithm is quantum-resistant |
| `requireCnsa2` | At least one trusted algorithm is CNSA 2.0 approved |
| `requireAllCnsa2` | Every trusted algorithm is CNSA 2.0 approved |
| `minNistSecurityLevel` | The strongest trusted algorithm reaches this NIST category (1, 2, 3 or 5) |
| `minModuleRank` | Every trusted module-lattice algorithm has at least this rank |
| `allowedFamilies` | Every algorithm's family is listed |
| `disallowedFamilies` / `disallowedAssumptionClasses` | None is present at all |
| `requiredAssumptionClasses` | Each listed class is present among trusted algorithms |
| `deprecatedFamilies` | Always passes, with a warning and `needsUpgrade` |
| `distrustedFamilies` / `distrustedAssumptionClasses` | Always passes, but those algorithms count for nothing |
| `maxArtifactBytes` | The serialized artifact fits the budget |

## Creating is stricter than accepting

Creating and accepting an artifact are different decisions, so each has its own rule set:

- **Sealing** new data under a classical-only KEM creates fresh harvest-now-decrypt-later exposure,
  so `encryption` should refuse it. An **existing** classical envelope must still open so it can be
  resealed, so `decryption` should allow it with a warning.
- For **signatures** the asymmetry runs the other way. If a family might be forgeable, an existing
  signature from it proves nothing, and its signer-supplied `createdAt` cannot show it predates the
  break. So `verification` may need to distrust what `signing` merely deprecated.

`ecc256-sunset` does exactly this. When `verification` or `decryption` is omitted, the
`signing` or `encryption` rules apply. `rulesForStage(policy, operation, stage)` returns the rule
set an evaluation will use.

## Distrust is not disallow

- A **disallowed** family or class rejects the artifact if it appears at all.
- A **distrusted** one is still verified (every signature in a bundle must check out, so stripping
  protection holds) or decapsulated, but it is removed from the trusted set before any strength,
  diversity, CNSA, NIST-level, rank or required-class rule runs. It emits `DISTRUSTED_ALGORITHM` and
  sets `needsUpgrade`. If nothing trusted remains, evaluation fails with `NO_TRUSTED_ALGORITHM`.

Distrust lets verifiers respond to a break the same day, without waiting for every publisher to
re-sign: a hedged `ML-DSA + SLH-DSA` bundle keeps verifying on its `SLH-DSA` leg once
`module-lattice` is distrusted, while an `ML-DSA`-only bundle fails.

## Enforce and audit

- In `enforce` mode, any violation makes `allowed` false. Creation throws
  `CounterpoisePolicyError`; verification returns `ok: false`; `open()` throws.
- In `audit` mode, violations found while **verifying or opening** existing artifacts are reported
  (and sent to `onAuditEvent`) but do not block, so you can measure how much traffic a stricter
  policy would reject before turning it on. Creating artifacts (`sign`, `seal`, and the targets of
  `rewrap`, `reseal`, `resign` and `resignRoot`) is always enforced: audit mode never mints a new
  artifact that breaks the policy.

Three findings block even in audit mode: `KEY_REVOKED`, `KEY_NOT_YET_VALID` and
`NO_TRUSTED_ALGORITHM`. Audit mode is for observing migration gaps, not for using revoked keys or for
accepting an artifact whose every algorithm you have distrusted. Under audit mode `ok` can be true
while `policy.compliant` is false; check `compliant` when you need to know the rules were met.

## What an evaluation returns

Every verify and open result, every `CounterpoisePolicyError` and every audit event carries a
`PolicyEvaluationResult`:

| Field | Meaning |
| :--- | :--- |
| `compliant` | No violations |
| `allowed` | `compliant`, or audit mode while verifying or opening, with no non-overridable finding |
| `needsUpgrade` | A violation, a deprecated family, a distrusted algorithm or an expired key |
| `recommendedAction` | `none`, `resign`, `rewrap` or `reseal` |
| `violations`, `warnings` | `PolicyFinding` objects with a `code`, `message` and the key, algorithm or class involved |
| `observedAlgorithms`, `trustedAlgorithms` | What was present, and what counted |
| `trustedAssumptionClasses`, `trustedQuantumResistantClasses` | What the diversity rules counted |
| `lifecycleStage` | `sign`, `verify`, `seal` or `open` |

For signatures the action is always `resign`. For envelopes it is `rewrap` if a trusted
quantum-resistant KEM component still protects the data key, and `reseal` if none does. The full
list of codes is in [Policy findings](/counterpoise/reference/policy-findings/).

## Building policies

```ts
import { createPolicy } from 'counterpoise';

const policy = createPolicy({
  id: 'acme-release@2026-12',
  extends: 'multi-family-hedged',
  signing: { minNistSecurityLevel: 5, minModuleRank: 7 },
  revokedKeyIds: ['release-2025-compromised'],
  onAuditEvent: (e) => metrics.record(e),
});
```

`createPolicy()` merges each rule set over the base preset's rule set for the same stage, key by
key. To keep policies in version control instead of code, see
[Policy files in CI](/counterpoise/guides/policy-files-in-ci/).
