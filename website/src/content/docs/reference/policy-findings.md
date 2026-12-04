---
title: Policy findings
description: Every finding code a policy evaluation can report, its severity, and what to do about it.
---

Each evaluation lists `violations` and `warnings`. A finding has a `code`, `severity`, `message`, and
where relevant the `keyId`, `algorithm`, `family` or `assumptionClass` involved. Violations block in
`enforce` mode; in `audit` mode only the three marked non-overridable block.

| Code | Severity | Raised when | Typical fix |
| :--- | :--- | :--- | :--- |
| `EMPTY_ALGORITHM_SET` | violation | No algorithms were given | Pass at least one signer or recipient |
| `KEY_REVOKED` | violation, **non-overridable** | A key is in `revokedKeyIds` | Use another key; re-sign or reseal |
| `KEY_NOT_YET_VALID` | violation, **non-overridable** | Before the key's `notBefore` | Wait, or fix the window or clock |
| `KEY_EXPIRED` | violation; warning on `open`, or on verify with `allowExpiredKeysForHistoricalVerify` | After the key's `notAfter` | Rotate the key; reseal archives |
| `DISTRUSTED_ALGORITHM` | warning | An algorithm's family or class is distrusted | `resign` or reseal without it |
| `NO_TRUSTED_ALGORITHM` | violation, **non-overridable** | Everything present is distrusted | Re-sign or reseal with a trusted algorithm |
| `INSUFFICIENT_ASSUMPTION_DIVERSITY` | violation | Fewer trusted classes than `minDistinctAssumptionClasses` | Add an algorithm from another class |
| `INSUFFICIENT_QUANTUM_RESISTANT_DIVERSITY` | violation | Fewer trusted quantum-resistant classes than required | Pair `ML-DSA` with `SLH-DSA` |
| `MISSING_QUANTUM_RESISTANCE` | violation | `requireQuantumResistant` and no trusted PQ algorithm | Add `ML-DSA`, `SLH-DSA` or `ML-KEM` |
| `NON_QUANTUM_RESISTANT_PRESENT` | violation | `requireAllQuantumResistant` and a classical algorithm present | Drop the classical algorithm |
| `MISSING_CNSA2` | violation | `requireCnsa2` and no trusted CNSA 2.0 algorithm | Use `ML-DSA-87` or `ML-KEM-1024` |
| `NON_CNSA2_PRESENT` | violation | `requireAllCnsa2` and a trusted non-CNSA 2.0 algorithm | Drop the non-CNSA algorithm |
| `INSUFFICIENT_NIST_LEVEL` | violation | The strongest trusted algorithm is below `minNistSecurityLevel` | Use a higher parameter set |
| `MODULE_RANK_TOO_LOW` | violation | A trusted lattice algorithm is below `minModuleRank` | `ML-KEM-768`/`1024`, `ML-DSA-65`/`87` |
| `FAMILY_NOT_ALLOWED` | violation | A family is not in `allowedFamilies` | Use an allowed family |
| `DISALLOWED_FAMILY` | violation | A family is in `disallowedFamilies` | Remove it |
| `DEPRECATED_FAMILY` | warning | A family is in `deprecatedFamilies` | Plan a `resign`, `rewrap` or `reseal` |
| `MISSING_REQUIRED_ASSUMPTION_CLASS` | violation | A class in `requiredAssumptionClasses` is not among trusted algorithms | Add that class |
| `DISALLOWED_ASSUMPTION_CLASS` | violation | A class in `disallowedAssumptionClasses` is present | Remove it |
| `ARTIFACT_EXCEEDS_SIZE_BUDGET` | violation | The serialized artifact exceeds `maxArtifactBytes` | Use smaller algorithms, or batch signing |

Disallow rules look at every algorithm present. Diversity, strength, rank and required-class rules
look only at **trusted** algorithms, so a distrusted algorithm can trigger `DISALLOWED_FAMILY` but
can never satisfy `requireQuantumResistant`.

## Where findings appear

- `verify()`, `verifyRoot()`, `verifyInclusion()` and `open()` results: `result.policy`.
- `CounterpoisePolicyError.evaluation` when creation or opening is blocked.
- `onAuditEvent` events (`type: "policy.evaluated"`), for every evaluation.
- `counterpoise policy-check` output.
