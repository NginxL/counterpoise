---
title: Responding to an advisory
description: The four-phase drill from a classical baseline through the December 2026 transition to a hypothetical lattice emergency, changing only policy.
---

This guide follows one application through four phases. Its code never changes; only the policy
does. It is the [`tuesday-advisory-drill.ts`](https://github.com/gregmking/counterpoise/blob/main/examples/tuesday-advisory-drill.ts)
example, which you can run with `npm run demo` in the repository. Output below is from that run.

The application signs webhooks and seals customer records:

```ts
const bundle = await sign(webhook, { signers, policy, context: 'webhook.v1' });
const envelope = await seal(record, { recipients, policy, context: 'records.pii.v1' });
```

## Phase 1: the classical baseline

Under `legacy-2025` the application signs with `Ed25519` and seals to `X25519`, as many systems did
in 2025.

```text
Signed webhook: [ 'ed25519' ] (373 B)
Sealed record:  [ 'x25519' ] (599 B)
```

## Phase 2: the advisory lands

On 2 December 2026 the NSA advisory leaves `P-256`, `X25519` and `Ed25519` off its approved lists.
The operator switches configuration to `nsa-dec2026-transition`, with an audit hook for telemetry:

```ts
const policy = createPolicy({ extends: 'nsa-dec2026-transition', onAuditEvent: (e) => log(e) });
```

Each kind of artifact is treated according to its risk:

```text
Legacy Ed25519-only signature trusted on verify: false | violations: [ 'NO_TRUSTED_ALGORITHM', … ]
Legacy envelope still opens during rollout:    true | needsUpgrade: true | action: reseal
NEW X25519-only seal                      -> BLOCKED: [ 'MISSING_QUANTUM_RESISTANCE' ]
NEW X25519 + ML-KEM-768 hybrid seal       -> allowed: [ 'ml-kem-768', 'x25519' ]
```

- **Existing classical signatures are distrusted.** If 256-bit curves are weakened, a forged
  signature looks exactly like an old one, and its `createdAt` proves nothing.
- **Existing classical envelopes still open**, with a `DEPRECATED_FAMILY` warning and a `reseal`
  recommendation, so data stays readable while it is migrated.
- **New classical-only envelopes are refused**, because they would create new
  harvest-now-decrypt-later exposure. Hybrids with a post-quantum KEM are allowed.

The audit hook received `DISTRUSTED_ALGORITHM` and `DEPRECATED_FAMILY` warnings, which is how to
measure what is left to migrate.

:::note
`nsa-dec2026-transition` is one interpretation of the advisory. The advisory does not label any
curve "deprecated". Adjust the preset with `createPolicy()` if your reading differs; for example,
override `verification` with `deprecatedFamilies` for warn-only legacy verification during a
rollout.
:::

## Phase 3: migrate lazily, then tighten

Records are upgraded as they are read. The publisher re-signs from storage it trusts, because an
`Ed25519` signature on its own no longer proves anything:

```ts
const upgradedSig = await resign(webhook, legacySig, {
  resolveKey, readPolicy: POLICY_PRESETS['legacy-2025'], targetPolicy: hedged,
  newSigners: [mlDsa87.privateKey, slh128s.privateKey], expectedContext: 'webhook.v1',
});
const upgradedEnv = await reseal(legacyEnv, {
  resolveKey, readPolicy: transitionPolicy, targetPolicy: hedged,
  newRecipients: [p384.publicKey, mlKem1024.publicKey], expectedContext: 'records.pii.v1',
});
```

```text
Upgraded signature: [ 'module-lattice', 'hash-function' ] (17006 B)
Upgraded envelope:  [ 'elliptic-curve-dlog', 'module-lattice' ] (2860 B)
```

Once the audit events stop showing legacy artifacts, the operator switches to
`multi-family-hedged`. Anything not upgraded now fails, and upgraded artifacts need nothing more.

## Phase 4: a lattice emergency

Suppose a later result made module lattices untrustworthy. The operator switches to
`hash-only-emergency`:

```text
Lattice-only ML-DSA-87 under hash-only-emergency -> ok: false | violations: [ 'NO_TRUSTED_ALGORITHM', … ]
Hedged ML-DSA + SLH-DSA under hash-only-emergency -> ok: true | trusted: [ 'slh-dsa-sha2-128s' ] | action: resign
Hash-only SLH-DSA-128s under hash-only-emergency -> ok: true
```

Bundles that were hedged in phase 3 keep verifying on their `SLH-DSA` signature the moment the
policy changes. Only lattice-only signatures fail. New signatures use `SLH-DSA` alone, and
publishers re-sign hedged bundles when convenient.

Encryption has no equivalent escape yet: every post-quantum KEM in the runtime is lattice-based, so
`hash-only-emergency` keeps `ML-KEM-1024` for envelopes.

## Checklist

1. Make policy a configuration value, not a constant. Load it from a [policy file](/counterpoise/guides/policy-files-in-ci/)
   or an environment-selected preset.
2. Wire `onAuditEvent` into metrics before you need it.
3. Sign anything long-lived with two quantum-resistant classes now (`ML-DSA + SLH-DSA`), so a
   future emergency is a policy change.
4. When an advisory lands, switch verifiers first, then migrate with `needsUpgrade()`, `resign()`
   and `reseal()`.
5. Tighten to enforce only after the audit events show the migration is done.
