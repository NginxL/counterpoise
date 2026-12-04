---
title: Quick start
description: Sign, verify and encrypt under a hedged policy, then survive a simulated lattice break, in about five minutes.
---

This walkthrough signs a webhook with two independent quantum-resistant algorithms, verifies it,
switches policy as if a lattice break had been announced, and encrypts a record to a hybrid
recipient. It needs Node.js 24.7 or later.

## 1. Install

```bash
mkdir cp-quickstart && cd cp-quickstart
npm init -y && npm pkg set type=module
npm install counterpoise
```

Put the code below in `quickstart.js` and run it with `node quickstart.js`.

## 2. Make keys from two assumption classes

```js
import {
  Keyring, POLICY_PRESETS, inspect, needsUpgrade, open, seal, sign, verify,
} from 'counterpoise';

const ring = new Keyring();
const lattice = ring.generate('ml-dsa-87', 'sig-mldsa87-2026');     // module-lattice
const hash = ring.generate('slh-dsa-sha2-128f', 'sig-slh128f-2026'); // hash-function
```

`ML-DSA-87` rests on module lattices and `SLH-DSA` on hash functions. A break of one leaves the other
standing. `Keyring` holds keys in memory, which is fine here; production keys belong in a
[KMS or HSM](/counterpoise/guides/kms-provider/).

## 3. Sign under a policy

```js
const hedged = POLICY_PRESETS['multi-family-hedged'];
const payload = JSON.stringify({ event: 'payout.approved', amountUsd: 250000 });

const bundle = await sign(payload, {
  signers: [lattice.privateKey, hash.privateKey],
  policy: hedged,
  context: 'webhook.v1',
});
console.log(inspect(bundle).assumptionClasses);
// [ 'module-lattice', 'hash-function' ]
```

`multi-family-hedged` requires two distinct quantum-resistant assumption classes for signatures.
The result is a `cp.sig.v1` bundle: JSON with one signature per key. Every signature covers the
whole signer list, so deleting one invalidates the rest.

`context` names what the signature is for. A verifier that expects `webhook.v1` rejects a bundle
made for anything else.

## 4. Verify

```js
const result = await verify(payload, bundle, {
  resolveKey: ring,
  policy: hedged,
  expectedContext: 'webhook.v1',
});
console.log(result.ok); // true
```

`ok` is true only if every signature verifies **and** the verifier's own policy accepts them.
`expectedContext` is required: a bundle signed for another purpose fails. The
`policyId` written in the bundle is informational; the verifier's local policy always decides.

## 5. Simulate a lattice break

Suppose an advisory says module lattices can no longer be trusted. Verifiers switch policy; nobody
re-signs anything yet:

```js
const emergency = POLICY_PRESETS['hash-only-emergency'];
const after = await verify(payload, bundle, {
  resolveKey: ring,
  policy: emergency,
  expectedContext: 'webhook.v1',
});
console.log(after.ok, after.policy?.trustedAlgorithms, after.policy?.recommendedAction);
// true [ 'slh-dsa-sha2-128f' ] resign
```

`hash-only-emergency` *distrusts* module-lattice signatures on verify. The `ML-DSA` signature is
still checked, so tampering is still caught, but it counts toward nothing. The bundle passes on its
`SLH-DSA` signature alone and is flagged for `resign`. A bundle signed only with `ML-DSA` would now
fail. [Distrust](/counterpoise/concepts/policies/#distrust-is-not-disallow) explains the difference
from rejecting outright.

## 6. Encrypt to a hybrid recipient

```js
const p384 = ring.generate('ecdh-p384', 'kem-p384-2026');
const mlkem = ring.generate('ml-kem-1024', 'kem-mlkem1024-2026');

const envelope = await seal('acct_9941: enterprise tier', {
  recipients: [p384.publicKey, mlkem.publicKey],
  policy: hedged,
  context: 'records.v1',
});

const opened = await open(envelope, { resolveKey: ring, policy: hedged, expectedContext: 'records.v1' });
console.log(new TextDecoder().decode(opened.plaintext)); // acct_9941: enterprise tier
console.log(needsUpgrade(envelope, hedged).action);      // none
```

The `cp.env.v1` envelope's data key is wrapped under a key derived from **both** shared secrets, so
an attacker must break `ECDH P-384` and `ML-KEM-1024` to read it. `needsUpgrade()` tells you
whether a stored envelope needs work under the current policy, and which kind.

## 7. See a refusal

```js
try {
  await sign(payload, { signers: [lattice.privateKey], policy: hedged });
} catch (err) {
  console.log(err.name, err.evaluation.violations.map((v) => v.code));
}
// CounterpoisePolicyError [ 'INSUFFICIENT_ASSUMPTION_DIVERSITY', 'INSUFFICIENT_QUANTUM_RESISTANT_DIVERSITY' ]
```

Policies are enforced before anything is created or released. Every finding has a code; see
[Policy findings](/counterpoise/reference/policy-findings/).

## Next steps

- [How it works](/counterpoise/concepts/how-it-works/) explains the registry, transcripts and
  policy engine.
- [Signing a release](/counterpoise/guides/signing-releases/) batch-signs a directory from the CLI.
- [Responding to an advisory](/counterpoise/guides/responding-to-an-advisory/) runs the full
  four-phase drill from `legacy-2025` to `hash-only-emergency`.
