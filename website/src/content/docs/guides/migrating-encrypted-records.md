---
title: Migrating encrypted records
description: Upgrade stored envelopes lazily, on read, with needsUpgrade(), rewrap() and reseal().
---

Stored envelopes outlive the policy they were sealed under. Rather than a big-bang re-encryption,
counterpoise lets an application upgrade each record the next time it reads it.

## The read path

```ts
import { needsUpgrade, open, reseal, rewrap } from 'counterpoise';

async function readRecord(id: string) {
  const envelope = await db.getEnvelope(id);
  const { plaintext } = await open(envelope, { resolveKey, policy: readPolicy, expectedContext: 'records.v1' });

  const { upgrade, action } = needsUpgrade(envelope, targetPolicy);
  if (upgrade) {
    const options = {
      resolveKey,
      readPolicy,
      targetPolicy,
      newRecipients: currentRecipients, // e.g. [p384.publicKey, mlKem1024.publicKey]
      expectedContext: 'records.v1',
    };
    const upgraded = action === 'reseal' ? await reseal(envelope, options) : await rewrap(envelope, options);
    await db.replaceEnvelope(id, envelope, upgraded); // compare-and-swap on the old value
  }
  return plaintext;
}
```

- `readPolicy` must still open old records; typically your current policy with permissive
  `decryption` rules (as in `ecc256-sunset`).
- `targetPolicy` is where records should end up; new grants must satisfy its `encryption` rules.
- Write back with a compare-and-swap, so two concurrent readers don't both upgrade.

## Which action

`needsUpgrade()` returns `rewrap` or `reseal` based on what still protects the data key:

| The grant has… | Action | Why |
| :--- | :--- | :--- |
| A trusted quantum-resistant component (e.g. `X25519 + ML-KEM-768`) | `rewrap` | The data key was never protected by classical crypto alone, so new grants over the same key are enough |
| No trusted quantum-resistant component (e.g. `X25519` only, or ML-KEM distrusted) | `reseal` | A recorded copy could be decrypted later; only a fresh data key protects the new copy |

`rewrap()` leaves the payload ciphertext alone and replaces the grants (or adds to them with
`preserveExistingGrants: true`). `reseal()` decrypts and re-encrypts with a fresh data key and
nonce. The context is kept either way. See
[Rewrap is not reseal](/counterpoise/concepts/envelopes/#rewrap-is-not-reseal).

## Backfilling

Lazy migration leaves records nobody reads. To finish:

1. Inventory with `needsUpgrade()` or `npx counterpoise policy-check envelope.json --policy …`,
   which reads the algorithms without decrypting.
2. Run the same read-path upgrade over the remaining records in a background job.
3. Watch `onAuditEvent` for `DEPRECATED_FAMILY` and `DISTRUSTED_ALGORITHM` warnings; when they stop,
   tighten `decryption` so legacy envelopes no longer open.

## Things to know

- Reseal everything that was ever protected by a classical-only grant, even if it has since been
  rewrapped, so future versions stop sharing a data key with that grant. Nothing you do now
  protects copies an adversary already captured.
- `reseal()` and `rewrap()` produce plain `seal()`-style envelopes. An envelope made with
  `sealAuthenticated()` stops authenticating its sender once anyone but the sender changes its
  grants; see [Authenticated messages](/counterpoise/guides/authenticated-messages/).
- Expired recipient keys still open (with a `KEY_EXPIRED` warning), so archives remain readable
  for resealing. Revoked keys do not.
