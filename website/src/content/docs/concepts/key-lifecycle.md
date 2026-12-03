---
title: Key lifecycle
description: Key IDs, validity windows, revocation, and how each operation treats expired keys.
---

Every key has a `keyId` and an algorithm, and may have a validity window. Policies add revocation
and a reference clock.

## Keys

```ts
const ring = new Keyring();
const key = ring.generate('ml-dsa-87', {
  keyId: 'release-2026',
  notBefore: '2026-12-01T00:00:00Z',
  notAfter: '2027-12-01T00:00:00Z',
});
// key.publicKey, key.privateKey: PublicKeyRecord / PrivateKeyRecord with the same window
```

- A `PublicKeyRecord` holds `keyId`, `alg`, `publicKeyDer` (SPKI DER) and the optional window.
- A `PrivateKeyRecord` adds `privateKeyDer` (PKCS#8 DER). A KMS-backed provider can leave it empty
  and sign by `keyId`; see [Using a KMS or HSM](/counterpoise/guides/kms-provider/).
- `exportPublicKeys()` / `exportPrivateKeys()` serialize to JSON with base64url DER fields, and
  `Keyring.fromSerializedPublicKeys()` / `fromSerializedPrivateKeys()` load them back. This is the
  format the CLI reads and writes.

Verifiers find keys through a **resolver**: a `Keyring`, or any function
`(keyId) => PublicKeyRecord | undefined` (sync or async), so keys can come from a database, a JWKS
endpoint or a KMS. A signature whose key the resolver doesn't return fails.

## Revocation and validity

| Situation | `sign` / `seal` | `verify` / `verifyRoot` | `open` |
| :--- | :--- | :--- | :--- |
| Key in `revokedKeyIds` | Blocked | Blocked | Blocked |
| Before `notBefore` | Blocked | Blocked | Blocked |
| After `notAfter` | Blocked | Blocked, or a warning with `allowExpiredKeysForHistoricalVerify` | Warning, `needsUpgrade` |

- Revoked and not-yet-valid keys block **even in audit mode** (`KEY_REVOKED`, `KEY_NOT_YET_VALID`).
- An expired key on `open()` produces `KEY_EXPIRED` as a warning, so archived data stays readable and
  can be resealed to a current key.
- `allowExpiredKeysForHistoricalVerify` lets audits verify old signatures whose keys have since
  expired. It never allows creating anything with an expired key.

Validity is checked against `policy.now` if set, otherwise the current time. Setting `now` makes
audits and tests reproducible.

## Rotation

- **Signing keys:** add the new key to verifiers' resolvers first, then sign with it, then
  `resign()` or `resignRoot()` artifacts that matter, then revoke the old key.
- **Encryption keys:** seal new data to the new key, then migrate stored envelopes with `rewrap()`
  (if the old key was not exposed) or `reseal()` (if it might have been); see
  [Migrating encrypted records](/counterpoise/guides/migrating-encrypted-records/).

## Custody

Key files are private keys in plain JSON. The CLI writes them owner-only (`0600` on POSIX) and never
prints them, but files are still not a vault. Keep production keys in a KMS or HSM.
