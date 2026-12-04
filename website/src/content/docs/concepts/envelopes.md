---
title: Envelopes
description: Hybrid cp.env.v1 envelopes, the KEM combiner, grants, rewrap versus reseal, and sender authentication.
---

`seal()` encrypts a payload into a `cp.env.v1` envelope that one or more recipients can open.

```ts
const envelope = await seal(record, {
  recipients: [p384.publicKey, mlKem1024.publicKey], // one grant, both KEMs required
  policy,
  context: 'records.v1',
});
const { plaintext } = await open(envelope, { resolveKey: keyring, policy, expectedContext: 'records.v1' });
```

## Structure

- A random 256-bit **data key** (DEK) encrypts the payload once with `AES-256-GCM`. The payload's
  associated data binds the format version, `context`, AEAD and KDF.
- Each **grant** wraps the DEK for one recipient (or one set of recipient keys). A grant has one or
  more KEM **components**: an ML-KEM ciphertext, or an ephemeral public key for `ECDH P-384` or
  `X25519`.
- An envelope can carry several grants (`grants: [{ grantId, recipients }, …]`), for example one per
  team or one per region. They share the same DEK and ciphertext.

```json
{
  "v": "cp.env.v1", "context": "records.v1", "policyId": "…", "createdAt": "…",
  "aead": "aes-256-gcm", "kdf": "hkdf-sha384",
  "grants": [{
    "grantId": "primary",
    "components": [
      { "keyId": "kem-p384-2026", "alg": "ecdh-p384", "enc": "base64url…" },
      { "keyId": "kem-mlkem1024-2026", "alg": "ml-kem-1024", "enc": "base64url…" }
    ],
    "wrapNonce": "…", "wrappedDek": "…", "wrapTag": "…"
  }],
  "nonce": "…", "ciphertext": "…", "tag": "…"
}
```

## The KEM combiner

A grant's key-encryption key comes from **every** component's shared secret:

```text
Salt = SHA3-256("counterpoise.kem.v1" || 0x00 || LP(context) || LP(grantId) || U32BE(n)
                || for each component, sorted by (alg, keyId): LP(alg) || LP(keyId) || LP(pk) || LP(enc))
KEK  = HKDF-SHA-384(IKM = ss_1 || … || ss_n, Salt, Info = "counterpoise.kek.v1" || LP(aead) || LP(context) || LP(grantId))
wrappedDek = AES-256-GCM(KEK, DEK, AAD = Salt)
```

An attacker must recover every shared secret to derive the KEK, so `ECDH P-384 + ML-KEM-1024` stays
safe if either survives. Because the salt binds each component's public key and ciphertext, and is
the wrap's associated data, stripping a component, swapping a key or flipping one bit of an ML-KEM
ciphertext makes the unwrap fail.

The combiner follows the ciphertext- and public-key-binding structure of X-Wing, Chempat and the
LAMPS composite KEM, generalized to any sorted set of KEMs. It has not had a formal IND-CCA2 proof;
see the [SPEC note](https://github.com/gregmking/counterpoise/blob/main/SPEC.md#62-multi-family-kem-combiner-kek-derivation).

## Opening

`open()` finds the grants the caller holds every private key for, previews each against the
`decryption` rules, tries the best one first, and enforces the policy **before** decrypting the
payload. A grant the policy rejects throws `CounterpoisePolicyError` and releases nothing. The
result carries `plaintext`, `matchedGrantId`, `context` and the policy evaluation.

## Rewrap is not reseal

Stored envelopes eventually need new grants: a key rotates, a recipient is added, or a KEM falls
out of favor. There are two operations:

| | `rewrap()` | `reseal()` |
| :--- | :--- | :--- |
| New DEK | No | Yes |
| Re-encrypts the payload | No | Yes |
| Cost | Small: only grants change | Full decrypt and encrypt |
| Use when | A trusted quantum-resistant component already protects the DEK: rotating keys, adding recipients, dropping a classical grant | No trusted quantum-resistant component protected the DEK (a classical-only grant) |

Neither operation protects a copy an adversary already recorded. If they stored an envelope
protected only by `X25519` and later break it, they recover the DEK and the plaintext, whatever you
do afterwards. What the two operations change is what *future* copies depend on: `rewrap()` keeps
the DEK, so new copies still share a key with the old classical grant; `reseal()` re-encrypts under
a fresh DEK and nonce, so later versions of the record share nothing with it.

`needsUpgrade(envelope, policy)` picks for you: `rewrap` if a trusted quantum-resistant component
still protects the grant, `reseal` if none does. See
[Migrating encrypted records](/counterpoise/guides/migrating-encrypted-records/).

## Sender authentication

A plain `seal()` envelope is anonymous, like HPKE base mode: anyone with the recipients' public
keys can create one, and its `createdAt` and `policyId` are not authenticated.

`sealAuthenticated()` adds sender authentication by signing the payload together with the full
recipient list, then sealing that signed frame as an ordinary `cp.env.v1` envelope.
`openAuthenticated()` checks the signature against the sender keys you trust **and** checks that the
envelope's recipients are exactly the ones the sender signed for. That stops a recipient from
decrypting a signed message and re-sealing it to someone else as if the sender had written to them.
See [Authenticated messages](/counterpoise/guides/authenticated-messages/).

## Limits

- Every post-quantum KEM in OpenSSL today is `module-lattice`, so envelopes have one
  quantum-resistant class. `ECDH P-384 + ML-KEM-1024` hedges a classical break of ML-KEM only.
- Co-recipients in one envelope share the DEK.
- Envelopes protect data at rest and in application messages. They do not replace TLS or SSH.
