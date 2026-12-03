---
title: Authenticated messages
description: Send encrypted messages whose recipients can verify the sender, with sealAuthenticated() and openAuthenticated().
---

A plain `seal()` envelope proves nothing about who made it: anyone with the recipients' public keys
can create one. When a recipient must know the sender, for example for payment instructions,
webhooks between services or signed configuration, use `sealAuthenticated()`.

## Sending

```ts
import { sealAuthenticated } from 'counterpoise';

const envelope = await sealAuthenticated(message, {
  recipients: [bobP384.publicKey, bobMlKem1024.publicKey],
  signers: [aliceMlDsa87.privateKey, aliceSlh128f.privateKey],
  policy: POLICY_PRESETS['multi-family-hedged'],
  context: 'payments.v1',
});
```

The sender signs the message together with the list of recipients (grant IDs, key IDs and a hash of
each recipient public key), then seals the signature and message as an ordinary `cp.env.v1`
envelope. Only recipients can see who sent it.

- `signers` use the `signing` rules of `signingPolicy` (defaults to `policy`).
- Recipients use the `encryption` rules of `policy`.
- Multiple grants work the same way: pass `grants: [{ grantId, recipients }, …]`.

## Receiving

```ts
import { openAuthenticated } from 'counterpoise';

const result = await openAuthenticated(envelope, {
  resolveKey: bobKeyring,        // Bob's private keys
  senderKeys: trustedSenders,    // public keys Bob accepts as senders
  policy: POLICY_PRESETS['multi-family-hedged'],
  expectedContext: 'payments.v1',
});
result.plaintext;      // the message
result.senderKeyIds;   // [ 'alice-mldsa87', 'alice-slh128f' ]
```

`openAuthenticated()` accepts the message only if all of these hold:

1. The envelope opens under `policy` (the `decryption` rules).
2. The envelope's recipients are exactly the ones the sender signed for.
3. The opener's own public keys match the hashes the sender committed to.
4. The sender's signature verifies against `senderKeys` under `senderPolicy` (defaults to `policy`,
   using its `verification` rules).

Otherwise it throws: `CounterpoiseCryptoError` for a bad or missing signature, mismatched
recipients or a plain `seal()` envelope, and `CounterpoisePolicyError` when the sender's algorithms
or keys fail policy, for example a revoked sender key.

## Why the recipient list is signed

With plain sign-then-encrypt, Bob could decrypt Alice's signed message "pay 10,000 to Bob" and
re-encrypt it to Carol. Carol would see a valid signature from Alice and believe Alice wrote to
her. This is called surreptitious forwarding. Because Alice's signature covers the recipient list,
the forwarded envelope names Carol's keys while the signature names Bob's, and Carol's
`openAuthenticated()` rejects it. Reusing Bob's key IDs doesn't help, because the public-key hashes
differ.

## Limits

- **Not deniable.** A recipient can show the signed message to others as proof that the sender
  wrote it to that recipient set.
- **Co-recipients share the data key.** In a multi-grant envelope, each recipient can read the
  message; the signature tells them who else it was addressed to.
- **Rewrapping breaks authentication.** `rewrap()` or `reseal()` by anyone other than the sender
  changes the recipients. The sender must call `sealAuthenticated()` again.
- **Outer metadata.** The envelope's `createdAt` and `policyId` are not authenticated. The inner
  signature's `createdAt` is signed but is whatever the sender wrote.

The construction is specified in
[SPEC.md §6.5](https://github.com/gregmking/counterpoise/blob/main/SPEC.md#65-sender-authenticated-envelopes-sealauthenticated--openauthenticated-v04).
