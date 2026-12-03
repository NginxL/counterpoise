---
title: Using a KMS or HSM
description: Keep private keys in a KMS or HSM by writing a CryptoProvider that signs and decapsulates by key ID.
---

counterpoise never needs raw private keys. Every asymmetric operation goes through a
`CryptoProvider`, and the two that use a private key, `sign()` and `decapsulate()`, receive the
`keyId` and may return a Promise. A provider can therefore forward them to AWS KMS, GCP Cloud KMS,
Azure Key Vault, Vault Transit or a PKCS#11 bridge, while the policy engine, transcripts and KEM
combiner stay in your process.

Check that your KMS supports the algorithms you need (ML-DSA, SLH-DSA, ML-KEM, ECDH P-384) before
designing around it; support varies by vendor.

## The interface

```ts
interface CryptoProvider {
  readonly name: string;
  generateKeyPair(alg, keyId?): KeyPair;
  sign(alg, transcript, privateKeyDer, keyId?): Uint8Array | Promise<Uint8Array>;
  verify(alg, transcript, publicKeyDer, signature): boolean | Promise<boolean>;
  encapsulate(alg, recipientPublicKeyDer): EncapsulateResult | Promise<EncapsulateResult>;
  decapsulate(alg, recipientPrivateKeyDer, enc, keyId?): Uint8Array | Promise<Uint8Array>;
  // Local and synchronous: the data key and key-encryption key never leave the process.
  sha3_256(data): Uint8Array;
  hkdfSha384(ikm, salt, info, length): Uint8Array;
  aes256GcmSeal(key, nonce, plaintext, aad): { ciphertext, tag };
  aes256GcmOpen(key, nonce, ciphertext, tag, aad): Uint8Array;
  randomBytes(length): Uint8Array;
}
```

## A KMS-backed provider

Delegate the private-key operations and reuse `NodeCryptoProvider` for everything else:

```ts
import { NodeCryptoProvider, type CryptoProvider } from 'counterpoise';

class KmsProvider implements CryptoProvider {
  readonly name = 'kms';
  private readonly local = new NodeCryptoProvider();
  private readonly kms: MyKmsClient;

  constructor(kms: MyKmsClient) {
    this.kms = kms;
  }

  generateKeyPair(): never {
    throw new Error('Create keys inside the KMS');
  }

  async sign(alg, transcript, _privateKeyDer, keyId) {
    if (!keyId) throw new Error('KMS sign needs a keyId');
    return this.kms.sign({ keyId, alg, message: transcript });
  }

  async decapsulate(alg, _privateKeyDer, enc, keyId) {
    if (!keyId) throw new Error('KMS decapsulate needs a keyId');
    return this.kms.decapsulate({ keyId, alg, ciphertext: enc });
  }

  verify = this.local.verify.bind(this.local);
  encapsulate = this.local.encapsulate.bind(this.local);
  sha3_256 = this.local.sha3_256.bind(this.local);
  hkdfSha384 = this.local.hkdfSha384.bind(this.local);
  aes256GcmSeal = this.local.aes256GcmSeal.bind(this.local);
  aes256GcmOpen = this.local.aes256GcmOpen.bind(this.local);
  randomBytes = this.local.randomBytes.bind(this.local);
}
```

`sign` must sign the transcript bytes it is given, exactly as `node:crypto` would for that
algorithm, so that `NodeCryptoProvider.verify` accepts the result.

## Key handles

The application holds **handles**: private-key records whose `privateKeyDer` is empty.

```ts
const publicKeyDer = await kms.getPublicKey('kms://prod/sig-mldsa87'); // SPKI DER
const handle = { keyId: 'kms://prod/sig-mldsa87', alg: 'ml-dsa-87', privateKeyDer: new Uint8Array(0), publicKeyDer };

const bundle = await sign(payload, { signers: [handle, slhHandle], policy, provider: kmsProvider });
```

Opening works the same way: give `open()` a resolver that returns handles, and pass the provider.
`decapsulate` receives the handle's `keyId`. The opener needs `publicKeyDer` on each handle,
because the KEM combiner binds recipient public keys.

## Who needs the KMS

| Operation | Needs the KMS? |
| :--- | :--- |
| `sign`, `signBatch`, `resign`, `resignRoot`, `sealAuthenticated` (signing) | Yes |
| `open`, `rewrap`, `reseal` (reading), `openAuthenticated` | Yes |
| `verify`, `verifyRoot`, `verifyInclusion` | No, public keys only |
| `seal` | No, recipients' public keys only |

Verifiers and senders can use the default provider anywhere.

## A runnable example

[`examples/custom-kms-provider.ts`](https://github.com/gregmking/counterpoise/blob/main/examples/custom-kms-provider.ts)
simulates a remote KMS behind an async request function with network latency. It signs with two
KMS-held keys, verifies offline, seals to KMS-held KEM keys and decapsulates through the KMS. Run
it with `npm run demo:kms` in the repository.

## Other providers

The same interface fits a runtime without native post-quantum support (for example, a WebAssembly
implementation in a browser), or a FIPS-validated module. Pass it as `provider` to each call, or to
`new Keyring(provider)` for key generation.
