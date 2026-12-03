---
title: Installation
description: Install the counterpoise package and CLI, and check that your runtime has native post-quantum algorithms.
---

## The package

```bash
npm install counterpoise
```

counterpoise has no runtime dependencies. It needs Node.js 24.7 or later, whose bundled OpenSSL 3.5+
provides `ML-KEM`, `ML-DSA` and `SLH-DSA` in `node:crypto`. The package is ESM only:

```ts
import { Keyring, POLICY_PRESETS, sign, verify } from 'counterpoise';
```

The JSON Schema for [policy documents](/counterpoise/reference/policy-documents/) is published with
the package:

```ts
import schema from 'counterpoise/schema/cp-policy-v1.schema.json' with { type: 'json' };
```

## Check your runtime

```bash
npx counterpoise algorithms
```

This prints the algorithm registry. If Node.js lacks native post-quantum support,
`NodeCryptoProvider` throws:

```text
Counterpoise requires Node.js >= 24.7 (tested on 24 LTS and 26) with native ML-KEM/ML-DSA/SLH-DSA support in node:crypto.
```

On older runtimes or in browsers, pass a custom [`CryptoProvider`](/counterpoise/guides/kms-provider/)
backed by another implementation.

## The CLI

The package installs a `counterpoise` command. It generates keys, inspects artifacts, signs and
verifies release batches, and acts as a CI policy gate:

```bash
npx counterpoise policies
npx counterpoise keygen --alg ml-dsa-87 --id release-2026 --out keys.json --public-out keys.pub.json
npx counterpoise policy-check artifact.json --policy multi-family-hedged
```

See the [CLI reference](/counterpoise/reference/cli/) for every command.

## Keys in production

The bundled `Keyring` keeps keys in memory and exports them as JSON. That suits tests, demos and
the CLI. In production, keep private keys in a KMS or HSM and give counterpoise a `CryptoProvider`
that signs and decapsulates through it; see
[Using a KMS or HSM](/counterpoise/guides/kms-provider/).
