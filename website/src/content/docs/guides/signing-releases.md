---
title: Signing a release
description: Batch-sign a release directory with ML-DSA-87 and SLH-DSA from the CLI, publish the proofs, and verify downloads.
---

This guide signs every file in `./dist` with one `ML-DSA-87 + SLH-DSA-128s` root signature and
verifies them, first all at once and then one file at a time. It uses the CLI; the same steps are
available as `signBatch()`, `verifyRoot()` and `verifyInclusion()` in code.

## 1. Generate keys

`keygen` writes one key per file, owner-only, and never prints private keys:

```bash
npx counterpoise keygen --alg ml-dsa-87 --id release-mldsa87-2026 --out mldsa.json
npx counterpoise keygen --alg slh-dsa-sha2-128s --id release-slh128s-2026 --out slh.json
```

Combine them into one private key file for signing, and one public file to publish:

```bash
node -e '
const fs = require("fs");
const keys = ["mldsa.json", "slh.json"].map((f) => JSON.parse(fs.readFileSync(f, "utf8")));
const publicKeys = keys.flatMap((k) => k.publicKeys);
fs.writeFileSync("release-keys.json", JSON.stringify({ publicKeys, privateKeys: keys.flatMap((k) => k.privateKeys) }, null, 2), { mode: 0o600, flag: "wx" });
fs.writeFileSync("release-keys.pub.json", JSON.stringify({ publicKeys }, null, 2));
'
```

Keep `release-keys.json` in your secret store, not the repository. Publish
`release-keys.pub.json` wherever verifiers fetch keys.

## 2. Sign the directory

```bash
npx counterpoise sign-batch ./dist \
  --keys release-keys.json \
  --policy multi-family-hedged \
  --out-dir ./signed \
  --context release.v2.0.0 \
  --split-proofs
```

This writes:

| File | Contents |
| :--- | :--- |
| `signed/root.cp.sig.json` | The one signed Merkle root (about 17 KB with these algorithms) |
| `signed/proofs.cp.json` | Every inclusion proof, keyed by item ID |
| `signed/proofs/<item>.cp.proof.json` | One proof per file, with `--split-proofs` |

Item IDs are file paths relative to the directory you sign (`nested/b.bin`). Absolute paths, `..`
segments and backslashes are rejected. `--out-dir` is skipped if it sits inside the signed
directory.

Use a `context` that names the release. Verifiers check it, so a root signed for `v2.0.0` can't be
presented as `v2.0.1`.

## 3. Verify everything

```bash
npx counterpoise verify-batch ./dist \
  --root signed/root.cp.sig.json \
  --proofs signed/proofs.cp.json \
  --keys release-keys.pub.json \
  --policy multi-family-hedged \
  --context release.v2.0.0
```

The root is verified once; each file then costs a few hashes. The command exits non-zero if any
file fails, if a file is missing, if an item ID would escape the directory, or if the number of
proofs differs from the size the root commits to.

## 4. Verify one download

A user who downloads a single file needs the file, its proof, the root and the public keys:

```bash
npx counterpoise verify-batch app-linux-arm64.tar.gz \
  --item app-linux-arm64.tar.gz \
  --root root.cp.sig.json \
  --proofs app-linux-arm64.tar.gz.cp.proof.json \
  --keys release-keys.pub.json \
  --policy multi-family-hedged \
  --context release.v2.0.0
```

`--item` must be the item ID the file was signed under; it is part of the leaf hash.

## 5. When the policy changes

If verifiers move to `hash-only-emergency`, the same root keeps verifying on its `SLH-DSA`
signature and is flagged for re-signing:

```bash
npx counterpoise policy-check signed/root.cp.sig.json --policy hash-only-emergency
# "allowed": true, "recommendedAction": "resign", warning DISTRUSTED_ALGORITHM for ml-dsa-87
```

Re-sign the root in code with `resignRoot()`; every published proof stays valid. See
[Batch signing](/counterpoise/concepts/batch-signing/#changing-policy-without-touching-proofs).

## In CI

Signing belongs in a release job with access to the private key file; verifying belongs in any job
that consumes the artifacts. To gate on a policy your security team keeps in version control, pass
`--policy-file` instead of `--policy`; see [Policy files in CI](/counterpoise/guides/policy-files-in-ci/).
