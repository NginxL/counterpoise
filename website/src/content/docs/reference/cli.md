---
title: CLI
description: Every counterpoise command, its options and its exit codes.
---

The package installs `counterpoise`. Run it with `npx counterpoise <command>`.

Commands that judge artifacts take a **policy**: either `--policy <preset>` or
`--policy-file <policy.json>` (a [policy document](/counterpoise/reference/policy-documents/)).
Exactly one is required. Commands print JSON to stdout and errors to stderr. They exit 0 on success
and 1 on failure, including when an artifact is valid but the policy rejects it.

## algorithms

```bash
counterpoise algorithms
```

Prints the algorithm registry as a table: ID, kind, family, assumption class, quantum resistance,
NIST category, CNSA 2.0 status and approximate size. See
[Algorithms](/counterpoise/reference/algorithms/).

## policies

```bash
counterpoise policies
```

Lists the built-in presets with their IDs, modes and descriptions.

## policy-export

```bash
counterpoise policy-export <preset> [--out <policy.json>] [--force]
```

Writes a preset as a standalone `cp.policy.v1` document, to stdout or to `--out`. It won't overwrite
an existing file without `--force`. Use it as the starting point for a
[policy file](/counterpoise/guides/policy-files-in-ci/).

## keygen

```bash
counterpoise keygen --alg <algorithm> --out <private-keys.json> [--id <keyId>] [--public-out <public-keys.json>] [--force]
```

Generates one key pair.

- `--out` is required. It receives `{ publicKeys, privateKeys }`, created with owner-only
  permissions (`0600`) on POSIX. On Windows, the file inherits the folder's permissions.
- Private keys are never printed.
- `--public-out` also writes `{ publicKeys }`, safe to share.
- Existing files are not overwritten unless `--force` is given.
- Without `--id`, a key ID is generated.

## inspect

```bash
counterpoise inspect <artifact.json>
```

Describes a `cp.sig.v1` bundle or `cp.env.v1` envelope without verifying it: version, mode, context,
declared policy, size, algorithms, families, assumption classes, and whether it includes
quantum-resistant and CNSA 2.0 algorithms.

## policy-check

```bash
counterpoise policy-check <artifact.json> (--policy <preset> | --policy-file <policy.json>)
```

Evaluates an artifact's declared algorithms against a policy without verifying signatures or
decrypting. Signature bundles use the `verification` rules and envelopes the `decryption` rules.
Prints `{ evaluation, upgrade: { upgrade, action } }`. Exits 1 if the policy would not allow the
artifact. Use it to inventory stored artifacts or plan a migration.

## verify

```bash
counterpoise verify <payload-file> <bundle.json> --keys <public-keys.json> <policy> --context <ctx>
```

Verifies a direct `cp.sig.v1` bundle over a file. `--keys` accepts a key file
(`{ publicKeys: [...] }`) or a bare array. Prints the full verify result. `--context` is
required and must match the context the bundle was signed under.

## sign-batch

```bash
counterpoise sign-batch <file-or-dir...> --keys <private-keys.json> <policy> --out-dir <dir> --context <ctx> [--split-proofs]
```

Signs files with one Merkle root signature using every signing key in `--keys`.

- **Item IDs** are POSIX paths relative to each directory target, or relative to the working
  directory for file targets. IDs that are empty, absolute, contain backslashes, or have empty,
  `.` or `..` segments are rejected, so a file outside the working directory can't be signed by
  path. `.git` directories and the output directory are skipped.
- **Output:** `<out-dir>/root.cp.sig.json` and `<out-dir>/proofs.cp.json`. With `--split-proofs`,
  also `<out-dir>/proofs/<itemId>.cp.proof.json`, checked to stay inside `<out-dir>/proofs`.
- **Prints:** tree size, root digest, output paths and algorithms.

## verify-batch

```bash
counterpoise verify-batch <dir-or-file> --root <root.cp.sig.json> --proofs <proofs.cp.json> --keys <public-keys.json> <policy> --context <ctx> [--item <itemId>]
```

Verifies the root signature under the policy, then the inclusion proofs.

- **Directory mode:** each item ID in the proof manifest is resolved inside the directory (IDs that
  would escape it fail). The command fails if any file fails, is missing, or if the manifest's
  entry count differs from the tree size the root commits to.
- **Single-file mode (`--item`):** checks one file against one proof. `--proofs` can be the
  manifest or a single `cp.proof.v1` file.

## bench

```bash
counterpoise bench
```

A quick benchmark of signing, batch signing and envelope profiles on this machine (1 KiB payload).
The repository's `npm run bench` produces the full tables.
