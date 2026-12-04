#!/usr/bin/env node
import { chmodSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, posix, relative, resolve, sep } from "node:path";
import {
  ALGORITHM_REGISTRY,
  Keyring,
  POLICY_PRESETS,
  evaluateArtifact,
  inspect,
  isKnownAlgorithm,
  isSigAlgorithm,
  needsUpgrade,
  parsePolicyDocument,
  policyToDocument,
  open,
  seal,
  sign,
  signBatch,
  verify,
  verifyInclusionWithVerifiedRoot,
  verifyRoot,
  type BatchItem,
  type BuiltinPolicyPresetName,
  type CounterpoiseArtifact,
  type CryptoPolicy,
  type EncryptedEnvelope,
  type MerkleInclusionProof,
  type MerkleRootBundle,
  type PrivateKeyRecord,
  type SerializedPrivateKeyRecord,
  type SerializedPublicKeyRecord,
  type SigAlgorithmId,
  type SignatureBundle,
} from "../index.js";

function usage(): string {
  return `counterpoise — policy-driven, assumption-diverse cryptographic agility

Usage:
  counterpoise algorithms
  counterpoise policies
  counterpoise policy-export <preset> [--out <policy.json>]
  counterpoise keygen --alg <algorithm> --out <private-keys.json> [--id <keyId>] [--public-out <public-keys.json>] [--force]
  counterpoise inspect <artifact.json>
  counterpoise policy-check <artifact.json> <policy>
  counterpoise verify <payload-file> <bundle.json> --keys <public-keys.json> <policy> --context <ctx>
  counterpoise sign-batch <file-or-dir...> --keys <private-keys.json> <policy> --out-dir <dir> --context <ctx> [--split-proofs]
  counterpoise verify-batch <dir-or-file> --root <root.cp.sig.json> --proofs <proofs.cp.json> --keys <public-keys.json> <policy> --context <ctx> [--item <itemId>]
  counterpoise bench

<policy> is either --policy <preset> or --policy-file <policy.json> (a cp.policy.v1 document;
see schema/cp-policy-v1.schema.json). Exactly one is required.

--context names what an artifact is for (for example release.v2). sign-batch binds it into
the signature, and verify / verify-batch refuse artifacts signed under any other context.

keygen writes private keys only to a file, created with owner-only permissions (0600 on POSIX)
and never overwriting an existing file unless --force is given.

Presets: ${Object.keys(POLICY_PRESETS).join(", ")}
`;
}

function parseFlags(args: readonly string[]): {
  positional: string[];
  flags: Map<string, string>;
} {
  const positional: string[] = [];
  const flags = new Map<string, string>();
  for (let i = 0; i < args.length; i++) {
    const token = args[i]!;
    if (token.startsWith("--")) {
      const eq = token.indexOf("=");
      if (eq !== -1) {
        flags.set(token.slice(2, eq), token.slice(eq + 1));
      } else {
        const next = args[i + 1];
        if (next === undefined || next.startsWith("--")) {
          flags.set(token.slice(2), "true");
        } else {
          flags.set(token.slice(2), next);
          i++;
        }
      }
    } else {
      positional.push(token);
    }
  }
  return { positional, flags };
}

function resolvePreset(name: string | undefined): CryptoPolicy {
  if (!name || !Object.hasOwn(POLICY_PRESETS, name)) {
    throw new Error(
      `Unknown or missing --policy preset "${name ?? ""}". Valid presets: ${Object.keys(POLICY_PRESETS).join(", ")}`,
    );
  }
  return POLICY_PRESETS[name as BuiltinPolicyPresetName];
}

/** --context is required wherever an artifact is signed or checked; a bare flag is an error. */
function requireContextFlag(flags: Map<string, string>): string {
  const context = flags.get("context");
  if (context === undefined || context === "true") {
    throw new Error(
      "--context <ctx> is required: it names what the artifact is for (for example release.v2) and is checked on verify",
    );
  }
  return context;
}

/** Resolve --policy <preset> or --policy-file <cp.policy.v1 JSON>; exactly one must be given. */
function resolvePolicy(flags: Map<string, string>): CryptoPolicy {
  const preset = flags.get("policy");
  const file = flags.get("policy-file");
  if (preset !== undefined && file !== undefined) {
    throw new Error("Give either --policy <preset> or --policy-file <policy.json>, not both");
  }
  if (file === undefined) return resolvePreset(preset);
  if (file === "true") throw new Error("--policy-file needs a path to a cp.policy.v1 JSON document");
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(file, "utf8"));
  } catch (err) {
    throw new Error(
      `Could not read policy file ${file}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  return parsePolicyDocument(parsed);
}

/**
 * Batch item IDs become file paths (split-proof sidecars, verify-batch lookups), so they
 * must be plain relative POSIX paths: no absolute paths, drive letters, backslashes,
 * empty, "." or ".." segments, or control characters.
 */
function assertSafeItemId(itemId: string): void {
  const problem =
    itemId.length === 0
      ? "is empty"
      : /[\u0000-\u001f\u007f]/.test(itemId)
        ? "contains control characters"
        : itemId.includes("\\")
          ? "contains a backslash"
          : itemId.startsWith("/") || /^[A-Za-z]:/.test(itemId)
            ? "is an absolute path"
            : itemId.split("/").some((seg) => seg === "" || seg === "." || seg === "..")
              ? 'contains an empty, "." or ".." path segment'
              : undefined;
  if (problem !== undefined) {
    throw new Error(
      `Batch item ID ${JSON.stringify(itemId)} ${problem}. Item IDs must be relative paths inside ` +
        "the signed tree; sign files from a directory target or run from a parent directory.",
    );
  }
}

function isInside(parent: string, child: string): boolean {
  const rel = relative(parent, child);
  return rel !== "" && !rel.startsWith("..") && !isAbsolute(rel);
}

/** Write a secret file owner-only, refusing to clobber an existing file unless forced. */
function writeSecretFile(path: string, contents: string, force: boolean): void {
  try {
    writeFileSync(path, contents, { encoding: "utf8", mode: 0o600, flag: force ? "w" : "wx" });
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "EEXIST") {
      throw new Error(`${path} already exists; refusing to overwrite private keys (pass --force to replace it)`);
    }
    throw err;
  }
  // mode only applies when the file is created; tighten an overwritten file too.
  if (process.platform !== "win32") chmodSync(path, 0o600);
}

function toPosixPath(p: string): string {
  return p.split(sep).join(posix.sep);
}

function collectBatchFiles(targets: readonly string[], excludeDir?: string): BatchItem[] {
  const excludedAbs = excludeDir ? resolve(excludeDir) : undefined;
  const items: BatchItem[] = [];

  function walk(absPath: string, baseDir: string): void {
    if (excludedAbs && (absPath === excludedAbs || absPath.startsWith(excludedAbs + sep))) {
      return;
    }
    const st = statSync(absPath);
    if (st.isDirectory()) {
      for (const entry of readdirSync(absPath, { withFileTypes: true })) {
        if (entry.name === ".git") continue;
        walk(resolve(absPath, entry.name), baseDir);
      }
      return;
    }
    if (st.isFile()) {
      const rel = toPosixPath(relative(baseDir, absPath));
      items.push({
        itemId: rel,
        payload: readFileSync(absPath),
      });
    }
  }

  for (const target of targets) {
    const abs = resolve(target);
    const st = statSync(abs);
    if (st.isDirectory()) {
      walk(abs, abs);
    } else if (st.isFile()) {
      items.push({
        itemId: toPosixPath(relative(process.cwd(), abs)),
        payload: readFileSync(abs),
      });
    }
  }

  return items;
}

async function runBench(): Promise<void> {
  const payload = Buffer.alloc(1024, 0x42);
  const ring = new Keyring();
  const ed = ring.generate("ed25519", "bench-ed25519");
  const p384Sig = ring.generate("ecdsa-p384", "bench-p384-sig");
  const mldsa65 = ring.generate("ml-dsa-65", "bench-mldsa65");
  const mldsa87 = ring.generate("ml-dsa-87", "bench-mldsa87");
  const slh128s = ring.generate("slh-dsa-sha2-128s", "bench-slh128s");
  const slh128f = ring.generate("slh-dsa-sha2-128f", "bench-slh128f");

  const x25519 = ring.generate("x25519", "bench-x25519");
  const p384Kem = ring.generate("ecdh-p384", "bench-p384-kem");
  const mlkem768 = ring.generate("ml-kem-768", "bench-mlkem768");
  const mlkem1024 = ring.generate("ml-kem-1024", "bench-mlkem1024");

  const permissive: CryptoPolicy = POLICY_PRESETS["legacy-2025"];

  console.log(`\nCounterpoise Quick Benchmark (Node ${process.version}, OpenSSL ${process.versions.openssl}, 1 KiB payload)\n`);

  const sigCases = [
    { name: "Ed25519 (legacy ecc-256)", signers: [ed.privateKey], iters: 50 },
    { name: "ECDSA P-384 (stopgap)", signers: [p384Sig.privateKey], iters: 50 },
    { name: "ML-DSA-65 (FIPS 204 L3)", signers: [mldsa65.privateKey], iters: 30 },
    { name: "ML-DSA-87 (CNSA 2.0 L5)", signers: [mldsa87.privateKey], iters: 30 },
    { name: "ML-DSA-87 + SLH-DSA-128f (hedged fast)", signers: [mldsa87.privateKey, slh128f.privateKey], iters: 5 },
    { name: "ML-DSA-87 + SLH-DSA-128s (hedged small)", signers: [mldsa87.privateKey, slh128s.privateKey], iters: 2 },
  ];

  console.log("Signing Profiles:");
  for (const c of sigCases) {
    const t0 = performance.now();
    let bundle!: SignatureBundle;
    for (let i = 0; i < c.iters; i++) {
      bundle = await sign(payload, { signers: c.signers, policy: permissive, context: "bench" });
    }
    const ms = (performance.now() - t0) / c.iters;
    const bytes = Buffer.byteLength(JSON.stringify(bundle), "utf8");
    console.log(`  ${c.name.padEnd(42)} | ${ms.toFixed(2).padStart(7)} ms/sign | ${String(bytes).padStart(6)} B`);
  }

  const batchItems: BatchItem[] = Array.from({ length: 100 }, (_, i) => ({
    itemId: `artifact-${String(i).padStart(3, "0")}.bin`,
    payload: Buffer.from(`release-artifact-${i}`),
  }));
  const tb0 = performance.now();
  const batch = await signBatch(batchItems, {
    signers: [mldsa87.privateKey, slh128s.privateKey],
    policy: POLICY_PRESETS["multi-family-hedged"],
    context: "bench.batch",
  });
  const batchMs = performance.now() - tb0;
  const rootBytes = Buffer.byteLength(JSON.stringify(batch.rootBundle), "utf8");
  const sampleProofBytes = Buffer.byteLength(
    JSON.stringify(batch.proofs["artifact-000.bin"]),
    "utf8",
  );
  console.log(
    `  ${"Merkle batch x100 (ML-DSA-87+SLH-128s)".padEnd(42)} | ${batchMs.toFixed(2).padStart(7)} ms total | ${rootBytes} B root + ~${sampleProofBytes} B/proof`,
  );

  const envCases = [
    { name: "X25519 (legacy ecc-256)", recipients: [x25519.publicKey], iters: 50 },
    { name: "ECDH P-384 (stopgap)", recipients: [p384Kem.publicKey], iters: 50 },
    { name: "ML-KEM-768 (FIPS 203 L3)", recipients: [mlkem768.publicKey], iters: 50 },
    { name: "ML-KEM-1024 (CNSA 2.0 L5)", recipients: [mlkem1024.publicKey], iters: 50 },
    { name: "ECDH P-384 + ML-KEM-1024 (hedged)", recipients: [p384Kem.publicKey, mlkem1024.publicKey], iters: 50 },
  ];

  console.log("\nEnvelope Encryption Profiles (1 KiB payload):");
  for (const c of envCases) {
    const t0 = performance.now();
    let env!: EncryptedEnvelope;
    for (let i = 0; i < c.iters; i++) {
      env = await seal(payload, { recipients: c.recipients, policy: permissive, context: "bench" });
    }
    const ms = (performance.now() - t0) / c.iters;
    const bytes = Buffer.byteLength(JSON.stringify(env), "utf8");
    console.log(`  ${c.name.padEnd(42)} | ${ms.toFixed(2).padStart(7)} ms/seal | ${String(bytes).padStart(6)} B`);
  }

  void open;
}

async function main(): Promise<void> {
  const [, , cmd, ...rest] = process.argv;
  if (!cmd || cmd === "-h" || cmd === "--help") {
    console.log(usage());
    return;
  }

  const { positional, flags } = parseFlags(rest);

  switch (cmd) {
    case "algorithms": {
      const rows = Object.values(ALGORITHM_REGISTRY).map((a) => ({
        id: a.id,
        kind: a.kind,
        family: a.family,
        assumptionClass: a.assumptionClass,
        pq: a.quantumResistant,
        nist: a.nistSecurityLevel,
        cnsa2: a.cnsa2Approved,
        approxBytes: a.approxOutputBytes,
      }));
      console.table(rows);
      return;
    }

    case "policies": {
      for (const [name, p] of Object.entries(POLICY_PRESETS)) {
        console.log(`${name} (${p.id}) [${p.mode}]`);
        if (p.description) console.log(`  ${p.description}`);
      }
      return;
    }

    case "keygen": {
      const alg = flags.get("alg");
      if (!alg || !isKnownAlgorithm(alg)) {
        throw new Error(
          `Invalid or missing --alg. Supported: ${Object.keys(ALGORITHM_REGISTRY).join(", ")}`,
        );
      }
      const outPath = flags.get("out");
      if (!outPath || outPath === "true") {
        throw new Error(
          "keygen requires --out <private-keys.json>: private keys are never printed to stdout " +
            "(terminal scrollback and CI logs leak them). Use --public-out to also write a shareable public-key file.",
        );
      }
      const publicOut = flags.get("public-out");
      if (publicOut === "true") throw new Error("--public-out needs a path");
      if (publicOut !== undefined && resolve(publicOut) === resolve(outPath)) {
        throw new Error("--public-out must differ from --out");
      }
      const force = flags.get("force") === "true";
      const ring = new Keyring();
      const kp = ring.generate(alg, flags.get("id"));
      const out = {
        publicKeys: ring.exportPublicKeys(),
        privateKeys: ring.exportPrivateKeys(),
      };
      writeSecretFile(outPath, JSON.stringify(out, null, 2) + "\n", force);
      if (publicOut !== undefined) {
        writeFileSync(publicOut, JSON.stringify({ publicKeys: out.publicKeys }, null, 2) + "\n", {
          encoding: "utf8",
          flag: force ? "w" : "wx",
        });
      }
      console.log(
        `Generated ${kp.alg} key "${kp.keyId}" -> ${outPath} (owner-only)` +
          (publicOut !== undefined ? `; public key -> ${publicOut}` : ""),
      );
      return;
    }

    case "policy-export": {
      const name = positional[0];
      const doc = policyToDocument(resolvePreset(name));
      const text = JSON.stringify({ $schema: "https://github.com/gregmking/counterpoise/blob/main/schema/cp-policy-v1.schema.json", ...doc }, null, 2) + "\n";
      const outPath = flags.get("out");
      if (outPath && outPath !== "true") {
        writeFileSync(outPath, text, { encoding: "utf8", flag: flags.get("force") === "true" ? "w" : "wx" });
        console.log(`Wrote ${name} as ${doc.v} -> ${outPath}`);
      } else {
        process.stdout.write(text);
      }
      return;
    }

    case "inspect": {
      const file = positional[0];
      if (!file) throw new Error("Usage: counterpoise inspect <artifact.json>");
      const artifact = JSON.parse(readFileSync(file, "utf8")) as CounterpoiseArtifact;
      console.log(JSON.stringify(inspect(artifact), null, 2));
      return;
    }

    case "policy-check": {
      const file = positional[0];
      if (!file) throw new Error("Usage: counterpoise policy-check <artifact.json> (--policy <preset> | --policy-file <policy.json>)");
      const policy = resolvePolicy(flags);
      const artifact = JSON.parse(readFileSync(file, "utf8")) as CounterpoiseArtifact;
      const evaluation = evaluateArtifact(artifact, policy);
      const upgrade = needsUpgrade(artifact, policy);
      console.log(JSON.stringify({ evaluation, upgrade: { upgrade: upgrade.upgrade, action: upgrade.action } }, null, 2));
      if (!evaluation.allowed) {
        process.exitCode = 1;
      }
      return;
    }

    case "verify": {
      const payloadFile = positional[0];
      const bundleFile = positional[1];
      const keysFile = flags.get("keys");
      if (!payloadFile || !bundleFile || !keysFile) {
        throw new Error(
          "Usage: counterpoise verify <payload-file> <bundle.json> --keys <public-keys.json> --policy <preset> --context <ctx>",
        );
      }
      const policy = resolvePolicy(flags);
      const payload = readFileSync(payloadFile);
      const bundle = JSON.parse(readFileSync(bundleFile, "utf8")) as SignatureBundle;
      const rawKeys = JSON.parse(readFileSync(keysFile, "utf8")) as
        | SerializedPublicKeyRecord[]
        | { publicKeys: SerializedPublicKeyRecord[] };
      const pubList = Array.isArray(rawKeys) ? rawKeys : rawKeys.publicKeys;
      const ring = Keyring.fromSerializedPublicKeys(pubList);
      const expectedContext = requireContextFlag(flags);

      const result = await verify(payload, bundle, {
        resolveKey: ring,
        policy,
        expectedContext,
      });
      console.log(JSON.stringify(result, null, 2));
      if (!result.ok) {
        process.exitCode = 1;
      }
      return;
    }

    case "sign-batch": {
      const keysFile = flags.get("keys");
      const outDir = flags.get("out-dir");
      if (positional.length === 0 || !keysFile || !outDir) {
        throw new Error(
          "Usage: counterpoise sign-batch <file-or-dir...> --keys <private-keys.json> --policy <preset> --out-dir <dir> [--context <ctx>] [--split-proofs]",
        );
      }
      const policy = resolvePolicy(flags);
      const rawKeys = JSON.parse(readFileSync(keysFile, "utf8")) as
        | SerializedPrivateKeyRecord[]
        | { privateKeys: SerializedPrivateKeyRecord[] };
      const privList = Array.isArray(rawKeys) ? rawKeys : rawKeys.privateKeys;
      const ring = Keyring.fromSerializedPrivateKeys(privList);
      const signers = ring
        .listPrivateKeys()
        .filter((k): k is PrivateKeyRecord<SigAlgorithmId> => isSigAlgorithm(k.alg));
      if (signers.length === 0) {
        throw new Error(`No signing private keys found in ${keysFile}`);
      }

      const items = collectBatchFiles(positional, outDir);
      if (items.length === 0) {
        throw new Error("No files found to sign");
      }
      for (const item of items) assertSafeItemId(item.itemId);

      const context = requireContextFlag(flags);
      const result = await signBatch(items, {
        signers,
        policy,
        context,
      });

      mkdirSync(outDir, { recursive: true });
      const rootPath = resolve(outDir, "root.cp.sig.json");
      writeFileSync(rootPath, JSON.stringify(result.rootBundle, null, 2) + "\n", "utf8");

      const proofsPath = resolve(outDir, "proofs.cp.json");
      writeFileSync(proofsPath, JSON.stringify(result.proofs, null, 2) + "\n", "utf8");

      if (flags.get("split-proofs") === "true") {
        const proofsDir = resolve(outDir, "proofs");
        for (const [itemId, proof] of Object.entries(result.proofs)) {
          const sidecar = resolve(proofsDir, `${itemId}.cp.proof.json`);
          if (!isInside(proofsDir, sidecar)) {
            throw new Error(`Refusing to write proof for ${JSON.stringify(itemId)} outside ${proofsDir}`);
          }
          mkdirSync(dirname(sidecar), { recursive: true });
          writeFileSync(sidecar, JSON.stringify(proof, null, 2) + "\n", "utf8");
        }
      }

      console.log(
        JSON.stringify(
          {
            treeSize: result.treeSize,
            rootDigest: result.rootBundle.payloadDigest,
            rootFile: rootPath,
            proofsFile: proofsPath,
            algorithms: result.rootBundle.signatures.map((s) => s.alg),
          },
          null,
          2,
        ),
      );
      return;
    }

    case "verify-batch": {
      const target = positional[0];
      const rootFile = flags.get("root");
      const proofsFile = flags.get("proofs");
      const keysFile = flags.get("keys");
      if (!target || !rootFile || !proofsFile || !keysFile) {
        throw new Error(
          "Usage: counterpoise verify-batch <dir-or-file> --root <root.cp.sig.json> --proofs <proofs.cp.json> --keys <public-keys.json> --policy <preset> --context <ctx> [--item <itemId>]",
        );
      }
      const policy = resolvePolicy(flags);
      const rootBundle = JSON.parse(readFileSync(rootFile, "utf8")) as MerkleRootBundle;
      const rawKeys = JSON.parse(readFileSync(keysFile, "utf8")) as
        | SerializedPublicKeyRecord[]
        | { publicKeys: SerializedPublicKeyRecord[] };
      const pubList = Array.isArray(rawKeys) ? rawKeys : rawKeys.publicKeys;
      const ring = Keyring.fromSerializedPublicKeys(pubList);
      const expectedContext = requireContextFlag(flags);

      const verifiedRoot = await verifyRoot(rootBundle, {
        resolveKey: ring,
        policy,
        expectedContext,
      });
      if (!verifiedRoot.ok) {
        console.log(JSON.stringify({ ok: false, root: verifiedRoot }, null, 2));
        process.exitCode = 1;
        return;
      }

      const rawProofs = JSON.parse(readFileSync(proofsFile, "utf8")) as
        | MerkleInclusionProof
        | Record<string, MerkleInclusionProof>;

      const singleItemId = flags.get("item");
      if (singleItemId !== undefined) {
        const proof =
          "v" in rawProofs && rawProofs.v === "cp.proof.v1"
            ? (rawProofs as MerkleInclusionProof)
            : (rawProofs as Record<string, MerkleInclusionProof>)[singleItemId];
        if (!proof) {
          throw new Error(`No inclusion proof found for item "${singleItemId}"`);
        }
        const payload = readFileSync(target);
        const res = verifyInclusionWithVerifiedRoot(payload, proof, verifiedRoot, {
          expectedItemId: singleItemId,
        });
        console.log(JSON.stringify(res, null, 2));
        if (!res.ok) process.exitCode = 1;
        return;
      }

      const baseDir = resolve(target);
      const proofMap = rawProofs as Record<string, MerkleInclusionProof>;
      const entries = Object.entries(proofMap);
      const failures: Array<{ itemId: string; reason: string }> = [];

      for (const [itemId, proof] of entries) {
        const candidatePath = resolve(baseDir, itemId);
        if (!isInside(baseDir, candidatePath)) {
          failures.push({ itemId, reason: "Item path escapes target directory" });
          continue;
        }
        try {
          const payload = readFileSync(candidatePath);
          const res = verifyInclusionWithVerifiedRoot(payload, proof, verifiedRoot, {
            expectedItemId: itemId,
          });
          if (!res.ok) {
            failures.push({ itemId, reason: res.reason ?? "Inclusion verification failed" });
          }
        } catch (err) {
          failures.push({
            itemId,
            reason: err instanceof Error ? err.message : "Failed to read item file",
          });
        }
      }

      const ok = failures.length === 0 && entries.length === verifiedRoot.treeSize;
      if (entries.length !== verifiedRoot.treeSize) {
        failures.push({
          itemId: "*",
          reason: `Proof manifest contains ${entries.length} entries, but signed root commits to ${verifiedRoot.treeSize}`,
        });
      }
      console.log(
        JSON.stringify(
          {
            ok,
            treeSize: verifiedRoot.treeSize,
            verifiedCount: entries.length - failures.filter((f) => f.itemId !== "*").length,
            policy: verifiedRoot.policy,
            failures,
          },
          null,
          2,
        ),
      );
      if (!ok) process.exitCode = 1;
      return;
    }

    case "bench": {
      await runBench();
      return;
    }

    default:
      throw new Error(`Unknown command "${cmd}".\n\n${usage()}`);
  }
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
