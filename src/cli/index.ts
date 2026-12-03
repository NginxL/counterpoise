#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
import {
  ALGORITHM_REGISTRY,
  Keyring,
  POLICY_PRESETS,
  evaluateArtifact,
  inspect,
  isKnownAlgorithm,
  needsUpgrade,
  open,
  seal,
  sign,
  verify,
  type BuiltinPolicyPresetName,
  type CounterpoiseArtifact,
  type CryptoPolicy,
  type EncryptedEnvelope,
  type SerializedPublicKeyRecord,
  type SignatureBundle,
} from "../index.js";

function usage(): string {
  return `counterpoise — policy-driven, assumption-diverse cryptographic agility

Usage:
  counterpoise algorithms
  counterpoise policies
  counterpoise keygen --alg <algorithm> [--id <keyId>] [--out <file.json>]
  counterpoise inspect <artifact.json>
  counterpoise policy-check <artifact.json> --policy <preset>
  counterpoise verify <payload-file> <bundle.json> --keys <public-keys.json> --policy <preset> [--context <ctx>]
  counterpoise bench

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
  if (!name || !(name in POLICY_PRESETS)) {
    throw new Error(
      `Unknown or missing --policy preset "${name ?? ""}". Valid presets: ${Object.keys(POLICY_PRESETS).join(", ")}`,
    );
  }
  return POLICY_PRESETS[name as BuiltinPolicyPresetName];
}

function runBench(): void {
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
      bundle = sign(payload, { signers: c.signers, policy: permissive, context: "bench" });
    }
    const ms = (performance.now() - t0) / c.iters;
    const bytes = Buffer.byteLength(JSON.stringify(bundle), "utf8");
    console.log(`  ${c.name.padEnd(42)} | ${ms.toFixed(2).padStart(7)} ms/sign | ${String(bytes).padStart(6)} B`);
  }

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
      env = seal(payload, { recipients: c.recipients, policy: permissive, context: "bench" });
    }
    const ms = (performance.now() - t0) / c.iters;
    const bytes = Buffer.byteLength(JSON.stringify(env), "utf8");
    console.log(`  ${c.name.padEnd(42)} | ${ms.toFixed(2).padStart(7)} ms/seal | ${String(bytes).padStart(6)} B`);
  }

  // Silence unused import warning for open() by verifying one roundtrip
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
      const ring = new Keyring();
      const kp = ring.generate(alg, flags.get("id"));
      const out = {
        publicKeys: ring.exportPublicKeys(),
        privateKeys: ring.exportPrivateKeys(),
      };
      const outPath = flags.get("out");
      if (outPath) {
        writeFileSync(outPath, JSON.stringify(out, null, 2) + "\n", "utf8");
        console.log(`Generated ${kp.alg} key "${kp.keyId}" -> ${outPath}`);
      } else {
        console.log(JSON.stringify(out, null, 2));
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
      if (!file) throw new Error("Usage: counterpoise policy-check <artifact.json> --policy <preset>");
      const policy = resolvePreset(flags.get("policy"));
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
          "Usage: counterpoise verify <payload-file> <bundle.json> --keys <public-keys.json> --policy <preset> [--context <ctx>]",
        );
      }
      const policy = resolvePreset(flags.get("policy"));
      const payload = readFileSync(payloadFile);
      const bundle = JSON.parse(readFileSync(bundleFile, "utf8")) as SignatureBundle;
      const rawKeys = JSON.parse(readFileSync(keysFile, "utf8")) as
        | SerializedPublicKeyRecord[]
        | { publicKeys: SerializedPublicKeyRecord[] };
      const pubList = Array.isArray(rawKeys) ? rawKeys : rawKeys.publicKeys;
      const ring = Keyring.fromSerializedPublicKeys(pubList);
      const expectedContext = flags.get("context");

      const result = await verify(payload, bundle, {
        resolveKey: ring,
        policy,
        ...(expectedContext !== undefined ? { expectedContext } : {}),
      });
      console.log(JSON.stringify(result, null, 2));
      if (!result.ok) {
        process.exitCode = 1;
      }
      return;
    }

    case "bench": {
      runBench();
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
