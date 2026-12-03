import {
  Keyring,
  POLICY_PRESETS,
  open,
  seal,
  sign,
  signBatch,
  verify,
  verifyInclusionWithVerifiedRoot,
  verifyRoot,
  type BatchItem,
  type EncryptedEnvelope,
  type SignatureBundle,
} from "../dist/index.js";

function median(values: number[]): number {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0 ? (sorted[mid - 1]! + sorted[mid]!) / 2 : sorted[mid]!;
}

async function benchSigning(): Promise<void> {
  const payload = Buffer.alloc(4096, 0x61);
  const ring = new Keyring();
  const ed = ring.generate("ed25519", "ed25519");
  const p256 = ring.generate("ecdsa-p256", "p256");
  const p384 = ring.generate("ecdsa-p384", "p384");
  const mldsa65 = ring.generate("ml-dsa-65", "mldsa65");
  const mldsa87 = ring.generate("ml-dsa-87", "mldsa87");
  const slh128s = ring.generate("slh-dsa-sha2-128s", "slh128s");
  const slh128f = ring.generate("slh-dsa-sha2-128f", "slh128f");
  const slh256s = ring.generate("slh-dsa-sha2-256s", "slh256s");

  const policy = POLICY_PRESETS["legacy-2025"];

  const cases = [
    { label: "Ed25519 (ecc-256)", signers: [ed.privateKey], classes: "1 (ECDLP)", iters: 40 },
    { label: "ECDSA P-256 (ecc-256)", signers: [p256.privateKey], classes: "1 (ECDLP)", iters: 40 },
    { label: "ECDSA P-384 (CNSA 1.0)", signers: [p384.privateKey], classes: "1 (ECDLP)", iters: 40 },
    { label: "ML-DSA-65 (FIPS 204 L3)", signers: [mldsa65.privateKey], classes: "1 (Lattice)", iters: 30 },
    { label: "ML-DSA-87 (CNSA 2.0 L5)", signers: [mldsa87.privateKey], classes: "1 (Lattice)", iters: 30 },
    { label: "P-384 + ML-DSA-87 (classical+PQ)", signers: [p384.privateKey, mldsa87.privateKey], classes: "2 (ECDLP + Lattice)", iters: 25 },
    { label: "ML-DSA-87 + SLH-DSA-128f (PQ hedged fast)", signers: [mldsa87.privateKey, slh128f.privateKey], classes: "2 (Lattice + Hash)", iters: 5 },
    { label: "ML-DSA-87 + SLH-DSA-128s (PQ hedged small)", signers: [mldsa87.privateKey, slh128s.privateKey], classes: "2 (Lattice + Hash)", iters: 3 },
    { label: "ML-DSA-87 + SLH-DSA-256s (L5 hedged)", signers: [mldsa87.privateKey, slh256s.privateKey], classes: "2 (Lattice + Hash)", iters: 2 },
  ];

  console.log("## Signing Benchmarks (`cp.sig.v1`, 4 KiB payload)\n");
  console.log("| Profile | Assumption Classes | Sign (median ms) | Verify (median ms) | Wire Size (bytes) |");
  console.log("| :--- | :--- | ---: | ---: | ---: |");

  let directHedgedSignMs = 0;
  let directHedgedVerifyMs = 0;
  let directHedgedBytes = 0;

  for (const c of cases) {
    const signTimes: number[] = [];
    const verifyTimes: number[] = [];
    let bundle!: SignatureBundle;

    for (let i = 0; i < c.iters; i++) {
      const t0 = performance.now();
      bundle = await sign(payload, { signers: c.signers, policy, context: "bench.sig" });
      const t1 = performance.now();
      const res = await verify(payload, bundle, { resolveKey: ring, policy, expectedContext: "bench.sig" });
      const t2 = performance.now();
      if (!res.ok) throw new Error(`Benchmark verify failed for ${c.label}`);
      signTimes.push(t1 - t0);
      verifyTimes.push(t2 - t1);
    }

    const medSign = median(signTimes);
    const medVerify = median(verifyTimes);
    const wireBytes = Buffer.byteLength(JSON.stringify(bundle), "utf8");
    if (c.label.includes("SLH-DSA-128s")) {
      directHedgedSignMs = medSign;
      directHedgedVerifyMs = medVerify;
      directHedgedBytes = wireBytes;
    }

    console.log(
      `| ${c.label} | ${c.classes} | ${medSign.toFixed(2)} ms | ${medVerify.toFixed(2)} ms | ${wireBytes.toLocaleString("en-US")} B |`,
    );
  }

  console.log("\n## Merkle Batch Amortization (`ML-DSA-87 + SLH-DSA-128s`, 4 KiB per artifact)\n");
  console.log("| Batch Size | Merkle Sign (total) | Direct Est. Sign | Merkle Verify All | Total Merkle Size | Direct Size | Sample Proof |");
  console.log("| ---: | ---: | ---: | ---: | ---: | ---: | ---: |");

  const hedgedPolicy = POLICY_PRESETS["multi-family-hedged"];
  for (const n of [1, 10, 100, 1000]) {
    const items: BatchItem[] = Array.from({ length: n }, (_, i) => ({
      itemId: `dist/item-${String(i).padStart(4, "0")}.bin`,
      payload: Buffer.alloc(4096, i & 0xff),
    }));

    const t0 = performance.now();
    const batch = await signBatch(items, {
      signers: [mldsa87.privateKey, slh128s.privateKey],
      policy: hedgedPolicy,
      context: "bench.batch",
    });
    const signTotalMs = performance.now() - t0;

    const tv0 = performance.now();
    const verifiedRoot = await verifyRoot(batch.rootBundle, {
      resolveKey: ring,
      policy: hedgedPolicy,
      expectedContext: "bench.batch",
    });
    if (!verifiedRoot.ok) throw new Error("Merkle bench root verification failed");
    for (let i = 0; i < n; i++) {
      const id = `dist/item-${String(i).padStart(4, "0")}.bin`;
      const item = items[i]!;
      const itemPayload = "payload" in item ? item.payload : "";
      const r = verifyInclusionWithVerifiedRoot(
        itemPayload,
        batch.proofs[id]!,
        verifiedRoot,
        { expectedItemId: id },
      );
      if (!r.ok) throw new Error(`Merkle bench inclusion failed at ${i}`);
    }
    const verifyTotalMs = performance.now() - tv0;

    const rootBytes = Buffer.byteLength(JSON.stringify(batch.rootBundle), "utf8");
    const proofsBytes = Buffer.byteLength(JSON.stringify(batch.proofs), "utf8");
    const sampleProof = Buffer.byteLength(JSON.stringify(batch.proofs["dist/item-0000.bin"]), "utf8");
    const directEstSign = directHedgedSignMs * n;
    const directEstBytes = directHedgedBytes * n;
    void directHedgedVerifyMs;

    console.log(
      `| ${n.toLocaleString("en-US")} | ${signTotalMs.toFixed(1)} ms | ${directEstSign.toFixed(0)} ms | ${verifyTotalMs.toFixed(2)} ms | ${(rootBytes + proofsBytes).toLocaleString("en-US")} B | ${directEstBytes.toLocaleString("en-US")} B | ${sampleProof} B |`,
    );
  }
}

async function benchEnvelopes(): Promise<void> {
  const payload = Buffer.alloc(4096, 0x62);
  const ring = new Keyring();
  const x25519 = ring.generate("x25519", "x25519");
  const p384 = ring.generate("ecdh-p384", "p384");
  const mlkem768 = ring.generate("ml-kem-768", "mlkem768");
  const mlkem1024 = ring.generate("ml-kem-1024", "mlkem1024");

  const policy = POLICY_PRESETS["legacy-2025"];

  const cases = [
    { label: "X25519 (ecc-256)", recipients: [x25519.publicKey], classes: "1 (ECDLP)", iters: 40 },
    { label: "ECDH P-384 (CNSA 1.0)", recipients: [p384.publicKey], classes: "1 (ECDLP)", iters: 40 },
    { label: "ML-KEM-768 (FIPS 203 L3)", recipients: [mlkem768.publicKey], classes: "1 (Lattice)", iters: 40 },
    { label: "ML-KEM-1024 (CNSA 2.0 L5)", recipients: [mlkem1024.publicKey], classes: "1 (Lattice)", iters: 40 },
    { label: "X25519 + ML-KEM-768 (hybrid L3)", recipients: [x25519.publicKey, mlkem768.publicKey], classes: "2 (ECDLP + Lattice)", iters: 40 },
    { label: "ECDH P-384 + ML-KEM-1024 (hedged L5)", recipients: [p384.publicKey, mlkem1024.publicKey], classes: "2 (ECDLP + Lattice)", iters: 40 },
  ];

  console.log("\n## Envelope Encryption Benchmarks (`cp.env.v1`, 4 KiB plaintext)\n");
  console.log("| Profile | Assumption Classes | Seal (median ms) | Open (median ms) | Wire Overhead (above 4 KiB) |");
  console.log("| :--- | :--- | ---: | ---: | ---: |");

  const base64PayloadSize = Math.ceil((payload.byteLength * 4) / 3);
  for (const c of cases) {
    const sealTimes: number[] = [];
    const openTimes: number[] = [];
    let env!: EncryptedEnvelope;

    for (let i = 0; i < c.iters; i++) {
      const t0 = performance.now();
      env = await seal(payload, { recipients: c.recipients, policy, context: "bench.env" });
      const t1 = performance.now();
      const res = await open(env, { resolveKey: ring, policy, expectedContext: "bench.env" });
      const t2 = performance.now();
      if (res.plaintext.byteLength !== payload.byteLength) {
        throw new Error(`Benchmark open failed for ${c.label}`);
      }
      sealTimes.push(t1 - t0);
      openTimes.push(t2 - t1);
    }

    const totalBytes = Buffer.byteLength(JSON.stringify(env), "utf8");
    const overhead = totalBytes - base64PayloadSize;
    console.log(
      `| ${c.label} | ${c.classes} | ${median(sealTimes).toFixed(2)} ms | ${median(openTimes).toFixed(2)} ms | +${overhead.toLocaleString("en-US")} B |`,
    );
  }
}

console.log(`# Counterpoise Benchmarks\n`);
console.log(`Runtime: Node.js ${process.version} | OpenSSL ${process.versions.openssl} | Platform: ${process.platform}/${process.arch}\n`);
await benchSigning();
await benchEnvelopes();
