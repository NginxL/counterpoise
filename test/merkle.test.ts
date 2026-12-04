import * as assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import {
  CounterpoiseCryptoError,
  CounterpoisePolicyError,
  Keyring,
  POLICY_PRESETS,
  buildMerkleTree,
  concatBytes,
  decodeBase64Url,
  defaultCryptoProvider,
  encodeBase64Url,
  hashMerkleLeaf,
  hashMerkleNode,
  inspect,
  isMerkleRootBundle,
  needsUpgrade,
  resignRoot,
  signBatch,
  toBytes,
  verify,
  verifyInclusion,
  verifyInclusionWithVerifiedRoot,
  verifyMerkleProof,
  verifyRoot,
  type BatchItem,
  type MerkleInclusionProof,
  type MerkleRootBundle,
} from "../dist/index.js";

describe("RFC 6962-style binary-split SHA3-256 Merkle trees", () => {
  it("produces valid inclusion proofs across balanced, unbalanced, and single-item tree sizes (I-9)", () => {
    const sizes = [1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 100];
    for (const n of sizes) {
      // Supply items in reverse order to confirm canonical sorting by itemId
      const items: BatchItem[] = Array.from({ length: n }, (_, idx) => {
        const rev = n - 1 - idx;
        return {
          itemId: `file-${String(rev).padStart(4, "0")}.bin`,
          payload: `contents-${rev}`,
        };
      });

      const tree = buildMerkleTree(items);
      assert.equal(tree.treeSize, n);

      for (let i = 0; i < n; i++) {
        const itemId = `file-${String(i).padStart(4, "0")}.bin`;
        const proof = tree.getProof(itemId);
        assert.equal(proof.leafIndex, i);
        assert.equal(proof.treeSize, n);
        const check = verifyMerkleProof(`contents-${i}`, proof, tree.root, n, {
          expectedItemId: itemId,
        });
        assert.equal(check.ok, true, `Failed inclusion check at n=${n}, i=${i}: ${check.reason}`);
      }
    }
  });

  it("produces byte-identical roots regardless of input ordering", () => {
    const a: BatchItem[] = [
      { itemId: "z.bin", payload: "z" },
      { itemId: "a.bin", payload: "a" },
      { itemId: "m.bin", payload: "m" },
    ];
    const b: BatchItem[] = [a[1]!, a[2]!, a[0]!];
    const tA = buildMerkleTree(a);
    const tB = buildMerkleTree(b);
    assert.deepEqual(tA.root, tB.root);
  });

  it("rejects duplicate itemIds and empty batches", () => {
    assert.throws(() => buildMerkleTree([]), CounterpoiseCryptoError);
    assert.throws(
      () =>
        buildMerkleTree([
          { itemId: "dup.bin", payload: "one" },
          { itemId: "dup.bin", payload: "two" },
        ]),
      CounterpoiseCryptoError,
    );
  });

  it("defeats duplicate-leaf CVE-2012-2459 collisions on odd tree sizes (I-9)", () => {
    const three = buildMerkleTree([
      { itemId: "a", payload: "1" },
      { itemId: "b", payload: "2" },
      { itemId: "c", payload: "3" },
    ]);
    // Duplicating the final leaf into a 4-item tree must produce a completely different root
    const four = buildMerkleTree([
      { itemId: "a", payload: "1" },
      { itemId: "b", payload: "2" },
      { itemId: "c", payload: "3" },
      { itemId: "d", payload: "3" },
    ]);
    assert.notDeepEqual(three.root, four.root);
  });

  it("defeats second-preimage internal-node-as-leaf confusion (I-7)", () => {
    const provider = defaultCryptoProvider();
    const tree = buildMerkleTree([
      { itemId: "a.bin", payload: "alpha" },
      { itemId: "b.bin", payload: "beta" },
    ]);
    const leaf0 = tree.leaves[0]!.leafHash;
    const leaf1 = tree.leaves[1]!.leafHash;

    // Even if an attacker constructs a single-item batch whose payload IS the 64-byte concatenation
    // of two child hashes (left || right), domain separation (0x00 + domain vs 0x01) ensures roots differ.
    const internalPreimage = concatBytes(leaf0, leaf1);
    const forgedLeafHash = hashMerkleLeaf("", provider.sha3_256(internalPreimage), provider);
    const actualNodeHash = hashMerkleNode(leaf0, leaf1, provider);
    assert.notDeepEqual(forgedLeafHash, actualNodeHash);

    // Also verify passing the 64-byte internal preimage directly as a leaf cannot match tree.root
    const fakeSingleProof: MerkleInclusionProof = {
      v: "cp.proof.v1",
      itemId: "",
      leafIndex: 0,
      treeSize: 1,
      payloadHashAlg: "sha3-256",
      payloadDigest: encodeBase64Url(provider.sha3_256(internalPreimage)),
      rootDigest: encodeBase64Url(tree.root),
      auditPath: [],
    };
    const res = verifyMerkleProof(internalPreimage, fakeSingleProof, tree.root, 2, { expectedItemId: fakeSingleProof.itemId });
    assert.equal(res.ok, false);
  });
});

describe("Merkle-amortized multi-family batch signing (mode: merkle-inclusion)", () => {
  const ring = new Keyring();
  const kMlDsa87 = ring.generate("ml-dsa-87", "batch-mldsa87");
  const kSlh128f = ring.generate("slh-dsa-sha2-128f", "batch-slh128f");
  const kSlh128s = ring.generate("slh-dsa-sha2-128s", "batch-slh128s");
  const kEd = ring.generate("ed25519", "batch-ed25519");

  const releaseItems: BatchItem[] = Array.from({ length: 12 }, (_, i) => ({
    itemId: `dist/pkg-${String(i).padStart(2, "0")}.tar.gz`,
    payload: `artifact-binary-contents-${i}`,
  }));

  it("signs a batch once with ML-DSA-87 + SLH-DSA and verifies items both one-shot and cached", async () => {
    const policy = POLICY_PRESETS["multi-family-hedged"];
    const batch = await signBatch(releaseItems, {
      signers: [kMlDsa87.privateKey, kSlh128f.privateKey],
      policy,
      context: "release.v2",
    });

    assert.equal(isMerkleRootBundle(batch.rootBundle), true);
    const info = inspect(batch.rootBundle);
    assert.equal(info.mode, "merkle-inclusion");
    assert.equal(info.treeSize, 12);
    assert.deepEqual(info.assumptionClasses, ["module-lattice", "hash-function"]);

    // One-shot verification
    const proof5 = batch.proofs["dist/pkg-05.tar.gz"]!;
    const oneShot = await verifyInclusion("artifact-binary-contents-5", proof5, batch.rootBundle, {
      resolveKey: ring,
      policy,
      expectedContext: "release.v2",
      expectedItemId: "dist/pkg-05.tar.gz",
    });
    assert.equal(oneShot.ok, true);
    assert.equal(oneShot.inclusionValid, true);
    assert.equal(oneShot.leafIndex, 5);

    // Cached root verification across all 12 items (zero extra asymmetric ops)
    const verifiedRoot = await verifyRoot(batch.rootBundle, {
      resolveKey: ring,
      policy,
      expectedContext: "release.v2",
    });
    assert.equal(verifiedRoot.ok, true);
    assert.equal(verifiedRoot.treeSize, 12);

    for (let i = 0; i < 12; i++) {
      const id = `dist/pkg-${String(i).padStart(2, "0")}.tar.gz`;
      const res = verifyInclusionWithVerifiedRoot(
        `artifact-binary-contents-${i}`,
        batch.proofs[id]!,
        verifiedRoot,
        { expectedItemId: id },
      );
      assert.equal(res.ok, true);
      assert.equal(res.inclusionValid, true);
    }
  });

  it("supports pre-hashed streaming BatchItem inputs", async () => {
    const provider = defaultCryptoProvider();
    const policy = POLICY_PRESETS["cnsa-2.0"];
    const raw = toBytes("large-firmware-image-streamed");
    const batch = await signBatch(
      [{ itemId: "firmware.img", payloadDigest: provider.sha3_256(raw) }],
      { signers: [kMlDsa87.privateKey], policy, context: "firmware.v1" },
    );

    const res = await verifyInclusion(raw, batch.proofs["firmware.img"]!, batch.rootBundle, {
      resolveKey: ring,
      policy,
      expectedContext: "firmware.v1",
      expectedItemId: "firmware.img",
    });
    assert.equal(res.ok, true);
  });

  it("defeats item-swap attacks (I-8), tampered proofs, tampered treeSize, and mode confusion", async () => {
    const policy = POLICY_PRESETS["multi-family-hedged"];
    const batch = await signBatch(releaseItems, {
      signers: [kMlDsa87.privateKey, kSlh128f.privateKey],
      policy,
      context: "release.v2",
    });

    // 1. Item swap: present pkg-01 bytes + proof while verifier expects pkg-02
    const swapRes = await verifyInclusion(
      "artifact-binary-contents-1",
      batch.proofs["dist/pkg-01.tar.gz"]!,
      batch.rootBundle,
      {
        resolveKey: ring,
        policy,
        expectedContext: "release.v2",
        expectedItemId: "dist/pkg-02.tar.gz",
      },
    );
    assert.equal(swapRes.ok, false);
    assert.equal(swapRes.inclusionValid, false);

    // 2. Relabel itemId inside proof without regenerating root
    const relabeled: MerkleInclusionProof = {
      ...batch.proofs["dist/pkg-01.tar.gz"]!,
      itemId: "dist/pkg-02.tar.gz",
    };
    const relabelRes = await verifyInclusion("artifact-binary-contents-1", relabeled, batch.rootBundle, {
      resolveKey: ring,
      policy,
      expectedContext: "release.v2",
      expectedItemId: "dist/pkg-02.tar.gz",
    });
    assert.equal(relabelRes.ok, false);

    // 3. Flip 1 bit in auditPath sibling hash
    const origProof = batch.proofs["dist/pkg-03.tar.gz"]!;
    const badSibling = new Uint8Array(decodeBase64Url(origProof.auditPath[0]!));
    badSibling[0] = (badSibling[0] ?? 0) ^ 0xff;
    const tamperedPath: MerkleInclusionProof = {
      ...origProof,
      auditPath: [encodeBase64Url(badSibling), ...origProof.auditPath.slice(1)],
    };
    const pathRes = await verifyInclusion("artifact-binary-contents-3", tamperedPath, batch.rootBundle, { expectedItemId: tamperedPath.itemId,
      resolveKey: ring,
      policy,
      expectedContext: "release.v2",
    });
    assert.equal(pathRes.ok, false);

    // 4. Tamper treeSize on signed rootBundle -> T_sig mismatch invalidates signatures!
    const badTreeSizeRoot: MerkleRootBundle = {
      ...batch.rootBundle,
      treeSize: 11,
    };
    const treeSizeRes = await verifyRoot(badTreeSizeRoot, {
      resolveKey: ring,
      policy,
      expectedContext: "release.v2",
    });
    assert.equal(treeSizeRes.ok, false);
    assert.equal(treeSizeRes.cryptoValid, false);

    // 5. Passing MerkleRootBundle to direct verify() fails cleanly with guidance
    const modeConfusion = await verify("artifact-binary-contents-0", batch.rootBundle, {
      resolveKey: ring,
      policy,
      expectedContext: "release.v2",
    });
    assert.equal(modeConfusion.ok, false);
    assert.match(modeConfusion.reason ?? "", /merkle-inclusion/);

    // 6. Signature stripping on rootBundle invalidates remaining signature even under legacy-2025
    const strippedRoot: MerkleRootBundle = {
      ...batch.rootBundle,
      signatures: [batch.rootBundle.signatures[0]!],
    };
    const strippedRes = await verifyRoot(strippedRoot, {
      resolveKey: ring,
      policy: POLICY_PRESETS["legacy-2025"],
      expectedContext: "release.v2",
    });
    assert.equal(strippedRes.ok, false);
    assert.equal(strippedRes.cryptoValid, false);
  });

  it("upgrades an entire batch across policies via resignRoot() with zero proof changes (I-10)", async () => {
    // Start with a legacy Ed25519 root over 12 items
    const batch = await signBatch(releaseItems, {
      signers: [kEd.privateKey],
      policy: POLICY_PRESETS["legacy-2025"],
      context: "release.v2",
    });

    assert.equal(
      needsUpgrade(batch.rootBundle, POLICY_PRESETS["ecc256-sunset"]).upgrade,
      true,
    );

    // Upgrade #1: legacy-2025 -> multi-family-hedged (ML-DSA-87 + SLH-DSA-128f)
    const hedgedRoot = await resignRoot(batch.rootBundle, {
      resolveKey: ring,
      readPolicy: POLICY_PRESETS["legacy-2025"],
      targetPolicy: POLICY_PRESETS["multi-family-hedged"],
      newSigners: [kMlDsa87.privateKey, kSlh128f.privateKey],
      expectedContext: "release.v2",
    });
    assert.equal(hedgedRoot.payloadDigest, batch.rootBundle.payloadDigest);
    assert.equal(hedgedRoot.treeSize, batch.rootBundle.treeSize);

    // Upgrade #2: multi-family-hedged -> hash-only-emergency (SLH-DSA-128s only)
    const emergencyRoot = await resignRoot(hedgedRoot, {
      resolveKey: ring,
      readPolicy: POLICY_PRESETS["multi-family-hedged"],
      targetPolicy: POLICY_PRESETS["hash-only-emergency"],
      newSigners: [kSlh128s.privateKey],
      expectedContext: "release.v2",
    });

    // Every single ORIGINAL inclusion proof still verifies against the emergency root!
    const verifiedEmergency = await verifyRoot(emergencyRoot, {
      resolveKey: ring,
      policy: POLICY_PRESETS["hash-only-emergency"],
      expectedContext: "release.v2",
    });
    assert.equal(verifiedEmergency.ok, true);

    for (let i = 0; i < 12; i++) {
      const id = `dist/pkg-${String(i).padStart(2, "0")}.tar.gz`;
      const res = verifyInclusionWithVerifiedRoot(
        `artifact-binary-contents-${i}`,
        batch.proofs[id]!,
        verifiedEmergency,
        { expectedItemId: id },
      );
      assert.equal(res.ok, true);
    }

    // Policy error enforced when signBatch signers fail policy
    await assert.rejects(
      () => signBatch(releaseItems, {
          signers: [kEd.privateKey],
          policy: POLICY_PRESETS["cnsa-2.0"],
        }),
      CounterpoisePolicyError,
    );
  });

  it("supports sign-batch and verify-batch end-to-end via the CLI", () => {
    const dir = mkdtempSync(join(tmpdir(), "counterpoise-batch-cli-"));
    try {
      const artifactsDir = join(dir, "artifacts");
      const outDir = join(dir, "signed");
      mkdirSync(join(artifactsDir, "nested"), { recursive: true });
      writeFileSync(join(artifactsDir, "app.bin"), "binary-one", "utf8");
      writeFileSync(join(artifactsDir, "manifest.json"), '{"v":1}', "utf8");
      writeFileSync(join(artifactsDir, "nested", "plugin.wasm"), "wasm-bytes", "utf8");

      const keysPath = join(dir, "keys.json");
      const batchRing = new Keyring();
      batchRing.addKeyPair(kMlDsa87);
      batchRing.addKeyPair(kSlh128f);
      writeFileSync(
        keysPath,
        JSON.stringify({
          publicKeys: batchRing.exportPublicKeys(),
          privateKeys: batchRing.exportPrivateKeys(),
        }),
        "utf8",
      );

      const signOut = execFileSync(
        process.execPath,
        [
          "dist/cli/index.js",
          "sign-batch",
          artifactsDir,
          "--keys",
          keysPath,
          "--policy",
          "multi-family-hedged",
          "--out-dir",
          outDir,
          "--context",
          "cli.release.v1",
          "--split-proofs",
        ],
        { encoding: "utf8" },
      );
      const signedSummary = JSON.parse(signOut) as { treeSize: number };
      assert.equal(signedSummary.treeSize, 3);

      // Verify entire directory
      const verifyDirOut = execFileSync(
        process.execPath,
        [
          "dist/cli/index.js",
          "verify-batch",
          artifactsDir,
          "--root",
          join(outDir, "root.cp.sig.json"),
          "--proofs",
          join(outDir, "proofs.cp.json"),
          "--keys",
          keysPath,
          "--policy",
          "multi-family-hedged",
          "--context",
          "cli.release.v1",
        ],
        { encoding: "utf8" },
      );
      const verifiedDir = JSON.parse(verifyDirOut) as { ok: boolean; verifiedCount: number };
      assert.equal(verifiedDir.ok, true);
      assert.equal(verifiedDir.verifiedCount, 3);

      // Verify a single file using its sidecar proof
      const verifyOneOut = execFileSync(
        process.execPath,
        [
          "dist/cli/index.js",
          "verify-batch",
          join(artifactsDir, "nested", "plugin.wasm"),
          "--root",
          join(outDir, "root.cp.sig.json"),
          "--proofs",
          join(outDir, "proofs", "nested", "plugin.wasm.cp.proof.json"),
          "--keys",
          keysPath,
          "--policy",
          "multi-family-hedged",
          "--context",
          "cli.release.v1",
          "--item",
          "nested/plugin.wasm",
        ],
        { encoding: "utf8" },
      );
      const verifiedOne = JSON.parse(verifyOneOut) as { ok: boolean; inclusionValid: boolean };
      assert.equal(verifiedOne.ok, true);
      assert.equal(verifiedOne.inclusionValid, true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
