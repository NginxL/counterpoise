import * as assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import {
  ALGORITHM_FAMILIES,
  ASSUMPTION_CLASSES,
  CounterpoisePolicyDocumentError,
  CounterpoisePolicyError,
  Keyring,
  POLICY_PRESETS,
  POLICY_RULE_KEYS,
  evaluatePolicy,
  isSigAlgorithm,
  parsePolicyDocument,
  policyToDocument,
  seal,
  sign,
  type PrivateKeyRecord,
  type SigAlgorithmId,
} from "../dist/index.js";

describe("module-rank rules (minModuleRank)", () => {
  it("refuses ML-KEM-512 for new data under the transition preset but still opens old data", async () => {
    const policy = POLICY_PRESETS["ecc256-sunset"];
    const seal512 = evaluatePolicy({ operation: "kem", algorithms: ["ml-kem-512"], policy, lifecycleStage: "seal" });
    assert.ok(seal512.violations.some((v) => v.code === "MODULE_RANK_TOO_LOW"));
    const open512 = evaluatePolicy({ operation: "kem", algorithms: ["ml-kem-512"], policy, lifecycleStage: "open" });
    assert.ok(!open512.violations.some((v) => v.code === "MODULE_RANK_TOO_LOW"));
    const seal768 = evaluatePolicy({ operation: "kem", algorithms: ["ml-kem-768"], policy, lifecycleStage: "seal" });
    assert.ok(!seal768.violations.some((v) => v.code === "MODULE_RANK_TOO_LOW"));

    const ring = new Keyring();
    const k512 = ring.generate("ml-kem-512", "k512");
    await assert.rejects(() => seal("x", { recipients: [k512.publicKey], policy }), CounterpoisePolicyError);
  });

  it("requires ML-DSA rank >= 5 for hedged signing (ML-DSA-44 refused, ML-DSA-65/87 accepted)", async () => {
    const policy = POLICY_PRESETS["multi-family-hedged"];
    const ranks = (alg: "ml-dsa-44" | "ml-dsa-65" | "ml-dsa-87") =>
      evaluatePolicy({ operation: "sig", algorithms: [alg, "slh-dsa-sha2-128s"], policy }).violations.some(
        (v) => v.code === "MODULE_RANK_TOO_LOW",
      );
    assert.equal(ranks("ml-dsa-44"), true);
    assert.equal(ranks("ml-dsa-65"), false);
    assert.equal(ranks("ml-dsa-87"), false);

    const ring = new Keyring();
    const k44 = ring.generate("ml-dsa-44", "k44");
    const slh = ring.generate("slh-dsa-sha2-128f", "slh");
    await assert.rejects(() => sign("x", { signers: [k44.privateKey, slh.privateKey], policy }), CounterpoisePolicyError);
  });

  it("does not apply rank rules to distrusted lattice algorithms (they count toward nothing)", () => {
    const policy = POLICY_PRESETS["hash-only-emergency"];
    const r = evaluatePolicy({
      operation: "sig",
      algorithms: ["ml-dsa-44", "slh-dsa-sha2-128s"],
      policy,
      lifecycleStage: "verify",
    });
    assert.ok(!r.violations.some((v) => v.code === "MODULE_RANK_TOO_LOW"));
  });
});

describe("declarative policy documents (cp.policy.v1)", () => {
  it("parses a document that extends a preset and merges rules key by key", () => {
    const policy = parsePolicyDocument({
      v: "cp.policy.v1",
      id: "acme-release@2026-12",
      extends: "multi-family-hedged",
      signing: { minNistSecurityLevel: 5, minModuleRank: 7 },
      revokedKeyIds: ["old-key"],
    });
    assert.equal(policy.id, "acme-release@2026-12");
    assert.equal(policy.signing?.minModuleRank, 7);
    assert.equal(policy.signing?.minNistSecurityLevel, 5);
    // Inherited from the preset.
    assert.equal(
      policy.signing?.minDistinctQuantumResistantClasses,
      POLICY_PRESETS["multi-family-hedged"].signing?.minDistinctQuantumResistantClasses,
    );
    assert.deepEqual(policy.revokedKeyIds, ["old-key"]);
    const r = evaluatePolicy({ operation: "sig", algorithms: ["ml-dsa-65", "slh-dsa-sha2-128s"], policy });
    assert.ok(r.violations.some((v) => v.code === "MODULE_RANK_TOO_LOW"));
  });

  it("round-trips every preset through policyToDocument / parsePolicyDocument", () => {
    for (const [name, preset] of Object.entries(POLICY_PRESETS)) {
      const doc = JSON.parse(JSON.stringify(policyToDocument(preset)));
      const back = parsePolicyDocument(doc);
      assert.deepEqual(policyToDocument(back), policyToDocument(preset), name);
    }
  });

  it("rejects unknown keys, bad enums and malformed values, listing every issue", () => {
    let caught: unknown;
    try {
      parsePolicyDocument({
        v: "cp.policy.v1",
        id: "",
        mode: "warn",
        extends: "nsa-2027",
        signing: {
          requireQuantumResistent: true, // typo must not silently weaken the policy
          allowedFamilies: ["structured-lattice", "mceliece"],
          distrustedFamilies: ["hash-based", "hash-based"],
          minNistSecurityLevel: 4,
          minModuleRank: -1,
        },
        signingg: {},
      });
    } catch (err) {
      caught = err;
    }
    assert.ok(caught instanceof CounterpoisePolicyDocumentError);
    const issues = caught.issues.join("\n");
    for (const needle of [
      '"signingg" is not a recognized top-level key',
      '"id" must be a non-empty string',
      '"mode"',
      '"extends"',
      "signing.requireQuantumResistent is not a recognized rule",
      "signing.allowedFamilies[1]",
      'duplicates "hash-based"',
      "signing.minNistSecurityLevel",
      "signing.minModuleRank",
    ]) {
      assert.ok(issues.includes(needle), `missing issue: ${needle}\n${issues}`);
    }
    assert.throws(() => parsePolicyDocument({ v: "cp.policy.v2", id: "x" }), CounterpoisePolicyDocumentError);
    assert.throws(() => parsePolicyDocument([]), CounterpoisePolicyDocumentError);
  });

  it("keeps the published JSON Schema in step with the validator and registry", () => {
    const schema = JSON.parse(readFileSync("schema/cp-policy-v1.schema.json", "utf8"));
    assert.deepEqual(schema.$defs.family.enum, [...ALGORITHM_FAMILIES]);
    assert.deepEqual(schema.$defs.assumptionClass.enum, [...ASSUMPTION_CLASSES]);
    assert.deepEqual(Object.keys(schema.$defs.ruleSet.properties).sort(), [...POLICY_RULE_KEYS].sort());
    assert.deepEqual(schema.properties.extends.enum, Object.keys(POLICY_PRESETS));
    assert.equal(schema.properties.v.const, "cp.policy.v1");
    // The example policy shipped in the repo must parse.
    parsePolicyDocument(JSON.parse(readFileSync("examples/policies/release-signing.policy.json", "utf8")));
  });
});

describe("CLI: --policy-file, policy-export and hardening", () => {
  const cli = (args: string[], cwd?: string) =>
    spawnSync(process.execPath, [join(process.cwd(), "dist/cli/index.js"), ...args], {
      encoding: "utf8",
      ...(cwd !== undefined ? { cwd } : {}),
    });

  it("exports a preset as a document that --policy-file accepts, and rejects --policy with --policy-file", async () => {
    const dir = mkdtempSync(join(tmpdir(), "cp-policyfile-"));
    try {
      const policyPath = join(dir, "hedged.policy.json");
      const exp = cli(["policy-export", "multi-family-hedged", "--out", policyPath]);
      assert.equal(exp.status, 0, exp.stderr);
      // Refuses to overwrite without --force.
      assert.notEqual(cli(["policy-export", "multi-family-hedged", "--out", policyPath]).status, 0);

      const keysPath = join(dir, "keys.json");
      assert.equal(cli(["keygen", "--alg", "ml-dsa-87", "--id", "k87", "--out", keysPath]).status, 0);
      const ring = Keyring.fromSerializedPrivateKeys(JSON.parse(readFileSync(keysPath, "utf8")).privateKeys);
      const signer = ring.listPrivateKeys()[0]!;
      assert.ok(isSigAlgorithm(signer.alg));
      const payloadPath = join(dir, "payload.txt");
      writeFileSync(payloadPath, "hello");
      // Single-family signature: violates the hedged policy loaded from the file.
      const bundle = await sign("hello", {
        signers: [signer as PrivateKeyRecord<SigAlgorithmId>],
        policy: POLICY_PRESETS["legacy-2025"],
        context: "doc.v1",
      });
      const bundlePath = join(dir, "bundle.json");
      writeFileSync(bundlePath, JSON.stringify(bundle));

      const check = cli(["policy-check", bundlePath, "--policy-file", policyPath]);
      assert.equal(check.status, 1, check.stderr);
      assert.match(check.stdout, /multi-family-hedged/);

      const loose = join(dir, "loose.policy.json");
      writeFileSync(loose, JSON.stringify({ v: "cp.policy.v1", id: "loose", extends: "cnsa-2.0" }));
      const ok = cli(["verify", payloadPath, bundlePath, "--keys", keysPath, "--policy-file", loose, "--context", "doc.v1"]);
      assert.equal(ok.status, 0, ok.stdout + ok.stderr);
      const noContext = cli(["verify", payloadPath, bundlePath, "--keys", keysPath, "--policy-file", loose]);
      assert.notEqual(noContext.status, 0);
      assert.match(noContext.stderr, /--context <ctx> is required/);

      const both = cli(["policy-check", bundlePath, "--policy", "cnsa-2.0", "--policy-file", loose]);
      assert.notEqual(both.status, 0);
      assert.match(both.stderr, /not both/);

      const bad = join(dir, "bad.policy.json");
      writeFileSync(bad, JSON.stringify({ v: "cp.policy.v1", id: "bad", signing: { requireCnsa: true } }));
      const badRun = cli(["policy-check", bundlePath, "--policy-file", bad]);
      assert.notEqual(badRun.status, 0);
      assert.match(badRun.stderr, /requireCnsa is not a recognized rule/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("keygen refuses stdout, writes owner-only files and never overwrites without --force", () => {
    const dir = mkdtempSync(join(tmpdir(), "cp-keygen-"));
    try {
      const noOut = cli(["keygen", "--alg", "ml-dsa-65"]);
      assert.notEqual(noOut.status, 0);
      assert.match(noOut.stderr, /requires --out/);
      assert.doesNotMatch(noOut.stdout, /privateKeyDer|privateKeys/);

      const keysPath = join(dir, "k.json");
      const pubPath = join(dir, "k.pub.json");
      const first = cli(["keygen", "--alg", "ml-dsa-65", "--out", keysPath, "--public-out", pubPath]);
      assert.equal(first.status, 0, first.stderr);
      const pub = JSON.parse(readFileSync(pubPath, "utf8"));
      assert.equal(pub.privateKeys, undefined);
      assert.equal(pub.publicKeys.length, 1);
      if (process.platform !== "win32") {
        const mode = execFileSync("stat", ["-c", "%a", keysPath], { encoding: "utf8" }).trim();
        assert.equal(mode, "600");
      }

      const before = readFileSync(keysPath, "utf8");
      const again = cli(["keygen", "--alg", "ml-dsa-65", "--out", keysPath]);
      assert.notEqual(again.status, 0);
      assert.match(again.stderr, /already exists/);
      assert.equal(readFileSync(keysPath, "utf8"), before);

      const forced = cli(["keygen", "--alg", "ml-dsa-65", "--out", keysPath, "--force"]);
      assert.equal(forced.status, 0, forced.stderr);
      assert.notEqual(readFileSync(keysPath, "utf8"), before);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("sign-batch rejects file targets whose item IDs would contain ../", () => {
    const root = mkdtempSync(join(tmpdir(), "cp-itemid-"));
    try {
      const work = join(root, "work");
      const outside = join(root, "outside.bin");
      writeFileSync(outside, "outside");
      mkdirSync(work);
      const keysPath = join(work, "keys.json");
      assert.equal(cli(["keygen", "--alg", "ml-dsa-87", "--out", keysPath], work).status, 0);
      const r = cli(
        ["sign-batch", outside, "--keys", keysPath, "--policy", "cnsa-2.0", "--out-dir", join(work, "out"), "--split-proofs"],
        work,
      );
      assert.notEqual(r.status, 0);
      assert.match(r.stderr, /contains an empty, "\." or "\.\." path segment/);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
