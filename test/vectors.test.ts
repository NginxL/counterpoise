import * as assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import {
  Keyring,
  POLICY_PRESETS,
  buildKemCombinerInfo,
  buildPayloadAad,
  buildSignatureTranscript,
  defaultCryptoProvider,
  open,
  toBytes,
  verify,
  type BuiltinPolicyPresetName,
  type EncryptedEnvelope,
  type SerializedPrivateKeyRecord,
  type SerializedPublicKeyRecord,
  type SignatureBundle,
} from "../dist/index.js";

interface ConformanceVectors {
  readonly specVersion: string;
  readonly transcripts: {
    readonly sigPayloadUtf8: string;
    readonly sigPayloadSha3_256Hex: string;
    readonly sigTranscriptMlDsa87Hex: string;
    readonly payloadAadHex: string;
    readonly kemInfoHex: string;
  };
  readonly signingVector: {
    readonly payloadUtf8: string;
    readonly expectedContext: string;
    readonly policyPreset: BuiltinPolicyPresetName;
    readonly publicKeys: readonly SerializedPublicKeyRecord[];
    readonly bundle: SignatureBundle;
  };
  readonly envelopeVector: {
    readonly plaintextUtf8: string;
    readonly expectedContext: string;
    readonly policyPreset: BuiltinPolicyPresetName;
    readonly privateKeys: readonly SerializedPrivateKeyRecord[];
    readonly envelope: EncryptedEnvelope;
  };
}

const vectors: ConformanceVectors = JSON.parse(
  readFileSync(new URL("../vectors/cp-v1-conformance.json", import.meta.url), "utf8"),
) as ConformanceVectors;

describe("cp.v1 language-agnostic conformance vectors", () => {
  it("reproduces exact binary transcript, payload AAD, and KEM combiner Info bytes", () => {
    const provider = defaultCryptoProvider();
    const digest = provider.sha3_256(toBytes(vectors.transcripts.sigPayloadUtf8));
    assert.equal(Buffer.from(digest).toString("hex"), vectors.transcripts.sigPayloadSha3_256Hex);

    const b = vectors.signingVector.bundle;
    const transcript = buildSignatureTranscript({
      mode: b.mode,
      context: b.context,
      policyId: b.policyId,
      createdAt: b.createdAt,
      payloadHashAlg: b.payloadHashAlg,
      payloadDigest: digest,
      sortedSigners: b.signatures.map((s) => ({ keyId: s.keyId, alg: s.alg })),
      targetKeyId: "vec-mldsa87",
      targetAlg: "ml-dsa-87",
    });
    assert.equal(
      Buffer.from(transcript).toString("hex"),
      vectors.transcripts.sigTranscriptMlDsa87Hex,
    );

    const aad = buildPayloadAad("conformance.env.v1", "aes-256-gcm", "hkdf-sha384");
    assert.equal(Buffer.from(aad).toString("hex"), vectors.transcripts.payloadAadHex);

    const info = buildKemCombinerInfo("aes-256-gcm", "conformance.env.v1", "vec-grant-1");
    assert.equal(Buffer.from(info).toString("hex"), vectors.transcripts.kemInfoHex);
  });

  it("verifies static dual-family ML-DSA-87 + SLH-DSA-128s conformance vector", async () => {
    const ring = Keyring.fromSerializedPublicKeys(vectors.signingVector.publicKeys);
    const res = await verify(vectors.signingVector.payloadUtf8, vectors.signingVector.bundle, {
      resolveKey: ring,
      policy: POLICY_PRESETS[vectors.signingVector.policyPreset],
      expectedContext: vectors.signingVector.expectedContext,
    });
    assert.equal(res.ok, true);
    assert.equal(res.cryptoValid, true);
    assert.equal(res.policy?.compliant, true);
  });

  it("opens static dual-family ECDH-P384 + ML-KEM-1024 conformance vector", async () => {
    const ring = Keyring.fromSerializedPrivateKeys(vectors.envelopeVector.privateKeys);
    const opened = await open(vectors.envelopeVector.envelope, {
      resolveKey: ring,
      policy: POLICY_PRESETS[vectors.envelopeVector.policyPreset],
      expectedContext: vectors.envelopeVector.expectedContext,
    });
    assert.equal(Buffer.from(opened.plaintext).toString("utf8"), vectors.envelopeVector.plaintextUtf8);
    assert.equal(opened.policy.compliant, true);
  });
});

describe("CLI end-to-end smoke tests", () => {
  it("runs inspect, policy-check, and verify against conformance artifacts", () => {
    const dir = mkdtempSync(join(tmpdir(), "counterpoise-cli-"));
    try {
      const payloadPath = join(dir, "payload.txt");
      const bundlePath = join(dir, "bundle.json");
      const keysPath = join(dir, "keys.json");

      writeFileSync(payloadPath, vectors.signingVector.payloadUtf8, "utf8");
      writeFileSync(bundlePath, JSON.stringify(vectors.signingVector.bundle), "utf8");
      writeFileSync(keysPath, JSON.stringify(vectors.signingVector.publicKeys), "utf8");

      const inspectOut = execFileSync(process.execPath, ["dist/cli/index.js", "inspect", bundlePath], {
        encoding: "utf8",
      });
      const inspected = JSON.parse(inspectOut) as { version: string; assumptionClasses: string[] };
      assert.equal(inspected.version, "cp.sig.v1");
      assert.deepEqual(inspected.assumptionClasses, ["module-lattice", "hash-function"]);

      const policyOut = execFileSync(
        process.execPath,
        ["dist/cli/index.js", "policy-check", bundlePath, "--policy", "multi-family-hedged"],
        { encoding: "utf8" },
      );
      const policyParsed = JSON.parse(policyOut) as { evaluation: { compliant: boolean } };
      assert.equal(policyParsed.evaluation.compliant, true);

      const verifyOut = execFileSync(
        process.execPath,
        [
          "dist/cli/index.js",
          "verify",
          payloadPath,
          bundlePath,
          "--keys",
          keysPath,
          "--policy",
          "multi-family-hedged",
          "--context",
          "conformance.sig.v1",
        ],
        { encoding: "utf8" },
      );
      const verifyParsed = JSON.parse(verifyOut) as { ok: boolean };
      assert.equal(verifyParsed.ok, true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
