import * as assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  CounterpoisePolicyError,
  Keyring,
  NodeCryptoProvider,
  POLICY_PRESETS,
  createPolicy,
  open,
  reseal,
  seal,
  sign,
  signBatch,
  verify,
  verifyRoot,
  type AlgorithmId,
  type CryptoProvider,
  type KemAlgorithmId,
  type PrivateKeyRecord,
  type SigAlgorithmId,
} from "../dist/index.js";

describe("key revocation & validity windows (I-11)", () => {
  it("unconditionally blocks revoked keys across sign, verify, verifyRoot, seal, and open", async () => {
    const ring = new Keyring();
    const kSig = ring.generate("ml-dsa-87", "sig-revoked-1");
    const kKem = ring.generate("ml-kem-1024", "kem-revoked-1");

    const baseCnsa = POLICY_PRESETS["cnsa-2.0"];
    const bundle = await sign("payload", { signers: [kSig.privateKey], policy: baseCnsa });
    const batch = await signBatch([{ itemId: "a.bin", payload: "a" }], {
      signers: [kSig.privateKey],
      policy: baseCnsa,
    });
    const env = await seal("secret", { recipients: [kKem.publicKey], policy: baseCnsa });

    const revokedPolicy = createPolicy({
      extends: "cnsa-2.0",
      revokedKeyIds: ["sig-revoked-1", "kem-revoked-1"],
    });

    // sign() blocked
    await assert.rejects(
      () => sign("new", { signers: [kSig.privateKey], policy: revokedPolicy }),
      CounterpoisePolicyError,
    );

    // verify() blocked
    const ver = await verify("payload", bundle, { expectedContext: bundle.context, resolveKey: ring, policy: revokedPolicy });
    assert.equal(ver.ok, false);
    assert.ok(ver.policy?.violations.some((v) => v.code === "KEY_REVOKED" && v.keyId === "sig-revoked-1"));

    // verifyRoot() blocked
    const verRoot = await verifyRoot(batch.rootBundle, { expectedContext: batch.rootBundle.context, resolveKey: ring, policy: revokedPolicy });
    assert.equal(verRoot.ok, false);
    assert.ok(verRoot.policy?.violations.some((v) => v.code === "KEY_REVOKED"));

    // seal() blocked
    await assert.rejects(
      () => seal("new-secret", { recipients: [kKem.publicKey], policy: revokedPolicy }),
      CounterpoisePolicyError,
    );

    // open() blocked before releasing plaintext
    await assert.rejects(
      () => open(env, { expectedContext: env.context, resolveKey: ring, policy: revokedPolicy }),
      CounterpoisePolicyError,
    );
  });

  it("enforces notBefore and notAfter on sign/verify/seal while allowing historical open() with reseal warning", async () => {
    const ring = new Keyring();
    const kSig = ring.generate("ml-dsa-87", {
      keyId: "sig-window",
      notBefore: "2026-01-01T00:00:00.000Z",
      notAfter: "2026-06-01T00:00:00.000Z",
    });
    const kKemOld = ring.generate("ml-kem-1024", {
      keyId: "kem-old",
      notBefore: "2026-01-01T00:00:00.000Z",
      notAfter: "2026-06-01T00:00:00.000Z",
    });
    const kKemFresh = ring.generate("ml-kem-1024", {
      keyId: "kem-fresh",
      notBefore: "2026-01-01T00:00:00.000Z",
      notAfter: "2028-01-01T00:00:00.000Z",
    });

    const activeClock = createPolicy({ extends: "cnsa-2.0", now: "2026-03-01T00:00:00.000Z" });
    const tooEarlyClock = createPolicy({ extends: "cnsa-2.0", now: "2025-12-01T00:00:00.000Z" });
    const expiredClock = createPolicy({ extends: "cnsa-2.0", now: "2026-12-03T00:00:00.000Z" });

    // Before notBefore -> rejected
    await assert.rejects(
      () => sign("hello", { signers: [kSig.privateKey], policy: tooEarlyClock }),
      CounterpoisePolicyError,
    );

    // Within window -> succeeds
    const bundle = await sign("hello", { signers: [kSig.privateKey], policy: activeClock });
    const env = await seal("archived-secret", { recipients: [kKemOld.publicKey], policy: activeClock });

    // After notAfter -> sign(), verify(), and seal() rejected
    await assert.rejects(
      () => sign("hello", { signers: [kSig.privateKey], policy: expiredClock }),
      CounterpoisePolicyError,
    );
    const expiredVer = await verify("hello", bundle, { expectedContext: bundle.context, resolveKey: ring, policy: expiredClock });
    assert.equal(expiredVer.ok, false);
    assert.ok(expiredVer.policy?.violations.some((v) => v.code === "KEY_EXPIRED"));

    // Historical verify opt-in -> passes with KEY_EXPIRED warning
    const historicalPolicy = createPolicy({
      extends: "cnsa-2.0",
      now: "2026-12-03T00:00:00.000Z",
      allowExpiredKeysForHistoricalVerify: true,
    });
    const histVer = await verify("hello", bundle, { expectedContext: bundle.context, resolveKey: ring, policy: historicalPolicy });
    assert.equal(histVer.ok, true);
    assert.ok(histVer.policy?.warnings.some((w) => w.code === "KEY_EXPIRED"));

    // seal() to expired key rejected
    await assert.rejects(
      () => seal("new", { recipients: [kKemOld.publicKey], policy: expiredClock }),
      CounterpoisePolicyError,
    );

    // open() with expired-but-unrevoked key succeeds with KEY_EXPIRED warning + needsUpgrade so we can reseal!
    const opened = await open(env, { expectedContext: env.context, resolveKey: ring, policy: expiredClock });
    assert.equal(Buffer.from(opened.plaintext).toString("utf8"), "archived-secret");
    assert.equal(opened.policy.needsUpgrade, true);
    assert.ok(opened.policy.warnings.some((w) => w.code === "KEY_EXPIRED"));

    const migrated = await reseal(env, { expectedContext: env.context,
      resolveKey: ring,
      readPolicy: expiredClock,
      targetPolicy: expiredClock,
      newRecipients: [kKemFresh.publicKey],
    });
    const reopened = await open(migrated, { expectedContext: migrated.context, resolveKey: ring, policy: expiredClock });
    assert.equal(reopened.policy.needsUpgrade, false);
    assert.equal(reopened.policy.warnings.length, 0);
  });

  it("supports non-exportable KMS/HSM CryptoProvider handles resolved strictly by keyId", async () => {
    class MockKms extends NodeCryptoProvider implements CryptoProvider {
      private readonly store = new Map<string, { alg: AlgorithmId; der: Uint8Array }>();

      provision<T extends AlgorithmId>(alg: T, keyId: string): PrivateKeyRecord<T> {
        const kp = super.generateKeyPair(alg, keyId);
        this.store.set(keyId, { alg, der: kp.privateKey.privateKeyDer });
        return {
          keyId,
          alg,
          privateKeyDer: new Uint8Array(0), // non-exportable handle
          publicKeyDer: kp.publicKey.publicKeyDer,
        };
      }

      override sign(alg: SigAlgorithmId, transcript: Uint8Array, _der: Uint8Array, keyId?: string): Uint8Array {
        const k = keyId ? this.store.get(keyId) : undefined;
        if (!k || k.alg !== alg) throw new Error("missing kms key");
        return super.sign(alg, transcript, k.der);
      }

      override decapsulate(alg: KemAlgorithmId, _der: Uint8Array, enc: Uint8Array, keyId?: string): Uint8Array {
        const k = keyId ? this.store.get(keyId) : undefined;
        if (!k || k.alg !== alg) throw new Error("missing kms key");
        return super.decapsulate(alg, k.der, enc);
      }
    }

    const kms = new MockKms();
    const sigHandle = kms.provision("ml-dsa-87", "kms://sig-1");
    const kemHandle = kms.provision("ml-kem-1024", "kms://kem-1");
    const policy = POLICY_PRESETS["cnsa-2.0"];

    const bundle = await sign("kms-msg", { signers: [sigHandle], policy, provider: kms });
    const ver = await verify("kms-msg", bundle, { expectedContext: bundle.context,
      resolveKey: () => ({ keyId: sigHandle.keyId, alg: sigHandle.alg, publicKeyDer: sigHandle.publicKeyDer }),
      policy,
    });
    assert.equal(ver.ok, true);

    const env = await seal("kms-secret", {
      recipients: [{ keyId: kemHandle.keyId, alg: kemHandle.alg, publicKeyDer: kemHandle.publicKeyDer }],
      policy,
    });
    const opened = await open(env, { expectedContext: env.context,
      resolveKey: () => kemHandle,
      policy,
      provider: kms,
    });
    assert.equal(Buffer.from(opened.plaintext).toString("utf8"), "kms-secret");
  });
});
