import * as assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  CounterpoiseCryptoError,
  CounterpoisePolicyError,
  Keyring,
  POLICY_PRESETS,
  createPolicy,
  open,
  openAuthenticated,
  seal,
  sealAuthenticated,
  type EncryptedEnvelope,
} from "../dist/index.js";

describe("sender-authenticated envelopes (sealAuthenticated / openAuthenticated)", () => {
  // Sender identity: hedged ML-DSA-87 + SLH-DSA signature keys.
  const senderRing = new Keyring();
  const aliceMlDsa = senderRing.generate("ml-dsa-87", "alice-mldsa87");
  const aliceSlh = senderRing.generate("slh-dsa-sha2-128f", "alice-slh128f");
  const malloryRing = new Keyring();
  const malloryMlDsa = malloryRing.generate("ml-dsa-87", "alice-mldsa87"); // same keyId, different key
  const mallorySlh = malloryRing.generate("slh-dsa-sha2-128f", "alice-slh128f");

  // Recipients.
  const bobRing = new Keyring();
  const bobP384 = bobRing.generate("ecdh-p384", "bob-p384");
  const bobMlKem = bobRing.generate("ml-kem-1024", "bob-mlkem1024");
  const carolRing = new Keyring();
  const carolP384 = carolRing.generate("ecdh-p384", "carol-p384");
  const carolMlKem = carolRing.generate("ml-kem-1024", "carol-mlkem1024");

  const hedged = POLICY_PRESETS["multi-family-hedged"];
  const senderPublic = Keyring.fromSerializedPublicKeys(senderRing.exportPublicKeys());
  const message = "wire $1M to account 42 — alice";

  async function sealFromAlice(): Promise<EncryptedEnvelope> {
    return sealAuthenticated(message, {
      recipients: [bobP384.publicKey, bobMlKem.publicKey],
      signers: [aliceMlDsa.privateKey, aliceSlh.privateKey],
      policy: hedged,
      context: "payments.v1",
    });
  }

  it("round-trips and reports the authenticated sender keys", async () => {
    const env = await sealFromAlice();
    assert.equal(env.v, "cp.env.v1", "wire format is an ordinary cp.env.v1 envelope");
    const opened = await openAuthenticated(env, {
      resolveKey: bobRing,
      senderKeys: senderPublic,
      policy: hedged,
      expectedContext: "payments.v1",
    });
    assert.equal(Buffer.from(opened.plaintext).toString("utf8"), message);
    assert.deepEqual([...opened.senderKeyIds].sort(), ["alice-mldsa87", "alice-slh128f"]);
    assert.equal(opened.sender.ok, true);
    assert.equal(opened.recipients.length, 1);
    assert.equal(opened.recipients[0]!.grantId, "primary");
  });

  it("supports multiple grants: every recipient authenticates the same sender", async () => {
    const env = await sealAuthenticated(message, {
      grants: [
        { grantId: "carol", recipients: [carolMlKem.publicKey, carolP384.publicKey] },
        { grantId: "bob", recipients: [bobP384.publicKey, bobMlKem.publicKey] },
      ],
      signers: [aliceMlDsa.privateKey, aliceSlh.privateKey],
      policy: hedged,
    });
    for (const ring of [bobRing, carolRing]) {
      const opened = await openAuthenticated(env, { expectedContext: env.context, resolveKey: ring, senderKeys: senderPublic, policy: hedged });
      assert.equal(Buffer.from(opened.plaintext).toString("utf8"), message);
      assert.deepEqual(
        opened.recipients.map((g) => g.grantId),
        ["bob", "carol"],
      );
    }
  });

  it("detects surreptitious forwarding: Bob cannot re-seal Alice's signed message to Carol", async () => {
    const env = await sealFromAlice();
    // Bob decrypts the raw framed plaintext (signature + body) and re-seals it to Carol.
    const raw = await open(env, { expectedContext: env.context, resolveKey: bobRing, policy: hedged });
    const forwarded = await seal(raw.plaintext, {
      recipients: [carolP384.publicKey, carolMlKem.publicKey],
      policy: hedged,
      context: "payments.v1",
    });
    await assert.rejects(
      () => openAuthenticated(forwarded, { expectedContext: forwarded.context, resolveKey: carolRing, senderKeys: senderPublic, policy: hedged }),
      (err: unknown) =>
        err instanceof CounterpoiseCryptoError && /recipients differ from those the sender signed for/.test(err.message),
    );
  });

  it("detects forwarding even when the forwarder reuses the original grantId and keyIds", async () => {
    const env = await sealFromAlice();
    const raw = await open(env, { expectedContext: env.context, resolveKey: bobRing, policy: hedged });
    // Mallory-controlled keys that impersonate Bob's keyIds: the committed pk hashes differ.
    const fakeBob = new Keyring();
    const fakeP384 = fakeBob.generate("ecdh-p384", "bob-p384");
    const fakeMlKem = fakeBob.generate("ml-kem-1024", "bob-mlkem1024");
    const forwarded = await seal(raw.plaintext, {
      recipients: [fakeP384.publicKey, fakeMlKem.publicKey],
      policy: hedged,
      context: "payments.v1",
    });
    await assert.rejects(
      () => openAuthenticated(forwarded, { expectedContext: forwarded.context, resolveKey: fakeBob, senderKeys: senderPublic, policy: hedged }),
      CounterpoiseCryptoError,
    );
  });

  it("rejects a signature from keys the opener does not trust as the sender", async () => {
    const env = await sealAuthenticated(message, {
      recipients: [bobP384.publicKey, bobMlKem.publicKey],
      signers: [malloryMlDsa.privateKey, mallorySlh.privateKey],
      policy: hedged,
      context: "payments.v1",
    });
    await assert.rejects(
      () => openAuthenticated(env, { expectedContext: env.context, resolveKey: bobRing, senderKeys: senderPublic, policy: hedged }),
      (err: unknown) => err instanceof CounterpoiseCryptoError && /Sender authentication failed/.test(err.message),
    );
  });

  it("rejects plain seal() envelopes and tampered ciphertext", async () => {
    const plain = await seal(message, { recipients: [bobP384.publicKey, bobMlKem.publicKey], policy: hedged });
    await assert.rejects(
      () => openAuthenticated(plain, { expectedContext: plain.context, resolveKey: bobRing, senderKeys: senderPublic, policy: hedged }),
      (err: unknown) => err instanceof CounterpoiseCryptoError && /not sender-authenticated/.test(err.message),
    );

    const env = await sealFromAlice();
    const ct = Buffer.from(env.ciphertext, "base64url");
    ct[ct.length - 1]! ^= 0x01;
    const tampered = { ...env, ciphertext: ct.toString("base64url") };
    await assert.rejects(
      () => openAuthenticated(tampered, { expectedContext: tampered.context, resolveKey: bobRing, senderKeys: senderPublic, policy: hedged }),
      CounterpoiseCryptoError,
    );
  });

  it("rejects an envelope whose grants were stripped after sealing", async () => {
    const env = await sealAuthenticated(message, {
      grants: [
        { grantId: "bob", recipients: [bobP384.publicKey, bobMlKem.publicKey] },
        { grantId: "carol", recipients: [carolP384.publicKey, carolMlKem.publicKey] },
      ],
      signers: [aliceMlDsa.privateKey, aliceSlh.privateKey],
      policy: hedged,
    });
    const stripped = { ...env, grants: env.grants.filter((g) => g.grantId === "bob") };
    await assert.rejects(
      () => openAuthenticated(stripped, { expectedContext: stripped.context, resolveKey: bobRing, senderKeys: senderPublic, policy: hedged }),
      CounterpoiseCryptoError,
    );
  });

  it("enforces signing policy at seal time and the opener's sender policy at open time", async () => {
    // A single-family sender signature is refused by the hedged policy when sealing...
    await assert.rejects(
      () =>
        sealAuthenticated(message, {
          recipients: [bobP384.publicKey, bobMlKem.publicKey],
          signers: [aliceMlDsa.privateKey],
          policy: hedged,
        }),
      CounterpoisePolicyError,
    );
    // ...and refused by the opener's hedged sender policy even if the sender used a looser one.
    const env = await sealAuthenticated(message, {
      recipients: [bobP384.publicKey, bobMlKem.publicKey],
      signers: [aliceMlDsa.privateKey],
      policy: hedged,
      signingPolicy: POLICY_PRESETS["cnsa-2.0"],
    });
    await assert.rejects(
      () => openAuthenticated(env, { expectedContext: env.context, resolveKey: bobRing, senderKeys: senderPublic, policy: hedged }),
      CounterpoisePolicyError,
    );
    const opened = await openAuthenticated(env, { expectedContext: env.context,
      resolveKey: bobRing,
      senderKeys: senderPublic,
      policy: hedged,
      senderPolicy: POLICY_PRESETS["cnsa-2.0"],
    });
    assert.equal(Buffer.from(opened.plaintext).toString("utf8"), message);
  });

  it("rejects a revoked sender key even in audit mode", async () => {
    const env = await sealFromAlice();
    const revoking = createPolicy({
      id: "revokes-alice",
      extends: "multi-family-hedged",
      mode: "audit",
      revokedKeyIds: ["alice-mldsa87"],
    });
    await assert.rejects(
      () => openAuthenticated(env, { expectedContext: env.context, resolveKey: bobRing, senderKeys: senderPublic, policy: hedged, senderPolicy: revoking }),
      CounterpoisePolicyError,
    );
  });
});
