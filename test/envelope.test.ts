import * as assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  CounterpoiseCryptoError,
  CounterpoisePolicyError,
  Keyring,
  POLICY_PRESETS,
  decodeBase64Url,
  encodeBase64Url,
  inspect,
  needsUpgrade,
  open,
  reseal,
  rewrap,
  seal,
  type EncryptedEnvelope,
} from "../dist/index.js";

describe("multi-family hybrid envelope encryption (cp.env.v1)", () => {
  const ring = new Keyring();
  const kX25519 = ring.generate("x25519", "x25519-1");
  const kP384 = ring.generate("ecdh-p384", "p384-1");
  const kMlKem768 = ring.generate("ml-kem-768", "mlkem768-1");
  const kMlKem1024 = ring.generate("ml-kem-1024", "mlkem1024-1");

  const secret = "sensitive-record-payload-2026";

  it("seals and opens across all single and multi-family KEM configurations", async () => {
    const permissive = POLICY_PRESETS["legacy-2025"];
    const configs = [
      [kX25519.publicKey],
      [kP384.publicKey],
      [kMlKem768.publicKey],
      [kMlKem1024.publicKey],
      [kX25519.publicKey, kMlKem768.publicKey],
      [kMlKem1024.publicKey, kP384.publicKey], // reversed to test canonical sorting
    ];

    for (const recipients of configs) {
      const env = await seal(secret, {
        recipients,
        policy: permissive,
        context: "db.secret.v1",
      });
      const opened = await open(env, {
        resolveKey: ring,
        policy: permissive,
        expectedContext: "db.secret.v1",
      });
      assert.equal(Buffer.from(opened.plaintext).toString("utf8"), secret);
    }
  });

  it("enforces multi-family-hedged policy on both seal() and open()", async () => {
    const hedged = POLICY_PRESETS["multi-family-hedged"];

    // Single-family ML-KEM-1024 fails hedged diversity requirement (only 1 assumption class)
    await assert.rejects(
      () => seal(secret, { recipients: [kMlKem1024.publicKey], policy: hedged }),
      CounterpoisePolicyError,
    );

    // P-384 + ML-KEM-1024 satisfies hedged policy (ECDLP + Module-Lattice, Level 5, no ecc-256)
    const env = await seal(secret, {
      recipients: [kP384.publicKey, kMlKem1024.publicKey],
      policy: hedged,
      context: "vault.v1",
    });
    const info = inspect(env);
    assert.deepEqual(new Set(info.assumptionClasses), new Set(["elliptic-curve-dlog", "module-lattice"]));

    const opened = await open(env, {
      resolveKey: ring,
      policy: hedged,
      expectedContext: "vault.v1",
    });
    assert.equal(Buffer.from(opened.plaintext).toString("utf8"), secret);
    assert.equal(opened.policy.compliant, true);
  });

  it("never releases plaintext when an envelope violates enforced open() policy", async () => {
    const legacyEnv = await seal(secret, {
      recipients: [kX25519.publicKey],
      policy: POLICY_PRESETS["legacy-2025"],
    });

    await assert.rejects(
      () =>
        open(legacyEnv, { expectedContext: legacyEnv.context,
          resolveKey: ring,
          policy: POLICY_PRESETS["cnsa-2.0"],
        }),
      CounterpoisePolicyError,
    );
  });

  it("defeats KEM component stripping, ciphertext tampering, and context tampering", async () => {
    const env = await seal(secret, {
      recipients: [kP384.publicKey, kMlKem1024.publicKey],
      policy: POLICY_PRESETS["multi-family-hedged"],
      context: "vault.v1",
    });

    // 1. Component stripping (remove ml-kem-1024 from grant)
    const stripped: EncryptedEnvelope = {
      ...env,
      grants: [
        {
          ...env.grants[0]!,
          components: [env.grants[0]!.components[0]!],
        },
      ],
    };
    await assert.rejects(
      () =>
        open(stripped, {
          resolveKey: ring,
          policy: POLICY_PRESETS["legacy-2025"],
          expectedContext: "vault.v1",
        }),
      CounterpoiseCryptoError,
    );

    // 2. Flip 1 bit in ML-KEM-1024 ciphertext (ML-KEM implicit rejection -> wrong KEK -> wrap GCM fails)
    const mlComp = env.grants[0]!.components[1]!;
    const tamperedEnc = new Uint8Array(decodeBase64Url(mlComp.enc));
    tamperedEnc[0] = (tamperedEnc[0] ?? 0) ^ 0xff;
    const tamperedKem: EncryptedEnvelope = {
      ...env,
      grants: [
        {
          ...env.grants[0]!,
          components: [
            env.grants[0]!.components[0]!,
            { ...mlComp, enc: encodeBase64Url(tamperedEnc) },
          ],
        },
      ],
    };
    await assert.rejects(
      () =>
        open(tamperedKem, {
          resolveKey: ring,
          policy: POLICY_PRESETS["multi-family-hedged"],
          expectedContext: "vault.v1",
        }),
      CounterpoiseCryptoError,
    );

    // 3. Context swap
    const tamperedCtx: EncryptedEnvelope = { ...env, context: "other.ctx" };
    await assert.rejects(
      () =>
        open(tamperedCtx, { expectedContext: tamperedCtx.context,
          resolveKey: ring,
          policy: POLICY_PRESETS["multi-family-hedged"],
        }),
      CounterpoiseCryptoError,
    );
  });

  it("distinguishes rewrap() (preserves payload ciphertext) from reseal() (fresh DEK & ciphertext)", async () => {
    const legacyEnv = await seal(secret, {
      recipients: [kX25519.publicKey],
      policy: POLICY_PRESETS["legacy-2025"],
      context: "records.v1",
    });

    const upgradeCheck = needsUpgrade(legacyEnv, POLICY_PRESETS["ecc256-sunset"]);
    assert.equal(upgradeCheck.upgrade, true);
    assert.equal(upgradeCheck.action, "reseal");

    // rewrap keeps identical ciphertext & nonce while upgrading grant to multi-family-hedged
    const rewrapped = await rewrap(legacyEnv, { expectedContext: legacyEnv.context,
      resolveKey: ring,
      readPolicy: POLICY_PRESETS["ecc256-sunset"],
      targetPolicy: POLICY_PRESETS["multi-family-hedged"],
      newRecipients: [kP384.publicKey, kMlKem1024.publicKey],
      newGrantId: "hedged-2026",
    });
    assert.equal(rewrapped.ciphertext, legacyEnv.ciphertext);
    assert.equal(rewrapped.nonce, legacyEnv.nonce);

    const openedRewrapped = await open(rewrapped, {
      resolveKey: ring,
      policy: POLICY_PRESETS["multi-family-hedged"],
      expectedContext: "records.v1",
    });
    assert.equal(Buffer.from(openedRewrapped.plaintext).toString("utf8"), secret);

    // reseal generates brand-new DEK, nonce, and ciphertext
    const resealed = await reseal(legacyEnv, { expectedContext: legacyEnv.context,
      resolveKey: ring,
      readPolicy: POLICY_PRESETS["ecc256-sunset"],
      targetPolicy: POLICY_PRESETS["multi-family-hedged"],
      newRecipients: [kP384.publicKey, kMlKem1024.publicKey],
      newGrantId: "resealed-2026",
    });
    assert.notEqual(resealed.nonce, legacyEnv.nonce);
    assert.notEqual(resealed.ciphertext, legacyEnv.ciphertext);

    const openedResealed = await open(resealed, {
      resolveKey: ring,
      policy: POLICY_PRESETS["multi-family-hedged"],
      expectedContext: "records.v1",
    });
    assert.equal(Buffer.from(openedResealed.plaintext).toString("utf8"), secret);
  });

  it("prefers the strongest compliant grant in multi-grant migration envelopes", async () => {
    const dualGrant = await seal(secret, {
      grants: [
        { grantId: "legacy-x25519", recipients: [kX25519.publicKey] },
        { grantId: "hedged-2026", recipients: [kP384.publicKey, kMlKem1024.publicKey] },
      ],
      policy: POLICY_PRESETS["legacy-2025"],
      context: "migration.v1",
    });

    // Under multi-family-hedged, open() automatically picks "hedged-2026" and succeeds!
    const opened = await open(dualGrant, {
      resolveKey: ring,
      policy: POLICY_PRESETS["multi-family-hedged"],
      expectedContext: "migration.v1",
    });
    assert.equal(opened.matchedGrantId, "hedged-2026");
    assert.equal(Buffer.from(opened.plaintext).toString("utf8"), secret);
  });
});
