/**
 * Generates vectors/cp-v1-reject-vectors.json from the positive conformance vectors.
 *
 * Every case is a deliberately broken artifact that a conforming cp.v1 implementation must
 * refuse. Run with `npm run vectors:reject` after changing the positive vectors; the output is
 * deterministic, so re-running without changes produces an identical file.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const conformance = JSON.parse(readFileSync(join(root, "vectors/cp-v1-conformance.json"), "utf8"));
const merkle = JSON.parse(readFileSync(join(root, "vectors/cp-v1-merkle-conformance.json"), "utf8"));

type Json = Record<string, unknown>;
const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;

/** Flip the lowest bit of the byte at `index` (negative counts from the end) in a base64url field. */
function flipBit(b64u: string, index = 0): string {
  const bytes = Buffer.from(b64u, "base64url");
  const i = index < 0 ? bytes.length + index : index;
  bytes[i] = bytes[i]! ^ 0x01;
  return bytes.toString("base64url");
}

const sig = conformance.signingVector;
const env = conformance.envelopeVector;
const SIG_KEYS = "cp-v1-conformance.json#signingVector.publicKeys";
const ENV_KEYS = "cp-v1-conformance.json#envelopeVector.privateKeys";
const MERKLE_KEYS = "cp-v1-merkle-conformance.json#publicKeys";

const cases: Json[] = [];

function verifyCase(id: string, description: string, layer: string, mutate: (b: Json) => void, extra: Json = {}): void {
  const bundle = clone(sig.bundle) as Json;
  mutate(bundle);
  cases.push({
    id,
    description,
    operation: "verify",
    layer,
    keys: SIG_KEYS,
    policyPreset: sig.policyPreset,
    payloadUtf8: sig.payloadUtf8,
    expectedContext: sig.expectedContext,
    artifact: bundle,
    ...extra,
  });
}

function openCase(id: string, description: string, layer: string, mutate: (e: Json) => void, extra: Json = {}): void {
  const envelope = clone(env.envelope) as Json;
  mutate(envelope);
  cases.push({
    id,
    description,
    operation: "open",
    layer,
    keys: ENV_KEYS,
    policyPreset: env.policyPreset,
    expectedContext: env.expectedContext,
    artifact: envelope,
    ...extra,
  });
}

function inclusionCase(
  id: string,
  description: string,
  layer: string,
  mutate: (rootBundle: Json, proof: Json) => void,
  extra: Json = {},
): void {
  const item = merkle.items[1];
  const rootBundle = clone(merkle.rootBundle) as Json;
  const proof = clone(merkle.proofs[item.itemId]) as Json;
  mutate(rootBundle, proof);
  cases.push({
    id,
    description,
    operation: "verifyInclusion",
    layer,
    keys: MERKLE_KEYS,
    policyPreset: merkle.policyPreset,
    payloadUtf8: item.payloadUtf8,
    expectedContext: merkle.expectedContext,
    expectedItemId: item.itemId,
    rootBundle,
    proof,
    ...extra,
  });
}

type Sig = { keyId: string; alg: string; sig: string };
type Grant = { grantId: string; components: { keyId: string; alg: string; enc: string }[] };

// ---- cp.sig.v1 direct bundles
verifyCase("sig-stripped-signer", "One of two signatures removed; the survivor committed to both signers", "crypto", (b) => {
  b["signatures"] = (b["signatures"] as Sig[]).slice(1);
});
verifyCase("sig-unsorted-signers", "Signature entries out of canonical order", "structure", (b) => {
  b["signatures"] = [...(b["signatures"] as Sig[])].reverse();
});
verifyCase("sig-duplicate-signer", "The same signature entry listed twice", "structure", (b) => {
  const s = b["signatures"] as Sig[];
  b["signatures"] = [s[0], s[0], ...s.slice(1)];
});
verifyCase("sig-flipped-signature-bit", "One bit flipped in the first signature", "crypto", (b) => {
  const s = b["signatures"] as Sig[];
  s[0]!.sig = flipBit(s[0]!.sig, 10);
});
verifyCase("sig-wrong-expected-context", "Verifier expects a different context than the bundle carries", "binding", () => {}, {
  expectedContext: "conformance.sig.v2",
});
verifyCase("sig-tampered-context", "Bundle context rewritten (and the verifier expects the new value)", "crypto", (b) => {
  b["context"] = "conformance.sig.v2";
}, { expectedContext: "conformance.sig.v2" });
verifyCase("sig-spoofed-policy-id", "Header policyId rewritten to a weaker preset; it is bound into T_sig", "crypto", (b) => {
  b["policyId"] = "legacy-2025@2025-01";
});
verifyCase("sig-payload-mismatch", "Bundle checked against a different payload", "crypto", () => {}, {
  payloadUtf8: `${sig.payloadUtf8} (modified)`,
});
verifyCase("sig-payload-digest-length", "payloadDigest truncated to 31 bytes", "structure", (b) => {
  b["payloadDigest"] = Buffer.from(b["payloadDigest"] as string, "base64url").subarray(0, 31).toString("base64url");
});
verifyCase("sig-wrong-mode", "Direct bundle relabelled as merkle-inclusion", "structure", (b) => {
  b["mode"] = "merkle-inclusion";
  b["treeSize"] = 1;
});
verifyCase("sig-policy-cnsa-2.0", "Valid ML-DSA-87 + SLH-DSA-128s bundle under cnsa-2.0, which admits only CNSA 2.0 algorithms", "policy", () => {}, {
  policyPreset: "cnsa-2.0",
});

// ---- cp.env.v1 envelopes
openCase("env-flipped-enc-bit", "One bit flipped in the ML-KEM-1024 ciphertext", "crypto", (e) => {
  const comps = (e["grants"] as Grant[])[0]!.components;
  const ml = comps.find((c) => c.alg.startsWith("ml-kem"))!;
  ml.enc = flipBit(ml.enc, 100);
});
openCase("env-stripped-kem-component", "The ECDH-P384 component removed from the grant", "crypto", (e) => {
  const g = (e["grants"] as Grant[])[0]!;
  g.components = g.components.filter((c) => !c.alg.startsWith("ecdh"));
});
openCase("env-flipped-ciphertext-bit", "One bit flipped in the payload ciphertext", "crypto", (e) => {
  e["ciphertext"] = flipBit(e["ciphertext"] as string, 0);
});
openCase("env-flipped-tag-bit", "One bit flipped in the payload tag", "crypto", (e) => {
  e["tag"] = flipBit(e["tag"] as string, -1);
});
openCase("env-flipped-wrapped-dek-bit", "One bit flipped in the wrapped DEK", "crypto", (e) => {
  const g = (e["grants"] as (Grant & { wrappedDek: string })[])[0]!;
  g.wrappedDek = flipBit(g.wrappedDek, 0);
});
openCase("env-wrong-expected-context", "Opener expects a different context than the envelope carries", "binding", () => {}, {
  expectedContext: "conformance.env.v2",
});
openCase("env-tampered-context", "Envelope context rewritten (and the opener expects the new value)", "crypto", (e) => {
  e["context"] = "conformance.env.v2";
}, { expectedContext: "conformance.env.v2" });
openCase("env-renamed-grant", "Grant ID rewritten; it is bound into the combiner salt", "crypto", (e) => {
  (e["grants"] as Grant[])[0]!.grantId = "vec-grant-2";
});
openCase("env-short-tag", "Payload tag truncated to 12 bytes", "structure", (e) => {
  e["tag"] = Buffer.from(e["tag"] as string, "base64url").subarray(0, 12).toString("base64url");
});

// ---- cp.proof.v1 inclusion proofs against a cp.sig.v1 Merkle root
inclusionCase("merkle-proof-wrong-tree-size", "Proof claims a different treeSize than the signed root", "crypto", (_r, p) => {
  p["treeSize"] = (p["treeSize"] as number) + 1;
});
inclusionCase("merkle-item-swap", "Valid proof for one item presented under another item's ID", "binding", () => {}, {
  expectedItemId: merkle.items[2].itemId,
});
inclusionCase("merkle-flipped-audit-path-bit", "One bit flipped in an audit-path sibling", "crypto", (_r, p) => {
  const path = p["auditPath"] as string[];
  path[0] = flipBit(path[0]!, 0);
});
inclusionCase("merkle-truncated-audit-path", "Audit path one sibling short", "crypto", (_r, p) => {
  p["auditPath"] = (p["auditPath"] as string[]).slice(0, -1);
});
inclusionCase("merkle-root-tree-size", "Signed root's treeSize rewritten; treeSize is bound into T_sig", "crypto", (r, p) => {
  r["treeSize"] = (r["treeSize"] as number) + 1;
  p["treeSize"] = r["treeSize"];
});
inclusionCase("merkle-payload-mismatch", "Proof checked against different item bytes", "crypto", () => {}, {
  payloadUtf8: "not-the-signed-payload",
});
inclusionCase("merkle-wrong-expected-context", "Verifier expects a different context than the root carries", "binding", () => {}, {
  expectedContext: "conformance.merkle.v2",
});

const out = {
  specVersion: "cp.v1",
  description:
    "Negative conformance vectors. Every case must be rejected: verify and verifyInclusion return ok === false, and open throws. Keys come from the positive vector files named in each case's `keys` field. `layer` says where the reference implementation rejects (structure, binding, crypto or policy); other implementations only need to reject.",
  generatedFrom: ["cp-v1-conformance.json", "cp-v1-merkle-conformance.json"],
  cases,
};
writeFileSync(join(root, "vectors/cp-v1-reject-vectors.json"), JSON.stringify(out, null, 2) + "\n", "utf8");
console.log(`Wrote ${cases.length} reject vectors to vectors/cp-v1-reject-vectors.json`);
