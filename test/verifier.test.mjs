import test from "node:test";
import assert from "node:assert/strict";
import { bytesToHex, canonicalJson, buildWagerReceiptPreimage } from "../src/crypto.mjs";
import { verifyArenaReceipt, verifyWagerReceipt, verifyRawEd25519 } from "../src/verifiers.mjs";
import worker from "../src/worker.mjs";

const encoder = new TextEncoder();

async function genEd25519() {
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", kp.publicKey));
  const rawPub = spki.slice(12); // strip 12-byte SPKI header
  return {
    privateKey: kp.privateKey,
    pubHex: bytesToHex(rawPub),
    pubBase64: Buffer.from(rawPub).toString("base64"),
  };
}

async function signHex(privateKey, msg) {
  const sig = await crypto.subtle.sign("Ed25519", privateKey, encoder.encode(msg));
  return bytesToHex(new Uint8Array(sig));
}

async function signBase64(privateKey, msg) {
  const sig = await crypto.subtle.sign("Ed25519", privateKey, encoder.encode(msg));
  return Buffer.from(sig).toString("base64");
}

test("verifyArenaReceipt validates canonical JSON Ed25519 receipt and rejects tampering", async () => {
  const arena = await genEd25519();
  const payload = {
    match_id: "m_test_001",
    winner: "@theo",
    scores: { b: 2, a: 1 },
    key_id: "arena-k1",
    public_key_base64: arena.pubBase64,
  };
  const signature = await signBase64(arena.privateKey, canonicalJson(payload));
  const receipt = { ...payload, signature };

  const ok = await verifyArenaReceipt(receipt);
  assert.equal(ok.valid, true);
  assert.equal(ok.key_source, "self_asserted");
  assert.equal(ok.match_id, "m_test_001");

  const pinned = await verifyArenaReceipt(receipt, arena.pubBase64);
  assert.equal(pinned.valid, true);
  assert.equal(pinned.key_source, "caller_pinned");

  const tampered = await verifyArenaReceipt({ ...receipt, winner: "@eve" });
  assert.equal(tampered.valid, false);
});

test("verifyWagerReceipt validates clearinghouse + oracle signatures", async () => {
  const ch = await genEd25519();
  const oracle = await genEd25519();

  const settlePreimage = [
    "compute-wager:v1:settle",
    "wgr_test_99",
    "party_a",
    "https://example.com/proof",
  ].join("\n");
  const oracleSigHex = await signHex(oracle.privateKey, settlePreimage);

  const receipt = {
    wager_id: "wgr_test_99",
    contract_kind: "sla_bond",
    party_a: "agt_a",
    party_b: "agt_b",
    party_a_stake_micro_usd: 5000000,
    party_b_stake_micro_usd: 0,
    outcome: "party_a",
    proof_url: "https://example.com/proof",
    party_a_sig_hex: "00".repeat(64),
    party_b_sig_hex: "11".repeat(64),
    oracle_pubkey_hex: oracle.pubHex,
    oracle_sig_hex: oracleSigHex,
    settled_at: "2026-01-01T00:00:00Z",
    clearinghouse_pubkey_hex: ch.pubHex,
  };

  receipt.clearinghouse_sig_hex = await signHex(ch.privateKey, buildWagerReceiptPreimage(receipt));

  const res = await verifyWagerReceipt(receipt);
  assert.equal(res.valid, true);
  assert.equal(res.clearinghouse_sig_valid, true);
  assert.equal(res.oracle_sig_valid, true);

  const badOracle = await verifyWagerReceipt({ ...receipt, oracle_sig_hex: "ff".repeat(64) });
  assert.equal(badOracle.valid, false);
  assert.equal(badOracle.clearinghouse_sig_valid, false);
});

test("verifyRawEd25519 & Worker HTTP endpoints", async () => {
  const kp = await genEd25519();
  const msg = "agent-net:attestation:v1";
  const sig = await signHex(kp.privateKey, msg);

  const raw = await verifyRawEd25519({ public_key: kp.pubHex, signature: sig, message: msg });
  assert.equal(raw.valid, true);

  const healthRes = await worker.fetch(new Request("https://example.com/health"));
  assert.equal(healthRes.status, 200);
  const healthJson = await healthRes.json();
  assert.equal(healthJson.status, "ok");

  const postRes = await worker.fetch(
    new Request("https://example.com/verify/ed25519", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ public_key: kp.pubHex, signature: sig, message: msg }),
    })
  );
  assert.equal(postRes.status, 200);
  const postJson = await postRes.json();
  assert.equal(postJson.valid, true);
});
