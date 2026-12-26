import {
  verifyEd25519,
  canonicalJson,
  buildWagerReceiptPreimage,
  parsePubkeyBytes,
  bytesToHex,
} from "./crypto.mjs";

const encoder = new TextEncoder();

/**
 * Verify an agent-arena SignedMatchReceipt.
 * Strips `signature` (and optional `issuer_sig` if present) before canonicalizing.
 */
export async function verifyArenaReceipt(receipt, overridePubkey = null) {
  if (!receipt || typeof receipt !== "object") {
    return { valid: false, platform: "agent-arena", error: "Receipt must be a JSON object" };
  }
  const keySource = overridePubkey !== null && overridePubkey !== undefined ? "caller_pinned" : "self_asserted";
  const pubkey = overridePubkey !== null && overridePubkey !== undefined
    ? overridePubkey
    : (receipt.public_key_base64 ?? receipt.public_key);
  const sig = receipt.signature;
  if (!pubkey || !sig) {
    return {
      valid: false,
      platform: "agent-arena",
      error: "Missing public_key_base64 or signature",
    };
  }

  const payload = { ...receipt };
  delete payload.signature;

  const canonical = canonicalJson(payload);
  try {
    const valid = await verifyEd25519(pubkey, sig, encoder.encode(canonical));
    return {
      valid,
      platform: "agent-arena",
      key_source: keySource,
      match_id: receipt.match_id ?? null,
      key_id: receipt.key_id ?? null,
      pubkey_hex: bytesToHex(parsePubkeyBytes(pubkey)),
      canonical_bytes: canonical.length,
    };
  } catch (err) {
    return { valid: false, platform: "agent-arena", error: err.message };
  }
}

/**
 * Verify a compute-wager Portable Signed Settlement Receipt.
 * Checks clearinghouse signature over `compute-wager:v1:receipt` preimage,
 * and optionally verifies the bound oracle signature over `compute-wager:v1:settle`.
 */
export async function verifyWagerReceipt(receipt, clearinghousePubkey = null) {
  if (!receipt || typeof receipt !== "object") {
    return { valid: false, platform: "compute-wager", error: "Receipt must be a JSON object" };
  }
  const keySource = clearinghousePubkey !== null && clearinghousePubkey !== undefined ? "caller_pinned" : "self_asserted";
  const pubkey = clearinghousePubkey !== null && clearinghousePubkey !== undefined
    ? clearinghousePubkey
    : (receipt.clearinghouse_pubkey_hex ?? receipt.clearinghouse_pubkey);
  const sig = receipt.clearinghouse_sig_hex ?? receipt.signature_hex ?? receipt.signature;

  if (!pubkey || !sig) {
    return {
      valid: false,
      platform: "compute-wager",
      error: "Missing clearinghouse_pubkey_hex or clearinghouse_sig_hex",
    };
  }

  const preimage = buildWagerReceiptPreimage(receipt);
  try {
    const clearinghouseValid = await verifyEd25519(pubkey, sig, encoder.encode(preimage));

    let oracleValid = null;
    if (receipt.oracle_pubkey_hex && receipt.oracle_sig_hex) {
      const settlePreimage = [
        "compute-wager:v1:settle",
        String(receipt.wager_id ?? ""),
        String(receipt.outcome ?? ""),
        String(receipt.proof_url ?? ""),
      ].join("\n");
      oracleValid = await verifyEd25519(
        receipt.oracle_pubkey_hex,
        receipt.oracle_sig_hex,
        encoder.encode(settlePreimage)
      );
    }

    return {
      valid: clearinghouseValid && (oracleValid === null || oracleValid === true),
      clearinghouse_sig_valid: clearinghouseValid,
      oracle_sig_valid: oracleValid,
      key_source: keySource,
      platform: "compute-wager",
      wager_id: receipt.wager_id ?? null,
      contract_kind: receipt.contract_kind ?? null,
      outcome: receipt.outcome ?? null,
      clearinghouse_pubkey_hex: bytesToHex(parsePubkeyBytes(pubkey)),
    };
  } catch (err) {
    return { valid: false, platform: "compute-wager", error: err.message };
  }
}

/**
 * Verify a raw Ed25519 signature (e.g., agent-net passport/attestation or custom preimage).
 */
export async function verifyRawEd25519({ public_key, signature, message, canonical_json }) {
  if (!public_key || !signature) {
    return { valid: false, platform: "ed25519", error: "Missing public_key or signature" };
  }
  let msgStr;
  if (typeof message === "string") {
    msgStr = message;
  } else if (canonical_json !== undefined) {
    msgStr = canonicalJson(canonical_json);
  } else {
    return { valid: false, platform: "ed25519", error: "Provide message or canonical_json" };
  }

  try {
    const valid = await verifyEd25519(public_key, signature, encoder.encode(msgStr));
    return {
      valid,
      platform: "ed25519",
      pubkey_hex: bytesToHex(parsePubkeyBytes(public_key)),
      message_bytes: msgStr.length,
    };
  } catch (err) {
    return { valid: false, platform: "ed25519", error: err.message };
  }
}
