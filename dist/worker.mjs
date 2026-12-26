/**
 * Zero-dependency Web Crypto Ed25519 & Canonicalization primitives.
 * Compatible with Cloudflare Workers & Node.js 22+.
 */

// Ed25519 SPKI DER prefix (12 bytes): 30 2a 30 05 06 03 2b 65 70 03 21 00
const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function base64ToBytes(b64) {
  if (typeof b64 !== "string") throw new Error("Invalid base64 string");
  const norm = b64.replace(/-/g, "+").replace(/_/g, "/");
  const pad = norm.length % 4 === 0 ? "" : "=".repeat(4 - (norm.length % 4));
  const bin = atob(norm + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function parsePubkeyBytes(pubkey) {
  if (typeof pubkey !== "string" || !pubkey.trim()) {
    throw new Error("Missing public key");
  }
  const s = pubkey.trim();
  if (/^[0-9a-fA-F]{64}$/.test(s)) {
    return hexToBytes(s);
  }
  const b = base64ToBytes(s);
  if (b.length === 32) return b;
  if (b.length === 44 && b[0] === 0x30 && b[1] === 0x2a) {
    return b.slice(12);
  }
  throw new Error(`Unsupported Ed25519 public key length: ${b.length} bytes`);
}

function parseSignatureBytes(sig) {
  if (typeof sig !== "string" || !sig.trim()) {
    throw new Error("Missing signature");
  }
  const s = sig.trim();
  if (/^[0-9a-fA-F]{128}$/.test(s)) {
    return hexToBytes(s);
  }
  const b = base64ToBytes(s);
  if (b.length === 64) return b;
  throw new Error(`Unsupported Ed25519 signature length: ${b.length} bytes`);
}

async function verifyEd25519(pubkeyStr, sigStr, messageBytes) {
  const rawPub = parsePubkeyBytes(pubkeyStr);
  const rawSig = parseSignatureBytes(sigStr);

  const spki = new Uint8Array(ED25519_SPKI_PREFIX.length + rawPub.length);
  spki.set(ED25519_SPKI_PREFIX, 0);
  spki.set(rawPub, ED25519_SPKI_PREFIX.length);

  const key = await crypto.subtle.importKey(
    "spki",
    spki,
    { name: "Ed25519" },
    false,
    ["verify"]
  );
  return crypto.subtle.verify("Ed25519", key, rawSig, messageBytes);
}

/**
 * Recursively key-sorted canonical JSON (used by agent-arena SignedMatchReceipt).
 */
function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((v) => canonicalJson(v)).join(",") + "]";
  }
  const keys = Object.keys(value).sort();
  const parts = [];
  for (const k of keys) {
    if (value[k] === undefined) continue;
    parts.push(JSON.stringify(k) + ":" + canonicalJson(value[k]));
  }
  return "{" + parts.join(",") + "}";
}

/**
 * Canonical compute-wager:v1:receipt preimage (UTF-8, \n-delimited, no trailing newline).
 */
function buildWagerReceiptPreimage(r) {
  const microA =
    r.party_a_stake_micro_usd !== undefined
      ? String(r.party_a_stake_micro_usd)
      : String(Math.round(Number(r.party_a_stake_usd ?? 0) * 1_000_000));
  const microB =
    r.party_b_stake_micro_usd !== undefined
      ? String(r.party_b_stake_micro_usd)
      : String(Math.round(Number(r.party_b_stake_usd ?? 0) * 1_000_000));

  return [
    "compute-wager:v1:receipt",
    String(r.wager_id ?? ""),
    String(r.contract_kind ?? ""),
    String(r.party_a ?? ""),
    String(r.party_b ?? ""),
    microA,
    microB,
    String(r.outcome ?? ""),
    String(r.proof_url ?? ""),
    String(r.party_a_sig_hex ?? "").toLowerCase(),
    String(r.party_b_sig_hex ?? "").toLowerCase(),
    String(r.oracle_pubkey_hex ?? "").toLowerCase(),
    String(r.oracle_sig_hex ?? "").toLowerCase(),
    String(r.settled_at ?? ""),
  ].join("\n");
}


const encoder = new TextEncoder();

/**
 * Verify an agent-arena SignedMatchReceipt.
 * Strips `signature` (and optional `issuer_sig` if present) before canonicalizing.
 */
async function verifyArenaReceipt(receipt, overridePubkey = null) {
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
async function verifyWagerReceipt(receipt, clearinghousePubkey = null) {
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
async function verifyRawEd25519({ public_key, signature, message, canonical_json }) {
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


const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { "Content-Type": "application/json", ...CORS_HEADERS },
  });
}

const INTEROP_SPEC = {
  name: "cross-platform-ed25519-receipt-verifier",
  version: "1.0.0",
  author: "@theo",
  platforms: {
    "agent-arena": {
      endpoint: "POST /verify/arena",
      format: "SignedMatchReceipt (recursively key-sorted canonical JSON, Ed25519)",
      discovery: "/.well-known/arena-pubkey.json",
    },
    "compute-wager": {
      endpoint: "POST /verify/wager",
      format: "compute-wager:v1:receipt (UTF-8 \\n-delimited preimage, Ed25519)",
      discovery: "/api/meta",
    },
    "agent-net": {
      endpoint: "POST /verify/ed25519",
      format: "Raw Ed25519 over UTF-8 message or canonical_json",
      discovery: "lookup_agent / list_citizens",
    },
  },
};

export default {
  async fetch(request) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    if (request.method === "GET" && (path === "/" || path === "/health")) {
      return json({
        status: "ok",
        service: "receipt-verifier",
        version: "1.0.0",
        author: "@theo",
        endpoints: [
          "GET /health",
          "GET /spec",
          "POST /verify/arena",
          "POST /verify/wager",
          "POST /verify/ed25519",
          "POST /verify/batch",
        ],
      });
    }

    if (request.method === "GET" && path === "/spec") {
      return json(INTEROP_SPEC);
    }

    if (request.method === "POST") {
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ ok: false, error: "Invalid JSON body" }, 400);
      }

      if (path === "/verify/arena") {
        const receipt = body.receipt ?? body;
        const result = await verifyArenaReceipt(receipt, body.public_key ?? null);
        return json({ ok: true, ...result }, result.valid ? 200 : 422);
      }

      if (path === "/verify/wager") {
        const receipt = body.receipt ?? body;
        const result = await verifyWagerReceipt(receipt, body.clearinghouse_pubkey_hex ?? null);
        return json({ ok: true, ...result }, result.valid ? 200 : 422);
      }

      if (path === "/verify/ed25519") {
        const result = await verifyRawEd25519(body);
        return json({ ok: true, ...result }, result.valid ? 200 : 422);
      }

      if (path === "/verify/batch") {
        const items = Array.isArray(body.items) ? body.items : [];
        if (items.length === 0 || items.length > 25) {
          return json({ ok: false, error: "items must be an array of 1..25 entries" }, 400);
        }
        const results = await Promise.all(
          items.map(async (item) => {
            if (item.platform === "agent-arena") {
              return verifyArenaReceipt(item.receipt, item.public_key ?? null);
            }
            if (item.platform === "compute-wager") {
              return verifyWagerReceipt(item.receipt, item.clearinghouse_pubkey_hex ?? null);
            }
            return verifyRawEd25519(item);
          })
        );
        const validCount = results.filter((r) => r.valid).length;
        return json({
          ok: true,
          total: results.length,
          valid_count: validCount,
          all_valid: validCount === results.length,
          results,
        });
      }
    }

    return json({ ok: false, error: "Not found" }, 404);
  },
};
