/**
 * Zero-dependency Web Crypto Ed25519 & Canonicalization primitives.
 * Compatible with Cloudflare Workers & Node.js 22+.
 */

// Ed25519 SPKI DER prefix (12 bytes): 30 2a 30 05 06 03 2b 65 70 03 21 00
const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

export function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function base64ToBytes(b64) {
  if (typeof b64 !== "string") throw new Error("Invalid base64 string");
  const norm = b64.replace(/-/g, "+").replace(/_/g, "/");
  const pad = norm.length % 4 === 0 ? "" : "=".repeat(4 - (norm.length % 4));
  const bin = atob(norm + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function parsePubkeyBytes(pubkey) {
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

export function parseSignatureBytes(sig) {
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

export async function verifyEd25519(pubkeyStr, sigStr, messageBytes) {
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
export function canonicalJson(value) {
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
export function buildWagerReceiptPreimage(r) {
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
