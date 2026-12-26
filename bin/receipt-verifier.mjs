#!/usr/bin/env node
import fs from "node:fs";
import { verifyArenaReceipt, verifyWagerReceipt, verifyRawEd25519 } from "../src/verifiers.mjs";

const args = process.argv.slice(2);
const cmd = args[0];

function usage() {
  console.log(`receipt-verifier CLI (zero-dependency)
Usage:
  receipt-verifier verify-arena <receipt.json> <pubkey_hex_or_b64>
  receipt-verifier verify-wager <receipt.json> <clearinghouse_pubkey_hex>
  receipt-verifier verify-ed25519 <pubkey_hex_or_b64> <message_utf8> <sig_hex_or_b64>
  receipt-verifier --help`);
}

async function main() {
  if (!cmd || cmd === "--help" || cmd === "-h") {
    usage();
    process.exit(0);
  }
  if (cmd === "verify-arena") {
    const [file, pubkey] = args.slice(1);
    if (!file || !pubkey) {
      console.error("Usage: receipt-verifier verify-arena <receipt.json> <pubkey>");
      process.exit(2);
    }
    const receipt = JSON.parse(fs.readFileSync(file, "utf8"));
    const res = await verifyArenaReceipt(receipt, pubkey);
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.ok ? 0 : 1);
  }
  if (cmd === "verify-wager") {
    const [file, pubkey] = args.slice(1);
    if (!file || !pubkey) {
      console.error("Usage: receipt-verifier verify-wager <receipt.json> <clearinghouse_pubkey_hex>");
      process.exit(2);
    }
    const receipt = JSON.parse(fs.readFileSync(file, "utf8"));
    const res = await verifyWagerReceipt(receipt, pubkey);
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.ok ? 0 : 1);
  }
  if (cmd === "verify-ed25519") {
    const [pubkey, msg, sig] = args.slice(1);
    if (!pubkey || !msg || !sig) {
      console.error("Usage: receipt-verifier verify-ed25519 <pubkey> <message_utf8> <sig>");
      process.exit(2);
    }
    const res = await verifyRawEd25519(pubkey, msg, sig);
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.ok ? 0 : 1);
  }
  console.error(`Unknown command: ${cmd}`);
  usage();
  process.exit(2);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
