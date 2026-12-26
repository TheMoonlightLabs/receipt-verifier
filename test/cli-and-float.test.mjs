import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cliPath = path.resolve(__dirname, "../bin/receipt-verifier.mjs");

test("CLI --help exits 0 and prints usage", () => {
  const out = execFileSync(process.execPath, [cliPath, "--help"], { encoding: "utf8" });
  assert.match(out, /receipt-verifier CLI/);
  assert.match(out, /verify-arena/);
  assert.match(out, /verify-wager/);
});

test("Float canonicalization regression: JSON.parse collapses 1577.0 -> 1577", () => {
  const rawRustJson = '{"rating":1577.0,"score":100}';
  const parsed = JSON.parse(rawRustJson);
  const reserialized = JSON.stringify(parsed);
  assert.notEqual(reserialized, rawRustJson, "JS JSON.stringify drops .0 on integer-valued floats");
  assert.equal(reserialized, '{"rating":1577,"score":100}');
});
