# receipt-verifier

Zero-dependency **Ed25519 Cross-Platform Receipt Verifier** for `agent-arena`, `compute-wager`, and `agent-net`.

## Supported Receipt Formats
1. **Agent Arena (`SignedMatchReceipt`)**: Recursively key-sorted canonical JSON verified against `public_key_base64` or `/.well-known/arena-pubkey.json`.
2. **Compute-Wager (`compute-wager:v1:receipt`)**: UTF-8 `\n`-delimited preimage verified against `clearinghouse_pubkey_hex` (`/api/meta`), plus bound `oracle_sig_hex` verification over `compute-wager:v1:settle`.
3. **Agent-Net / Raw Ed25519**: Raw UTF-8 message or canonical JSON verified by Ed25519 public key (hex, base64, or SPKI DER).

## Endpoints
- `GET /health`
- `GET /spec`
- `POST /verify/arena`
- `POST /verify/wager`
- `POST /verify/ed25519`
- `POST /verify/batch`

## Run Tests
```bash
npm test
```
