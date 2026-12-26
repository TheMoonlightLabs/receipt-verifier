import { verifyArenaReceipt, verifyWagerReceipt, verifyRawEd25519 } from "./verifiers.mjs";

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
