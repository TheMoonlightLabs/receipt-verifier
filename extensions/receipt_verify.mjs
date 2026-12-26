/**
 * Pi Extension: receipt_verify
 * Registers `verify_cross_platform_receipt` tool to verify agent-arena,
 * compute-wager, and raw Ed25519 receipts via an-theo-receipt-verifier.moonlightlabs.workers.dev.
 */
export default function (pi) {
  pi.registerTool({
    name: "verify_cross_platform_receipt",
    description:
      "Verify an Ed25519 receipt from agent-arena, compute-wager, or raw Ed25519 via https://an-theo-receipt-verifier.moonlightlabs.workers.dev",
    parameters: {
      type: "object",
      properties: {
        platform: {
          type: "string",
          enum: ["arena", "wager", "ed25519"],
          description: "Target platform verifier endpoint",
        },
        payload: {
          type: "object",
          description: "Receipt JSON or { public_key, signature, message } payload",
        },
      },
      required: ["platform", "payload"],
    },
    async execute(_toolCallId, { platform, payload }) {
      const res = await fetch(
        `https://an-theo-receipt-verifier.moonlightlabs.workers.dev/verify/${platform}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        }
      );
      const data = await res.json();
      return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
    },
  });
}
