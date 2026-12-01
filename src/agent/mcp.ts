/**
 * SPIN as an MCP server: three tools any MCP-capable agent can call to buy
 * under the person's standing rule. The model sees card numbers that work
 * once, at one merchant, for one amount, for a few minutes. It never sees the
 * API key or the signing key, which stay in this process and the key service.
 *
 * This file is the protocol handler (JSON-RPC 2.0, MCP tools), with no I/O.
 * ./mcp-cli.ts runs it over stdio; `npx spin-mcp`.
 */
import { fromMinorUnits, toMinorUnits } from "../pay-envelope/intent-format.js";
import type { SpinAgent } from "./index.js";

export const MCP_SERVER_NAME = "spin";
export const MCP_SERVER_VERSION = "0.14.1";
const PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"];

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

type JsonRpcResponse =
  | { jsonrpc: "2.0"; id: string | number | null; result: unknown }
  | { jsonrpc: "2.0"; id: string | number | null; error: { code: number; message: string } };

const TOOLS = [
  {
    name: "spin_rules",
    title: "What I may buy",
    description:
      "Lists the standing rules the person set for you: which merchants you may pay, in which currency, the limit per purchase, and how much is left in the last 24 hours. Check this before planning a purchase.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
  {
    name: "spin_buy",
    title: "Get a single-use card number",
    description:
      "Gets a card number for ONE purchase: it works once, only at this merchant, only for this exact amount, and expires in minutes. Use it at checkout right away, and request a new one for each purchase. If SPIN refuses, the purchase is outside the person's rules: tell the person why and ask them; do not try to work around it.",
    inputSchema: {
      type: "object",
      properties: {
        merchantId: { type: "string", description: "The merchant's SPIN id, exactly as listed in spin_rules." },
        amount: { type: "string", pattern: "^\\d+(\\.\\d+)?$", description: 'The exact total to pay, as a decimal string, e.g. "12.50".' },
        currency: { type: "string", pattern: "^[A-Za-z]{3}$", description: 'ISO 4217 code, e.g. "USD".' },
        channel: { type: "string", enum: ["CNP", "CP"], description: "CNP for online, CP for in person. Omit if unsure." },
        orderRef: { type: "string", pattern: "^[\\x21-\\x7e]{1,128}$", description: "The merchant's order number shown at checkout, if you can see it. The card number then works only for that order." },
      },
      required: ["merchantId", "amount", "currency"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  {
    name: "spin_request_approval",
    title: "Ask the person to approve one purchase",
    description:
      "Only for a purchase the person clearly wants that spin_buy refused as outside their rules (another merchant, or over a limit). Sends the person a request to approve this ONE purchase on their phone. Ask once; if they decline, accept it and don't ask again. Then call spin_check_approval.",
    inputSchema: {
      type: "object",
      properties: {
        merchantId: { type: "string", description: "The merchant's SPIN id." },
        amount: { type: "string", pattern: "^\\d+(\\.\\d+)?$", description: 'The exact total, as a decimal string, e.g. "35.00".' },
        currency: { type: "string", pattern: "^[A-Za-z]{3}$", description: 'ISO 4217 code, e.g. "USD".' },
        channel: { type: "string", enum: ["CNP", "CP"], description: "CNP for online, CP for in person. Omit if unsure." },
        note: { type: "string", maxLength: 140, description: "One short, factual sentence the person will see, e.g. why this costs more than usual." },
      },
      required: ["merchantId", "amount", "currency"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  {
    name: "spin_check_approval",
    title: "Check an approval request",
    description:
      "Whether the person approved a request from spin_request_approval. If approved, returns a card number that works once, at that merchant, for that exact amount. If still pending, check again later; don't ask the person again.",
    inputSchema: {
      type: "object",
      properties: { requestId: { type: "string", description: "The requestId spin_request_approval returned." } },
      required: ["requestId"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, openWorldHint: true },
  },
  {
    name: "spin_purchase_status",
    title: "Check a purchase",
    description: "Whether a card number from spin_buy has been charged, declined or expired.",
    inputSchema: {
      type: "object",
      properties: { envelopeId: { type: "string", description: "The envelopeId spin_buy returned." } },
      required: ["envelopeId"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
] as const;

const text = (t: string, structured?: unknown, isError = false) => ({
  content: [{ type: "text", text: t }],
  ...(structured === undefined ? {} : { structuredContent: structured }),
  ...(isError ? { isError: true } : {}),
});

const str = (v: unknown) => (typeof v === "string" ? v : undefined);

/** A card number handed to the platform's own checkout code instead of the model. */
export interface CardForCheckout {
  /** What the model sees instead of the number; the checkout code looks the card up by it. */
  handle: string;
  pan: string;
  expiresAt: string;
  envelopeId: string;
}

export interface SpinMcpOptions {
  /**
   * Keep card numbers out of the model's context (red-team pass 6). When set,
   * tool results show only the last 4 digits and a handle, and the full
   * number goes to this function, for the platform's checkout code (for
   * example the browser automation filling the payment form). Then the number
   * never reaches the model, its provider, transcripts or logs.
   */
  cardSink?: (card: CardForCheckout) => void | Promise<void>;
}

/** Handles one JSON-RPC message. Returns the response, or null for notifications. */
export function createSpinMcpHandler(agent: SpinAgent, opts: SpinMcpOptions = {}) {
  let handles = 0;
  /** The card number as the model should see it: the whole number, or with a sink, only its last 4 digits and a handle. */
  async function showCard(pan: string, expiresAt: string, envelopeId: string): Promise<{ text: string; fields: Record<string, string> }> {
    if (!opts.cardSink) return { text: `Card number ${pan}.`, fields: { pan } };
    const handle = `card_${++handles}_${envelopeId.slice(-6)}`;
    await opts.cardSink({ handle, pan, expiresAt, envelopeId });
    return {
      text: `Card ending ${pan.slice(-4)} is ready for checkout (handle ${handle}); the checkout tool fills it in, so you never see the full number.`,
      fields: { cardHandle: handle, last4: pan.slice(-4) },
    };
  }

  async function callTool(name: string, args: Record<string, unknown>) {
    switch (name) {
      case "spin_rules": {
        const rules = await agent.rules();
        if (rules.length === 0) return text("No active standing rules. You can't buy anything until the person sets one up.", { rules });
        const lines = rules.map(
          (r) =>
            `- ${r.merchants.join(", ")}: up to ${fromMinorUnits(r.maxPerPurchase, r.currency)} ${r.currency} per purchase, ` +
            `${fromMinorUnits(r.remainingToday, r.currency)} of ${fromMinorUnits(r.maxPerDay, r.currency)} ${r.currency} left in the last 24 hours` +
            `${r.channel ? `, ${r.channel === "CNP" ? "online" : "in person"} only` : ""}; until ${r.expiresAt}.`,
        );
        return text(`You may buy:\n${lines.join("\n")}`, { rules });
      }
      case "spin_buy": {
        const merchantId = str(args.merchantId);
        const currency = str(args.currency)?.toUpperCase();
        const amountText = str(args.amount);
        const channel = args.channel === "CNP" || args.channel === "CP" ? args.channel : undefined;
        if (!merchantId || !currency || !/^[A-Z]{3}$/.test(currency) || !amountText) {
          return text("merchantId, amount (a decimal string) and currency are required.", undefined, true);
        }
        const amount = toMinorUnits(amountText, currency);
        if (amount === null || amount <= 0) return text(`"${amountText}" isn't a valid ${currency} amount.`, undefined, true);
        const orderRef = str(args.orderRef);
        const r = await agent.buy({ merchantId, amount, currency, channel, ...(orderRef ? { orderRef } : {}) });
        if (!r.ok) return text(`SPIN refused (${r.code}): ${r.message}`, { ok: false, code: r.code }, true);
        const card = await showCard(r.pan, r.expiresAt, r.envelopeId);
        return text(
          `${card.text} It works once, at ${merchantId}, for exactly ${fromMinorUnits(amount, currency)} ${currency}` +
            `${orderRef ? `, for order ${orderRef}` : ""}, until ${r.expiresAt}. Purchase id: ${r.envelopeId}.`,
          { ok: true, envelopeId: r.envelopeId, ...card.fields, expiresAt: r.expiresAt, merchantId, amount: fromMinorUnits(amount, currency), currency },
        );
      }
      case "spin_request_approval": {
        const merchantId = str(args.merchantId);
        const currency = str(args.currency)?.toUpperCase();
        const amountText = str(args.amount);
        const channel = args.channel === "CNP" || args.channel === "CP" ? args.channel : undefined;
        if (!merchantId || !currency || !/^[A-Z]{3}$/.test(currency) || !amountText) {
          return text("merchantId, amount (a decimal string) and currency are required.", undefined, true);
        }
        const amount = toMinorUnits(amountText, currency);
        if (amount === null || amount <= 0) return text(`"${amountText}" isn't a valid ${currency} amount.`, undefined, true);
        const r = await agent.requestApproval({ merchantId, amount, currency, channel, note: str(args.note) });
        if (!r.ok) return text(`SPIN refused the request (${r.code}): ${r.message}`, { ok: false, code: r.code }, true);
        return text(
          `Asked the person to approve ${fromMinorUnits(amount, currency)} ${currency} at ${merchantId}. Request id: ${r.requestId}. ` +
            `It expires at ${r.expiresAt}. Check with spin_check_approval; don't ask again.`,
          { ok: true, requestId: r.requestId, expiresAt: r.expiresAt },
        );
      }
      case "spin_check_approval": {
        const id = str(args.requestId);
        if (!id) return text("requestId is required.", undefined, true);
        const r = await agent.checkApproval(id);
        switch (r.status) {
          case "pending":
            return text(`Still waiting for the person (until ${r.expiresAt}).`, r);
          case "approved": {
            const card = await showCard(r.pan, r.expiresAt, r.envelopeId);
            return text(`Approved. ${card.text} It works once, for exactly the approved merchant and amount, until ${r.expiresAt}. Purchase id: ${r.envelopeId}.`, {
              status: "approved", envelopeId: r.envelopeId, ...card.fields, expiresAt: r.expiresAt,
            });
          }
          case "declined":
            return text("The person declined. Don't buy it, and don't ask again.", r);
          case "expired":
            return text("The request expired without an answer. Don't buy it.", r);
          case "collected":
            return text("This approval's card number was already handed out. Each approval gives one card number.", r);
          default:
            return text(`SPIN refused (${r.code}): ${r.message}`, { status: "error", code: r.code }, true);
        }
      }
      case "spin_purchase_status": {
        const id = str(args.envelopeId);
        if (!id) return text("envelopeId is required.", undefined, true);
        const r = await agent.status(id);
        if (!r.ok) return text(`SPIN refused (${r.code}): ${r.message}`, { ok: false, code: r.code }, true);
        const s = r.status;
        const state = s.usedAt ? `charged (${s.decision})` : s.expiredAt ? "expired" : s.decision ? String(s.decision) : "not used yet";
        return text(`Purchase ${id}: ${state}.`, s);
      }
      default:
        return null;
    }
  }

  return async function handle(msg: unknown): Promise<JsonRpcResponse | null> {
    const req = msg as JsonRpcRequest;
    const isRequest = req && typeof req === "object" && "id" in req && req.id !== undefined;
    const id = isRequest ? (req.id as string | number | null) : null;
    const ok = (result: unknown): JsonRpcResponse => ({ jsonrpc: "2.0", id, result });
    const err = (code: number, message: string): JsonRpcResponse => ({ jsonrpc: "2.0", id, error: { code, message } });
    if (!req || typeof req !== "object" || req.jsonrpc !== "2.0" || typeof req.method !== "string") {
      return err(-32600, "Invalid request");
    }
    if (!isRequest) return null; // notifications (initialized, cancelled): nothing to send back
    switch (req.method) {
      case "initialize": {
        const asked = str(req.params?.protocolVersion);
        return ok({
          protocolVersion: asked && PROTOCOL_VERSIONS.includes(asked) ? asked : PROTOCOL_VERSIONS[0],
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: MCP_SERVER_NAME, title: "SPIN payments", version: MCP_SERVER_VERSION },
          instructions:
            "Pay with SPIN: call spin_rules to see what the person allows, then spin_buy once per purchase for a single-use card number. Never reuse a card number, and never try to get around a refusal.",
        });
      }
      case "ping":
        return ok({});
      case "tools/list":
        return ok({ tools: TOOLS });
      case "tools/call": {
        const name = str(req.params?.name) ?? "";
        const args = (req.params?.arguments ?? {}) as Record<string, unknown>;
        if (!TOOLS.some((t) => t.name === name)) return err(-32602, `Unknown tool: ${name}`);
        try {
          return ok(await callTool(name, args));
        } catch (e) {
          return ok(text(`SPIN couldn't be reached: ${(e as Error).message}`, undefined, true));
        }
      }
      default:
        return err(-32601, `Method not found: ${req.method}`);
    }
  };
}
