import { CLIENT_CAPABILITIES_META_KEY, Server } from "@modelcontextprotocol/server";
import type { PolicyClient } from "@drawbridge/core";
import type { GatewayDeps } from "./dispatch.js";
import { handleToolCall, handleToolsList } from "./dispatch.js";
import { readClientInfo, type RequestContext } from "./client-info.js";
import { VERSION } from "./version.js";

export interface GatewayEraContext {
  era: "legacy" | "modern";
}

export function createGatewayServer(deps: GatewayDeps, ctx?: GatewayEraContext): Server {
  const era = ctx?.era === "legacy" ? "legacy" : "modern";
  const server = new Server(
    { name: "drawbridge", version: VERSION },
    {
      capabilities: { tools: { listChanged: false } },
      instructions:
        "Drawbridge is an MCP gateway. Tool names are <upstream>__<tool>. " +
        "tools/list and tools/call are forwarded to the configured upstreams. " +
        "Tool calls are gated by drawbridge.yaml. Descriptions and results are scanned. " +
        "An approve rule waits for one person. Approving once does not allow the next call.",
    },
  );

  server.setRequestHandler("tools/list", async (request, reqCtx) => {
    void request;
    const context = reqCtx as RequestContext;
    return handleToolsList(deps, { client: clientFor(server, era, context) });
  });

  server.setRequestHandler("tools/call", async (request, reqCtx) => {
    const context = reqCtx as RequestContext;
    const args = request.params.arguments ?? {};
    const state = context.mcpReq?.requestState?.();
    const signal = context.mcpReq?.signal;
    return handleToolCall(
      deps,
      {
        name: request.params.name,
        args,
        client: clientFor(server, era, context),
      },
      {
        ...(typeof state === "string" ? { approvalState: state } : {}),
        ...(context.mcpReq?.inputResponses ? { inputResponses: context.mcpReq.inputResponses } : {}),
        ...(era === "legacy" || !supportsElicitation(context) ? {} : { elicitation: true }),
        ...(signal ? { signal } : {}),
      },
    );
  });

  return server;
}

/**
 * Modern identity is the per-request envelope. Legacy identity is the
 * handshake on this instance, read now (it is unset until `initialize`).
 * A throw, or a legacy request that arrives before `initialize`, becomes
 * an error so the call is not forwarded. A handshake with no usable
 * name or version is `{}` and still policy-checked.
 */
function clientFor(server: Server, era: "legacy" | "modern", ctx: RequestContext): PolicyClient {
  if (era !== "legacy") return readClientInfo(ctx);
  try {
    // Phase 1 never elicits on legacy. Reading capabilities keeps a throw
    // on this deny path instead of turning into an allow.
    void server.getClientCapabilities();
    if (server.getNegotiatedProtocolVersion() === undefined) {
      throw new Error("legacy connection is not initialized");
    }
    return readClientInfo(ctx, server);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new Error(`client identity unavailable; call denied (${detail})`);
  }
}

function supportsElicitation(ctx: RequestContext): boolean {
  const envelope = ctx.mcpReq?.envelope as Record<string, unknown> | undefined;
  const caps = envelope?.[CLIENT_CAPABILITIES_META_KEY];
  if (caps === null || typeof caps !== "object") return false;
  return "elicitation" in caps && Boolean((caps as { elicitation?: unknown }).elicitation);
}
