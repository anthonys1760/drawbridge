import { CLIENT_INFO_META_KEY } from "@modelcontextprotocol/server";
import type { PolicyClient } from "@drawbridge/core";

export interface RequestContext {
  mcpReq?: {
    envelope?: object;
    inputResponses?: Record<string, unknown>;
    requestState?: () => unknown;
    /** Aborted when the client cancels the request or the connection closes. */
    signal?: AbortSignal;
  };
}

/**
 * Legacy handshake state on the server instance. Read it at request time:
 * `initialize` fills it in after the factory returns.
 */
export interface LegacyClientSource {
  getClientVersion(): { name?: string; version?: string } | undefined;
  getClientCapabilities(): unknown;
}

/**
 * Client identity for one request.
 * Modern (no `instance`) reads the 2026-07-28 per-request `_meta` envelope.
 * Legacy (`instance`) reads `getClientVersion()` captured at this call, not at construction.
 * A missing identity is `{}`. A throw from the instance propagates so the caller can deny.
 */
export function readClientInfo(ctx: RequestContext | undefined, instance?: LegacyClientSource): PolicyClient {
  if (instance !== undefined) return readLegacyClientInfo(instance);
  return readModernClientInfo(ctx);
}

function readModernClientInfo(ctx: RequestContext | undefined): PolicyClient {
  const envelope = ctx?.mcpReq?.envelope as Record<string, unknown> | undefined;
  const info = envelope?.[CLIENT_INFO_META_KEY];
  if (info === null || typeof info !== "object") return {};
  const record = info as Record<string, unknown>;
  const name = typeof record.name === "string" ? record.name : undefined;
  const version = typeof record.version === "string" ? record.version : undefined;
  return {
    ...(name !== undefined ? { name } : {}),
    ...(version !== undefined ? { version } : {}),
  };
}

function readLegacyClientInfo(instance: LegacyClientSource): PolicyClient {
  const info = instance.getClientVersion();
  if (info === null || info === undefined || typeof info !== "object") return {};
  const record = info as { name?: unknown; version?: unknown };
  const name = typeof record.name === "string" ? record.name : undefined;
  const version = typeof record.version === "string" ? record.version : undefined;
  return {
    ...(name !== undefined ? { name } : {}),
    ...(version !== undefined ? { version } : {}),
  };
}
