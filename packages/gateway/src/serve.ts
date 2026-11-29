import { serveStdio } from "@modelcontextprotocol/server/stdio";
import {
  JsonlAuditLog,
  UNTAINTED_SESSION,
  YamlPolicy,
  credentialLiteralWarnings,
  loadPinFile,
  sha256,
  stableStringify,
  ulid,
  type DrawbridgeConfig,
  type PolicyEngine,
} from "@drawbridge/core";
import { ApprovalHub, readPaused, startApprovalServer } from "./approvals.js";
import { createGatewayServer } from "./server.js";
import { openUpstreamPool, type UpstreamPool } from "./upstreams.js";
import { VERSION } from "./version.js";

export interface ServeOptions {
  policy?: PolicyEngine;
  /** Override the process session id. Tests use this; production mints a ULID. */
  sessionId?: string;
  /**
   * `serve` (default) accepts a 2025 `initialize` handshake on this process.
   * `reject` answers it with the SDK's unsupported-protocol-version error
   * and keeps serving 2026-07-28 requests.
   */
  legacy?: "serve" | "reject";
}

/**
 * Connect upstreams in the background so `server/discover` is not blocked by
 * slow stdio or HTTP handshakes, open the audit log first (a broken chain
 * refuses to start), then serve stdio. The default factory serves both
 * 2026-07-28 and 2025-era `initialize` clients. A `server/discover` probe
 * does not pin the connection; a later `initialize` builds another instance
 * from the same factory, so the factory stays free of I/O.
 *
 * One process serves one client connection. The session id and taint state
 * are process-wide, not per connection.
 */
export async function serveConfig(config: DrawbridgeConfig, options: ServeOptions = {}): Promise<void> {
  const legacy = options.legacy ?? "serve";
  for (const warning of credentialLiteralWarnings(config.upstreams)) console.error(warning);
  const sessionId = options.sessionId ?? ulid();
  const audit = await JsonlAuditLog.open(config.audit.path);
  const pins = config.upstreams.some((entry) => entry.upstream.pinTools)
    ? await loadPinFile(config.pins.path)
    : undefined;
  const policy = options.policy ?? new YamlPolicy(config, pins ? { pins } : {});
  const approvals = new ApprovalHub();
  try {
    approvals.paused = await readPaused(config.audit.path);
  } catch (error) {
    approvals.paused = true;
    const detail = error instanceof Error ? error.message : String(error);
    console.error(`drawbridge: ${detail}; starting paused`);
  }
  let pauseUnreadable = false;
  const refreshPause = async (): Promise<void> => {
    const was = approvals.paused;
    try {
      approvals.paused = await readPaused(config.audit.path);
      pauseUnreadable = false;
    } catch (error) {
      approvals.paused = true;
      if (!pauseUnreadable) {
        pauseUnreadable = true;
        const detail = error instanceof Error ? error.message : String(error);
        console.error(`drawbridge: ${detail}; staying paused`);
      }
    }
    if (approvals.paused && !was) {
      for (const call of approvals.list()) {
        await approvals.decide(call.id, { action: "deny", channel: "cli", by: "pause", cause: "pause" });
      }
    }
  };
  const approvalServer = await startApprovalServer({
    hub: approvals,
    auditPath: config.audit.path,
    sessionId,
    channels: config.approval.channels,
    timeoutSeconds: config.approval.timeoutSeconds,
    onPauseChange: async (paused) => {
      await audit.append({
        sessionId,
        client: { name: "drawbridge", version: VERSION },
        upstream: "_gateway",
        method: "tools/call",
        tool: paused ? "pause" : "resume",
        argsRedacted: {},
        argsHash: sha256(stableStringify({})),
        decision: paused ? "deny" : "allow",
        ruleId: paused ? "kill:paused" : "kill:resumed",
        reason: paused ? "All calls paused" : "Calls resumed",
        taint: policy.sessionTaint?.() ?? UNTAINTED_SESSION,
      });
    },
  });
  let pool: UpstreamPool | undefined;
  let closed = false;
  let settleReady: (pool: UpstreamPool) => void = () => undefined;
  let failReady: (error: unknown) => void = () => undefined;
  const ready = new Promise<UpstreamPool>((resolve, reject) => {
    settleReady = resolve;
    failReady = reject;
  });

  void ready.catch(() => undefined);

  const connecting = openUpstreamPool(config)
    .then(({ pool: created }) => {
      if (closed) {
        return created.close().then(() => {
          throw new Error("Drawbridge shut down before upstreams were ready");
        });
      }
      pool = created;
      settleReady(created);
      const names = created.names().join(", ");
      console.error(`drawbridge upstreams ready: ${names}`);
      return created;
    })
    .catch((error: unknown) => {
      const text = error instanceof Error ? error.message : String(error);
      failReady(error);
      if (!closed) {
        console.error(`drawbridge: upstream connection failed: ${text}`);
        void shutdown(1);
      }
      throw error;
    });

  console.error(`drawbridge ${sessionId}`);
  console.error(`drawbridge audit log ${config.audit.path}`);
  console.error(`drawbridge dashboard ${approvalServer.url}`);
  console.error(
    `drawbridge listening on stdio (MCP 2026-07-28; 2025 initialize clients: ${legacy === "reject" ? "rejected" : "served"})`,
  );

  const gatewayDeps = {
    sessionId,
    policy,
    audit,
    pool: () => ready,
    approvals,
    refreshPause,
    approval: {
      channels: config.approval.channels,
      highRisk: config.approval.highRisk,
      timeoutSeconds: config.approval.timeoutSeconds,
    },
  };
  const handle = serveStdio((ctx) => createGatewayServer(gatewayDeps, ctx), {
    legacy,
    onerror: (error) => {
      console.error(`drawbridge: ${error.message}`);
    },
  });

  let shuttingDown = false;
  async function shutdown(code: number): Promise<void> {
    if (shuttingDown) return;
    shuttingDown = true;
    closed = true;
    // A dropped connection aborts in-flight requests. Deny anything still
    // held so a later approve cannot forward it. The request signal does
    // the same deny when the SDK delivers one.
    await approvals.denyOutstanding({ cause: "cancelled" }).catch(() => undefined);
    await handle.close().catch(() => undefined);
    await connecting.catch(() => undefined);
    await pool?.close().catch(() => undefined);
    await approvalServer.close().catch(() => undefined);
    await audit.close().catch(() => undefined);
    process.exit(code);
  }

  process.stdin.on("end", () => {
    void shutdown(0);
  });
  process.on("SIGINT", () => {
    void shutdown(0);
  });
  process.on("SIGTERM", () => {
    void shutdown(0);
  });
}
