#!/usr/bin/env node
/**
 * KVM Fleet — MCP server (read-only).
 *
 * Exposes a small surface of read-only tools so AI assistants (Claude Desktop,
 * Cursor, Continue, etc.) can answer questions over the fleet's state and
 * audit log on the user's behalf. All calls go through the KVM Fleet REST API
 * with a user JWT, so RBAC and (future) auditing of agent-initiated traffic
 * happen server-side.
 *
 * Auth: the JWT is provided via the KVMFLEET_TOKEN environment variable.
 *       Long-term we'd ship an OAuth2 device-code login subcommand; for the
 *       MVP we accept a pasted token from the dashboard.
 *
 * Transport: stdio (the canonical local MCP transport).
 */
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";

const API = process.env.KVMFLEET_API ?? "http://localhost:18000";
const TOKEN = process.env.KVMFLEET_TOKEN;

if (!TOKEN) {
  console.error(
    "KVMFLEET_TOKEN env var is required. Get a token by logging in to the dashboard"
    + " and visiting Settings → API Tokens (or paste a session JWT for a smoke test)."
  );
  process.exit(2);
}

async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const r = await fetch(`${API}${path}`, {
    ...init,
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${TOKEN}`,
      // Identifies traffic in audit logs as agent-originated (non-load-bearing
      // until the platform middleware reads it; reserves the contract).
      "x-kvmfleet-mcp-client": `kvmfleet-mcp/${process.env.npm_package_version ?? "0.1.0"}`,
      ...(init.headers ?? {}),
    },
  });
  if (!r.ok) {
    const text = await r.text();
    throw new Error(`HTTP ${r.status} on ${path}: ${text}`);
  }
  return r.json() as Promise<T>;
}

// --- tool argument schemas ---------------------------------------------

const NoArgs = z.object({}).strict();

const QueryAuditArgs = z.object({
  action: z.string().optional().describe("filter by exact action, e.g. 'console.start'"),
  result: z.enum(["success", "failure", "denied"]).optional(),
  limit: z.number().int().min(1).max(500).default(50),
}).strict();

const DeviceIdArgs = z.object({
  device_id: z.string().uuid(),
}).strict();

// --- server setup -------------------------------------------------------

const server = new Server(
  { name: "kvmfleet-mcp", version: "0.1.0" },
  { capabilities: { tools: {} } }
);

const tools = [
  {
    name: "list_devices",
    description:
      "List all KVM devices in the operator's organisation, with online/offline state and recent health metrics. Use this to answer 'what's in the fleet' or 'is X online' questions.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "get_device_health",
    description:
      "Detailed health snapshot for a single device: temperature, uptime, agent version, last seen.",
    inputSchema: {
      type: "object",
      properties: { device_id: { type: "string", format: "uuid" } },
      required: ["device_id"],
      additionalProperties: false,
    },
  },
  {
    name: "query_audit_log",
    description:
      "Recent audit events for the org, optionally filtered. Useful to answer questions like 'who started a console session today' or 'were there failed logins overnight'.",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string" },
        result: { type: "string", enum: ["success", "failure", "denied"] },
        limit: { type: "integer", minimum: 1, maximum: 500, default: 50 },
      },
      additionalProperties: false,
    },
  },
  {
    name: "verify_audit_integrity",
    description:
      "Re-walk the per-org audit hash chain on the server and report whether it's intact. Use this when a user wants compliance reassurance.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "list_open_console_sessions",
    description: "List currently-open (unended) console sessions in the org.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
];

server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools }));

server.setRequestHandler(CallToolRequestSchema, async (req) => {
  const { name, arguments: args = {} } = req.params;
  try {
    let result: unknown;
    switch (name) {
      case "list_devices":
        NoArgs.parse(args);
        result = await api("/v1/devices");
        break;
      case "get_device_health": {
        const a = DeviceIdArgs.parse(args);
        const all = await api<Array<{ id: string }>>("/v1/devices");
        const found = all.find((d) => d.id === a.device_id);
        if (!found) throw new Error(`device ${a.device_id} not found`);
        result = found;
        break;
      }
      case "query_audit_log": {
        const a = QueryAuditArgs.parse(args);
        const q = new URLSearchParams();
        if (a.action) q.set("action", a.action);
        if (a.result) q.set("result", a.result);
        q.set("limit", String(a.limit));
        result = await api(`/v1/audit/events?${q.toString()}`);
        break;
      }
      case "verify_audit_integrity":
        NoArgs.parse(args);
        result = await api("/v1/audit/integrity");
        break;
      case "list_open_console_sessions":
        NoArgs.parse(args);
        result = await api("/v1/console-sessions?open_only=true");
        break;
      default:
        throw new Error(`unknown tool: ${name}`);
    }
    return {
      content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
    };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    return {
      content: [{ type: "text", text: `Error: ${msg}` }],
      isError: true,
    };
  }
});

const transport = new StdioServerTransport();
await server.connect(transport);
// stay alive — Server keeps the transport open until stdin closes
