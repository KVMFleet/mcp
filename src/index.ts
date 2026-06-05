#!/usr/bin/env node
/**
 * KVM Fleet — MCP server.
 *
 * Exposes the operator surface of the KVM Fleet platform so AI assistants
 * (Claude Desktop, Cursor, Continue, etc.) can both READ fleet state and
 * (with opt-in) ACT on the operator's behalf. All calls go through the
 * platform REST API with the operator's JWT, so server-side RBAC, policy
 * engine, JIT access, approval workflows, audit logging, and rate-limits
 * apply unchanged — the MCP layer never duplicates them.
 *
 * Auth: KVMFLEET_TOKEN env var (mint at /account → API tokens).
 *
 * Writes: KVMFLEET_MCP_ALLOW_WRITES must equal "true" to expose the write
 * tools. Default is reads-only; the LLM doesn't see the write tools at all
 * unless the operator opts in. Destructive write tools (power_action off,
 * revoke_access, mount_iso, end_console_session) additionally require an
 * explicit `confirm: true` argument the LLM must construct.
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
const WRITES_ENABLED = process.env.KVMFLEET_MCP_ALLOW_WRITES === "true";
const VERSION = "0.2.0";

if (!TOKEN) {
  console.error(
    "KVMFLEET_TOKEN env var is required. Mint one at"
    + " https://app.kvmfleet.io/account → API tokens. Tokens start with `kvmf_`."
  );
  process.exit(2);
}

async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const r = await fetch(`${API}${path}`, {
    ...init,
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${TOKEN}`,
      // Identifies traffic as agent-originated. The platform's audit
      // middleware can opt to surface this as actor_type=agent on
      // audit rows; until that lands, the header is logged on the
      // request side so a human auditor can correlate.
      "x-kvmfleet-mcp-client": `kvmfleet-mcp/${VERSION}`,
      ...(init.headers ?? {}),
    },
  });
  if (!r.ok) {
    const text = await r.text();
    throw new Error(`HTTP ${r.status} on ${path}: ${text}`);
  }
  // Some endpoints return 204 No Content; tolerate empty body.
  const ct = r.headers.get("content-type") ?? "";
  if (!ct.includes("application/json")) return undefined as T;
  const body = await r.text();
  return (body ? JSON.parse(body) : undefined) as T;
}

// --- tool argument schemas --------------------------------------------

const NoArgs = z.object({}).strict();

const QueryAuditArgs = z.object({
  action: z.string().optional()
    .describe("filter by exact action, e.g. 'console.start'"),
  result: z.enum(["success", "failure", "denied"]).optional(),
  limit: z.number().int().min(1).max(500).default(50),
}).strict();

const DeviceIdArgs = z.object({
  device_id: z.string().uuid(),
}).strict();

const ListAccessGrantsArgs = z.object({
  status: z.enum(["pending", "approved", "denied", "expired", "revoked", "break_glass"])
    .optional()
    .describe("filter by grant status; omit for all"),
  limit: z.number().int().min(1).max(500).default(50),
}).strict();

const LimitOnlyArgs = z.object({
  limit: z.number().int().min(1).max(500).default(50),
}).strict();

const FrameworkArgs = z.object({
  framework: z.enum(["soc2", "iso27001", "nis2", "dora", "hipaa", "pci_dss", "gdpr"])
    .describe("compliance framework key"),
}).strict();

const PowerActionArgs = z.object({
  device_id: z.string().uuid(),
  action: z.enum(["on", "off", "off_hard", "cycle", "reboot"]),
  confirm: z.boolean().optional()
    .describe("required `true` for off / off_hard / cycle — destructive actions that interrupt the host"),
}).strict();

const RequestAccessArgs = z.object({
  device_id: z.string().uuid(),
  duration_minutes: z.union([z.literal(15), z.literal(60), z.literal(240), z.literal(480)]),
  reason: z.string().min(3).max(500)
    .describe("substantive justification (≥3 words with letters) — compliance requirement"),
  ticket_url: z.string().url().optional(),
  break_glass: z.boolean().optional()
    .describe("emergency self-grant; audit-loud; subject to per-org break_glass policy"),
}).strict();

const ApproveArgs = z.object({
  grant_id: z.string().uuid(),
  reason: z.string().max(500).optional()
    .describe("documented sign-off (recommended for SOC 2 Type II)"),
}).strict();

const DenyArgs = z.object({
  grant_id: z.string().uuid(),
  reason: z.string().max(500).optional(),
}).strict();

const RevokeArgs = z.object({
  grant_id: z.string().uuid(),
  confirm: z.boolean()
    .describe("must be true — revokes a currently-active grant immediately"),
}).strict();

const MountIsoArgs = z.object({
  device_id: z.string().uuid(),
  iso_id: z.string().uuid(),
  media_type: z.enum(["cdrom", "hdd", "flash"]).default("cdrom"),
  confirm: z.boolean()
    .describe("must be true — overrides any media currently mounted on the device"),
}).strict();

const UnmountIsoArgs = z.object({
  device_id: z.string().uuid(),
}).strict();

const EndConsoleSessionArgs = z.object({
  session_id: z.string().uuid(),
  confirm: z.boolean()
    .describe("must be true — interrupts an open session another user may be holding"),
}).strict();

const AlertIdArgs = z.object({
  alert_id: z.string().uuid(),
}).strict();

// --- tool descriptors ------------------------------------------------

const READ_TOOLS = [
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
      "Recent audit events for the org, optionally filtered. Use to answer questions like 'who started a console session today' or 'were there failed logins overnight'.",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", description: "filter by exact action, e.g. 'console.start'" },
        result: { type: "string", enum: ["success", "failure", "denied"] },
        limit: { type: "integer", minimum: 1, maximum: 500, default: 50 },
      },
      additionalProperties: false,
    },
  },
  {
    name: "verify_audit_integrity",
    description:
      "Re-walk the per-org audit hash chain on the server and report whether it's intact. Use when an operator wants compliance reassurance.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "list_open_console_sessions",
    description: "List currently-open (unended) console sessions in the org.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "list_access_grants",
    description:
      "List JIT access grants for the org, filterable by status. Use 'pending' to find approvals waiting on the operator, 'approved' for active grants, or omit status for everything recent.",
    inputSchema: {
      type: "object",
      properties: {
        status: { type: "string", enum: ["pending", "approved", "denied", "expired", "revoked", "break_glass"] },
        limit: { type: "integer", minimum: 1, maximum: 500, default: 50 },
      },
      additionalProperties: false,
    },
  },
  {
    name: "list_alerts",
    description:
      "List alert history (active + recently fired). Use to answer 'what's currently broken' or 'what fired overnight'.",
    inputSchema: {
      type: "object",
      properties: {
        limit: { type: "integer", minimum: 1, maximum: 500, default: 50 },
      },
      additionalProperties: false,
    },
  },
  {
    name: "list_policies",
    description:
      "List policy-engine rules attached to the org (time-of-day, require_mfa, max_concurrent_sessions, approval_required, etc.).",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "list_isos",
    description:
      "List ISOs in the org library — name, source URL, SHA-256, uploader.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "get_audit_chain_head",
    description:
      "Current audit-chain head: hash, depth, last-anchor information. Use to answer 'is my audit chain still moving' or 'when was it last anchored to a witness'.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "get_compliance_score",
    description:
      "Generate a compliance snapshot for a framework (soc2, iso27001, nis2, dora, hipaa, pci_dss, gdpr) and return the score block + top findings. Read-only from the operator's perspective; the platform builds a fresh report each call.",
    inputSchema: {
      type: "object",
      properties: {
        framework: {
          type: "string",
          enum: ["soc2", "iso27001", "nis2", "dora", "hipaa", "pci_dss", "gdpr"],
        },
      },
      required: ["framework"],
      additionalProperties: false,
    },
  },
];

const WRITE_TOOLS = [
  {
    name: "power_action",
    description:
      "Run a power action on a device: on, off, off_hard, cycle, reboot. Subject to org_admin/operator role, policy engine, and JIT access on the server. Destructive actions (off, off_hard, cycle) require `confirm: true` — tell the operator what will happen and pass confirm=true only after they agree.",
    inputSchema: {
      type: "object",
      properties: {
        device_id: { type: "string", format: "uuid" },
        action: { type: "string", enum: ["on", "off", "off_hard", "cycle", "reboot"] },
        confirm: { type: "boolean", description: "required `true` for off / off_hard / cycle" },
      },
      required: ["device_id", "action"],
      additionalProperties: false,
    },
  },
  {
    name: "request_access",
    description:
      "Open a JIT access request to a device. duration_minutes ∈ {15, 60, 240, 480}. `reason` must be ≥3 words containing letters (compliance requirement). Set `break_glass: true` for emergency self-grant — audit-loud; check the per-org break-glass policy first.",
    inputSchema: {
      type: "object",
      properties: {
        device_id: { type: "string", format: "uuid" },
        duration_minutes: { type: "integer", enum: [15, 60, 240, 480] },
        reason: { type: "string", minLength: 3, maxLength: 500 },
        ticket_url: { type: "string", format: "uri" },
        break_glass: { type: "boolean" },
      },
      required: ["device_id", "duration_minutes", "reason"],
      additionalProperties: false,
    },
  },
  {
    name: "approve_access",
    description:
      "Approve a pending JIT access request. Subject to the 4-eyes rule on the server: the approver cannot be the requester. Capturing a documented `reason` is recommended for SOC 2 Type II evidence.",
    inputSchema: {
      type: "object",
      properties: {
        grant_id: { type: "string", format: "uuid" },
        reason: { type: "string", maxLength: 500 },
      },
      required: ["grant_id"],
      additionalProperties: false,
    },
  },
  {
    name: "deny_access",
    description: "Deny a pending JIT access request. Optional reason.",
    inputSchema: {
      type: "object",
      properties: {
        grant_id: { type: "string", format: "uuid" },
        reason: { type: "string", maxLength: 500 },
      },
      required: ["grant_id"],
      additionalProperties: false,
    },
  },
  {
    name: "revoke_access",
    description:
      "Revoke a currently-active JIT access grant. Destructive — `confirm: true` is required. Cuts off active console / serial / Redfish access for the affected user immediately.",
    inputSchema: {
      type: "object",
      properties: {
        grant_id: { type: "string", format: "uuid" },
        confirm: { type: "boolean" },
      },
      required: ["grant_id", "confirm"],
      additionalProperties: false,
    },
  },
  {
    name: "mount_iso",
    description:
      "Mount an ISO from the org library as virtual media on a device. Destructive — `confirm: true` required because this overrides any currently-mounted media. media_type defaults to cdrom.",
    inputSchema: {
      type: "object",
      properties: {
        device_id: { type: "string", format: "uuid" },
        iso_id: { type: "string", format: "uuid" },
        media_type: { type: "string", enum: ["cdrom", "hdd", "flash"], default: "cdrom" },
        confirm: { type: "boolean" },
      },
      required: ["device_id", "iso_id", "confirm"],
      additionalProperties: false,
    },
  },
  {
    name: "unmount_iso",
    description: "Eject any virtual media currently mounted on the device. Idempotent.",
    inputSchema: {
      type: "object",
      properties: { device_id: { type: "string", format: "uuid" } },
      required: ["device_id"],
      additionalProperties: false,
    },
  },
  {
    name: "end_console_session",
    description:
      "Forcibly end a console session — destructive. `confirm: true` required because the affected user may currently be holding the session and will be disconnected.",
    inputSchema: {
      type: "object",
      properties: {
        session_id: { type: "string", format: "uuid" },
        confirm: { type: "boolean" },
      },
      required: ["session_id", "confirm"],
      additionalProperties: false,
    },
  },
  {
    name: "acknowledge_alert",
    description: "Acknowledge a fired alert — marks it as seen without resolving the underlying condition.",
    inputSchema: {
      type: "object",
      properties: { alert_id: { type: "string", format: "uuid" } },
      required: ["alert_id"],
      additionalProperties: false,
    },
  },
  {
    name: "resolve_alert",
    description: "Resolve a fired alert — marks the underlying condition as handled.",
    inputSchema: {
      type: "object",
      properties: { alert_id: { type: "string", format: "uuid" } },
      required: ["alert_id"],
      additionalProperties: false,
    },
  },
];

const tools = WRITES_ENABLED ? [...READ_TOOLS, ...WRITE_TOOLS] : READ_TOOLS;

// --- server setup -----------------------------------------------------

const server = new Server(
  { name: "kvmfleet-mcp", version: VERSION },
  { capabilities: { tools: {} } }
);

server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools }));

function requireConfirm(passed: boolean | undefined, what: string): void {
  if (passed !== true) {
    throw new Error(
      `Destructive action refused: ${what} requires \`confirm: true\` in arguments. `
      + `Surface the consequences to the operator before re-calling with confirm=true.`
    );
  }
}

function requireWrites(): void {
  if (!WRITES_ENABLED) {
    throw new Error(
      "Write tools are disabled. Set the KVMFLEET_MCP_ALLOW_WRITES=true env var on the MCP "
      + "server to enable. Until enabled, the MCP exposes read-only tools only."
    );
  }
}

server.setRequestHandler(CallToolRequestSchema, async (req) => {
  const { name, arguments: args = {} } = req.params;
  try {
    let result: unknown;
    switch (name) {
      // --- reads ----------------------------------------------------
      case "list_devices":
        NoArgs.parse(args);
        result = await api("/v1/devices");
        break;
      case "get_device_health": {
        const a = DeviceIdArgs.parse(args);
        result = await api(`/v1/devices/${encodeURIComponent(a.device_id)}`);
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
      case "list_access_grants": {
        const a = ListAccessGrantsArgs.parse(args);
        const q = new URLSearchParams();
        if (a.status) q.set("status", a.status);
        q.set("limit", String(a.limit));
        result = await api(`/v1/access-grants?${q.toString()}`);
        break;
      }
      case "list_alerts": {
        const a = LimitOnlyArgs.parse(args);
        result = await api(`/v1/alerts/history?limit=${a.limit}`);
        break;
      }
      case "list_policies":
        NoArgs.parse(args);
        result = await api("/v1/policies");
        break;
      case "list_isos":
        NoArgs.parse(args);
        result = await api("/v1/isos");
        break;
      case "get_audit_chain_head":
        NoArgs.parse(args);
        result = await api("/v1/audit/head");
        break;
      case "get_compliance_score": {
        const a = FrameworkArgs.parse(args);
        // POST semantics on the platform but no mutation — generates a fresh
        // snapshot each call.
        result = await api(`/v1/reports/${encodeURIComponent(a.framework)}`, {
          method: "POST",
          body: "{}",
        });
        break;
      }

      // --- writes ---------------------------------------------------
      case "power_action": {
        requireWrites();
        const a = PowerActionArgs.parse(args);
        if (a.action === "off" || a.action === "off_hard" || a.action === "cycle") {
          requireConfirm(a.confirm, `power_action(${a.action})`);
        }
        result = await api(`/v1/devices/${encodeURIComponent(a.device_id)}/power`, {
          method: "POST",
          body: JSON.stringify({ action: a.action }),
        });
        break;
      }
      case "request_access": {
        requireWrites();
        const a = RequestAccessArgs.parse(args);
        result = await api(`/v1/devices/${encodeURIComponent(a.device_id)}/access-requests`, {
          method: "POST",
          body: JSON.stringify({
            duration_minutes: a.duration_minutes,
            reason: a.reason,
            ticket_url: a.ticket_url ?? null,
            break_glass: a.break_glass ?? false,
          }),
        });
        break;
      }
      case "approve_access": {
        requireWrites();
        const a = ApproveArgs.parse(args);
        result = await api(`/v1/access-grants/${encodeURIComponent(a.grant_id)}:approve`, {
          method: "POST",
          body: JSON.stringify({ reason: a.reason ?? null }),
        });
        break;
      }
      case "deny_access": {
        requireWrites();
        const a = DenyArgs.parse(args);
        result = await api(`/v1/access-grants/${encodeURIComponent(a.grant_id)}:deny`, {
          method: "POST",
          body: JSON.stringify({ reason: a.reason ?? null }),
        });
        break;
      }
      case "revoke_access": {
        requireWrites();
        const a = RevokeArgs.parse(args);
        requireConfirm(a.confirm, "revoke_access");
        result = await api(`/v1/access-grants/${encodeURIComponent(a.grant_id)}:revoke`, {
          method: "POST",
          body: "{}",
        });
        break;
      }
      case "mount_iso": {
        requireWrites();
        const a = MountIsoArgs.parse(args);
        requireConfirm(a.confirm, "mount_iso");
        result = await api(`/v1/devices/${encodeURIComponent(a.device_id)}/iso:mount`, {
          method: "POST",
          body: JSON.stringify({ iso_id: a.iso_id, media_type: a.media_type }),
        });
        break;
      }
      case "unmount_iso": {
        requireWrites();
        const a = UnmountIsoArgs.parse(args);
        result = await api(`/v1/devices/${encodeURIComponent(a.device_id)}/iso:unmount`, {
          method: "POST",
          body: "{}",
        });
        break;
      }
      case "end_console_session": {
        requireWrites();
        const a = EndConsoleSessionArgs.parse(args);
        requireConfirm(a.confirm, "end_console_session");
        result = await api(`/v1/console-sessions/${encodeURIComponent(a.session_id)}:end`, {
          method: "POST",
          body: "{}",
        });
        break;
      }
      case "acknowledge_alert": {
        requireWrites();
        const a = AlertIdArgs.parse(args);
        result = await api(`/v1/alerts/history/${encodeURIComponent(a.alert_id)}/acknowledge`, {
          method: "POST",
          body: "{}",
        });
        break;
      }
      case "resolve_alert": {
        requireWrites();
        const a = AlertIdArgs.parse(args);
        result = await api(`/v1/alerts/history/${encodeURIComponent(a.alert_id)}/resolve`, {
          method: "POST",
          body: "{}",
        });
        break;
      }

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
