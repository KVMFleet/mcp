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
 * Prompts: curated governance workflows (compliance-evidence, access-review,
 * audit-integrity-check, policy-posture) that compose the read/generate tools
 * above into a one-shot operator task. Each prompt only orchestrates tools that
 * map to shipped endpoints, and its language is verb-bounded — it assembles and
 * summarises; it never claims to attest, detect, or diagnose.
 *
 * Transport: stdio (the canonical local MCP transport).
 */
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  ListPromptsRequestSchema,
  GetPromptRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";

const API = process.env.KVMFLEET_API ?? "http://localhost:18000";
const TOKEN = process.env.KVMFLEET_TOKEN;
const WRITES_ENABLED = process.env.KVMFLEET_MCP_ALLOW_WRITES === "true";
const VERSION = "0.3.1";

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
    // Surface a bounded slice of the upstream body so a large or unexpectedly
    // detailed error response can't be dumped verbatim into the model's
    // context. The platform returns generic error detail; we cap defensively.
    const text = (await r.text()).slice(0, 500);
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

const Frameworks = ["soc2", "iso27001", "nis2", "dora", "hipaa", "pci_dss", "gdpr"] as const;
const Ymd = z.string().regex(/^\d{4}-\d{2}-\d{2}$/, "expected YYYY-MM-DD");

const DeviceMetricsArgs = z.object({
  device_id: z.string().uuid(),
  hours: z.number().int().min(1).max(2160).default(24),
  max_points: z.number().int().min(10).max(1000).default(200),
}).strict();

const RenderReportArgs = z.object({
  framework: z.enum(Frameworks),
  format: z.enum(["json", "csv"]).default("json"),
  from_date: Ymd.optional(),
  to_date: Ymd.optional(),
}).strict();

const InclusionProofArgs = z.object({
  from_date: Ymd,
  to_date: Ymd,
  device_ids: z.array(z.string().uuid()).optional(),
  action_prefixes: z.array(z.string()).optional(),
}).strict();

const CreateShareArgs = z.object({
  framework: z.enum(Frameworks),
  from_date: Ymd.optional(),
  to_date: Ymd.optional(),
  expires_days: z.number().int().min(1).max(365).optional(),
  ip_allowlist: z.array(z.string()).optional(),
  confirm: z.boolean()
    .describe("must be true — mints an externally-reachable auditor link to your report"),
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
      "Return the machine-readable JSON compliance report for a framework (soc2, iso27001, nis2, dora, hipaa, pci_dss, gdpr) over the default period (last 3 months): score block, control results, and findings. Read-only from the operator's perspective; the platform builds a fresh report each call. For a chosen period or CSV, use render_compliance_report.",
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
  {
    name: "render_compliance_report",
    description:
      "Render a compliance report for a framework over an explicit period, as json or csv, returned inline. PDF/HTML delivery is via create_report_share (an auditor link), not inline. Read-only; generates a fresh report each call.",
    inputSchema: {
      type: "object",
      properties: {
        framework: { type: "string", enum: ["soc2", "iso27001", "nis2", "dora", "hipaa", "pci_dss", "gdpr"] },
        format: { type: "string", enum: ["json", "csv"], description: "default json" },
        from_date: { type: "string", description: "YYYY-MM-DD; defaults to last 3 months" },
        to_date: { type: "string", description: "YYYY-MM-DD" },
      },
      required: ["framework"],
      additionalProperties: false,
    },
  },
  {
    name: "get_inclusion_proof",
    description:
      "Return a Merkle inclusion-proof bundle for the audit events matching the filter — a minimum-disclosure export an auditor can verify offline with the audit-verify CLI. Filters AND together; the range must not exceed 366 days. Read-only.",
    inputSchema: {
      type: "object",
      properties: {
        from_date: { type: "string", description: "YYYY-MM-DD (inclusive)" },
        to_date: { type: "string", description: "YYYY-MM-DD (inclusive)" },
        device_ids: { type: "array", items: { type: "string" }, description: "optional device-UUID filter" },
        action_prefixes: { type: "array", items: { type: "string" }, description: "optional action-prefix filter, e.g. 'console.'" },
      },
      required: ["from_date", "to_date"],
      additionalProperties: false,
    },
  },
  {
    name: "list_policy_evaluations",
    description:
      "List logged past policy evaluations (most recent first). Each row is one decision with its result and a single human-readable reason — NOT a live rule-by-rule trace. Shows how the JIT/policy engine has been deciding access.",
    inputSchema: {
      type: "object",
      properties: { limit: { type: "number", description: "1–500, default 50" } },
      additionalProperties: false,
    },
  },
  {
    name: "get_power_state",
    description: "Return the last-known power state for one device (Redfish/IPMI/PDU-backed). Read-only.",
    inputSchema: {
      type: "object",
      properties: { device_id: { type: "string" } },
      required: ["device_id"],
      additionalProperties: false,
    },
  },
  {
    name: "get_device_metrics",
    description:
      "Return recent health metrics (CPU temp, uptime) as a time-series for one device over the last `hours`, downsampled to at most `max_points`. Read-only.",
    inputSchema: {
      type: "object",
      properties: {
        device_id: { type: "string" },
        hours: { type: "number", description: "1–2160 (90 days), default 24" },
        max_points: { type: "number", description: "10–1000, default 200" },
      },
      required: ["device_id"],
      additionalProperties: false,
    },
  },
  {
    name: "list_team",
    description: "List the org's members and their roles. Read-only.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "get_compliance_config",
    description:
      "Return the org's compliance posture: which frameworks are enabled and the audit-retention configuration. Read-only.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "list_report_shares",
    description:
      "List existing auditor share-links for compliance reports (framework, period, expiry, revoked, access count, IP allowlist). Read-only.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "list_audit_witnesses",
    description:
      "List the org's configured audit-chain witness endpoints — external anchors that countersign the audit chain. Read-only.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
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
  {
    name: "create_report_share",
    description:
      "Mint a time-limited, optionally IP-allowlisted auditor link to a compliance report for a framework + period; returns the share URL. This publishes an externally-reachable link to your report, so it requires `confirm: true`. Requires org_admin (enforced server-side).",
    inputSchema: {
      type: "object",
      properties: {
        framework: { type: "string", enum: ["soc2", "iso27001", "nis2", "dora", "hipaa", "pci_dss", "gdpr"] },
        from_date: { type: "string", description: "YYYY-MM-DD; defaults to last 3 months" },
        to_date: { type: "string", description: "YYYY-MM-DD" },
        expires_days: { type: "number", description: "link lifetime in days (server-bounded)" },
        ip_allowlist: { type: "array", items: { type: "string" }, description: "optional CIDR/IP allowlist" },
        confirm: { type: "boolean", description: "must be true — mints an externally-reachable link" },
      },
      required: ["framework", "confirm"],
      additionalProperties: false,
    },
  },
];

const tools = WRITES_ENABLED ? [...READ_TOOLS, ...WRITE_TOOLS] : READ_TOOLS;

// --- server setup -----------------------------------------------------

const server = new Server(
  { name: "kvmfleet-mcp", version: VERSION },
  { capabilities: { tools: {}, prompts: {} } }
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
        // snapshot each call. format=json so api() returns the report; the
        // default pdf render is a binary api() would discard as undefined.
        result = await api(`/v1/reports/${encodeURIComponent(a.framework)}?format=json`, {
          method: "POST",
          body: "{}",
        });
        break;
      }
      case "render_compliance_report": {
        const a = RenderReportArgs.parse(args);
        const q = new URLSearchParams();
        q.set("format", a.format);
        if (a.from_date) q.set("from_date", a.from_date);
        if (a.to_date) q.set("to_date", a.to_date);
        result = await api(`/v1/reports/${encodeURIComponent(a.framework)}?${q.toString()}`, {
          method: "POST",
          body: "{}",
        });
        break;
      }
      case "get_inclusion_proof": {
        const a = InclusionProofArgs.parse(args);
        result = await api("/v1/audit/inclusion-proof", {
          method: "POST",
          body: JSON.stringify({
            from_date: a.from_date,
            to_date: a.to_date,
            device_ids: a.device_ids ?? null,
            action_prefixes: a.action_prefixes ?? null,
          }),
        });
        break;
      }
      case "list_policy_evaluations": {
        const a = LimitOnlyArgs.parse(args);
        result = await api(`/v1/policy-evaluations?limit=${a.limit}`);
        break;
      }
      case "get_power_state": {
        const a = DeviceIdArgs.parse(args);
        result = await api(`/v1/devices/${encodeURIComponent(a.device_id)}/power`);
        break;
      }
      case "get_device_metrics": {
        const a = DeviceMetricsArgs.parse(args);
        result = await api(
          `/v1/devices/${encodeURIComponent(a.device_id)}/metrics?hours=${a.hours}&max_points=${a.max_points}`
        );
        break;
      }
      case "list_team":
        NoArgs.parse(args);
        result = await api("/v1/team");
        break;
      case "get_compliance_config":
        NoArgs.parse(args);
        result = await api("/v1/compliance");
        break;
      case "list_report_shares":
        NoArgs.parse(args);
        result = await api("/v1/report-shares");
        break;
      case "list_audit_witnesses":
        NoArgs.parse(args);
        result = await api("/v1/audit-witnesses");
        break;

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
      case "create_report_share": {
        requireWrites();
        const a = CreateShareArgs.parse(args);
        requireConfirm(a.confirm, "create_report_share");
        result = await api("/v1/report-shares", {
          method: "POST",
          body: JSON.stringify({
            framework: a.framework,
            from_date: a.from_date ?? null,
            to_date: a.to_date ?? null,
            // expires_days is a non-nullable server field with a default —
            // only send it when the operator chose a value.
            ...(a.expires_days != null ? { expires_days: a.expires_days } : {}),
            ip_allowlist: a.ip_allowlist ?? null,
          }),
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

// --- prompts: curated governance workflows ----------------------------
//
// Each prompt only orchestrates tools that map to shipped endpoints, and
// its language is verb-bounded: assemble / summarise / report — never
// attest, detect, diagnose, or certify. The provenance line ("Compose
// only these tools") keeps the workflow grep-traceable to real tools.

const PROMPTS = [
  {
    name: "compliance-evidence",
    description:
      "Assemble a shareable compliance evidence pack for a framework: render the report, attach a Merkle inclusion-proof bundle, and (if writes are enabled) mint an auditor link.",
    arguments: [
      { name: "framework", description: "soc2 | iso27001 | nis2 | dora | hipaa | pci_dss | gdpr", required: true },
    ],
  },
  {
    name: "access-review",
    description: "Summarise current access grants and recent access events for a periodic access review.",
    arguments: [
      { name: "days", description: "look-back window in days (default 90)", required: false },
    ],
  },
  {
    name: "audit-integrity-check",
    description: "Re-walk the audit hash-chain and report whether it is intact, with the current chain head.",
    arguments: [],
  },
  {
    name: "policy-posture",
    description: "Summarise the configured access policies and the most recent logged policy-evaluation outcomes.",
    arguments: [],
  },
];

function buildPrompt(name: string, a: Record<string, unknown>): string {
  switch (name) {
    case "compliance-evidence": {
      const fw = String(a.framework ?? "").trim();
      if (!fw) throw new Error("compliance-evidence requires a `framework` argument");
      return [
        `Assemble a compliance evidence pack for the **${fw}** framework. Compose only these KVM Fleet MCP tools, in order:`,
        `1. render_compliance_report(framework="${fw}", format="json") — read the current report content (score block + findings).`,
        `2. get_inclusion_proof(from_date, to_date) for the same period — attach a Merkle inclusion-proof bundle the auditor can verify offline.`,
        `3. If write tools are enabled, create_report_share(framework="${fw}", confirm=true) — mint a time-limited auditor link and report the URL. If writes are disabled, say so and skip this step.`,
        ``,
        `Present the result as an evidence pack: the report summary, the proof-bundle reference, and the share link if created. Do not attest, certify, or claim the organisation "is compliant" — you are assembling evidence, not signing off.`,
      ].join("\n");
    }
    case "access-review": {
      const days = Number(a.days ?? 90) || 90;
      return [
        `Produce an access review over the last ${days} days. Compose only these tools:`,
        `- list_access_grants() — current and recent grants.`,
        `- query_audit_log(...) for access-related actions (e.g. action="console.start") — recent access events.`,
        ``,
        `Summarise who currently holds access and what was accessed and when. Do not flag "risk" or "anomalies" or claim to detect over-privilege — present the logged grants and events for a human reviewer to judge.`,
      ].join("\n");
    }
    case "audit-integrity-check":
      return [
        `Check the audit chain integrity. Compose only these tools:`,
        `- verify_audit_integrity() — server-side re-walk of the hash chain.`,
        `- get_audit_chain_head() — the current chain head.`,
        ``,
        `Report whether the re-walk is intact and the chain-head value. Do not claim the log is "tamper-proof" — report the verification result as returned.`,
      ].join("\n");
    case "policy-posture":
      return [
        `Summarise the org's access-policy posture. Compose only these tools:`,
        `- list_policies() — the configured rules.`,
        `- list_policy_evaluations() — recent logged decisions (each has one result + one reason; this is not a live rule-by-rule trace).`,
        ``,
        `Present the configured rules and how they have been deciding access. Do not "explain why" a specific decision was made beyond the logged reason, and do not simulate hypothetical decisions.`,
      ].join("\n");
    default:
      throw new Error(`unknown prompt: ${name}`);
  }
}

server.setRequestHandler(ListPromptsRequestSchema, async () => ({ prompts: PROMPTS }));

server.setRequestHandler(GetPromptRequestSchema, async (req) => {
  const { name, arguments: a = {} } = req.params;
  const text = buildPrompt(name, a as Record<string, unknown>);
  return {
    messages: [{ role: "user", content: { type: "text", text } }],
  };
});

const transport = new StdioServerTransport();
await server.connect(transport);
// stay alive — Server keeps the transport open until stdin closes
