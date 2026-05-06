# @kvmfleet/mcp — MCP server (read-only)

A [Model Context Protocol](https://modelcontextprotocol.io) server that lets AI
assistants (Claude Desktop, Cursor, Continue, etc.) read your KVM Fleet fleet
state through the official REST API. All access is RBAC-enforced and audited
on the server side.

## Tools (read-only)

| Tool | Maps to |
|---|---|
| `list_devices` | `GET /v1/devices` |
| `get_device_health` | `GET /v1/devices` (filtered) |
| `query_audit_log` | `GET /v1/audit/events` |
| `verify_audit_integrity` | `GET /v1/audit/integrity` |
| `list_open_console_sessions` | `GET /v1/console-sessions?open_only=true` |

Action tools (`start_console_session`, `power_cycle`, …) are deliberately
excluded from this MVP package — see §10a of the technical report.

## Install (dev)

```bash
cd kvmfleet/mcp
npm install
npm run build
```

## Wire up Claude Desktop

Edit `~/Library/Application Support/Claude/claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "kvmfleet": {
      "command": "node",
      "args": ["/absolute/path/to/kvmfleet/mcp/dist/index.js"],
      "env": {
        "KVMFLEET_API": "http://localhost:18000",
        "KVMFLEET_TOKEN": "<paste your JWT here>"
      }
    }
  }
}
```

For dev, your `KVMFLEET_TOKEN` is the JWT returned by the login endpoint:

```bash
curl -sS -X POST http://localhost:18000/v1/auth/login \
  -H 'content-type: application/json' \
  -d '{"email":"admin@acme.test","password":"admin"}' | jq -r .access_token
```

Restart Claude Desktop. Ask: *"List the KVM Fleet devices and their temperatures."*
