# Config Security Oracle

Config security and signed pre-commit/CI audit receipts for AI agents. Config Security Oracle inspects configuration files for leaked secrets and misconfigurations, masks evidence, and returns an Ed25519-signed `ALLOW` / `WARN` / `BLOCK` receipt (kid `cfgsec-ed25519-2026-12`).

It checks:

- Leaked secrets (API keys, tokens, private keys, database URLs) with false-positive guardrails and masked evidence.
- `mcp.json` / MCP client configs, Dockerfiles and Compose files, AWS IAM policies, Kubernetes RBAC, Supabase RLS, Firebase rules, CORS, and `.env` files.
- Bundles of up to 25 files in one call.

Prefer client-side redaction before sending config text. Findings never include the raw secret. This repository is the free MIT integration pack. No API key is required for the free tier.

Related oracles: [DepShield Oracle](https://depshield.northstarventurestudio.com) for pre-install package checks, and [MCP Server Trust Oracle](https://mcptrust.northstarventurestudio.com) for live MCP server identity and rug-pull drift.

## Install the MCP server

Endpoint (Streamable HTTP, no API key): `https://cfgsec.northstarventurestudio.com/mcp`

Tools:

- `audit_config`: 10 free checks/day per IP (IPv6 bucketed by /64), then $0.005 USDC.
- `audit_config_bundle`: $0.02 USDC, paid from call #1, up to 25 files.

Paid calls settle in USDC on Base via x402.

### Claude Code

```bash
claude mcp add --transport http config-security-oracle https://cfgsec.northstarventurestudio.com/mcp
```

### Cursor

Add to `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global):

```json
{
  "mcpServers": {
    "config-security-oracle": {
      "url": "https://cfgsec.northstarventurestudio.com/mcp"
    }
  }
}
```

A drop-in Cursor rule is in [`integrations/cursor-rule`](integrations/cursor-rule/README.md).

### VS Code (GitHub Copilot)

```json
{
  "servers": {
    "config-security-oracle": {
      "type": "http",
      "url": "https://cfgsec.northstarventurestudio.com/mcp"
    }
  }
}
```

### Any MCP client

```bash
curl -s https://cfgsec.northstarventurestudio.com/mcp \
  -H 'content-type: application/json' \
  -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

### x402 over plain HTTP

```bash
# Free tier: 10 single-file audits per day per IP
curl -s -X POST https://cfgsec.northstarventurestudio.com/v1/audit_config \
  -H 'content-type: application/json' \
  -d '{"path":"Dockerfile","content":"FROM node:22-alpine\nUSER node\n"}'

# Paid from call #1: HTTP 402 with a PAYMENT-REQUIRED header (x402 v2).
curl -s -i -X POST https://cfgsec.northstarventurestudio.com/v1/audit_config_bundle \
  -H 'content-type: application/json' \
  -d '{"files":[{"path":"Dockerfile","content":"FROM node:22-alpine\nUSER node\n"}]}'
```

## Integration kits

| Kit | Path | What it does |
| --- | --- | --- |
| Claude Code hook | [`integrations/claude-code-hook`](integrations/claude-code-hook/README.md) | Calls `audit_config` before a config file is written or committed. |
| Cursor rule | [`integrations/cursor-rule`](integrations/cursor-rule/README.md) | Tells Cursor to audit config files before commit or deploy. |
| GitHub Action | [`integrations/github-action`](integrations/github-action/README.md) | Audits changed configuration files in pull requests. |

## Verify a receipt

Fetch the public key from [`/.well-known/cfgsec-jwks.json`](https://cfgsec.northstarventurestudio.com/.well-known/cfgsec-jwks.json) and verify with:

```bash
node integrations/claude-code-hook/verify-receipt.mjs result.json https://cfgsec.northstarventurestudio.com/.well-known/cfgsec-jwks.json
```

Exit code 0 means the signature is valid for kid `cfgsec-ed25519-2026-12`.

## Discovery

- Agent discovery: [`/llms.txt`](https://cfgsec.northstarventurestudio.com/llms.txt), [`/.well-known/mcp.json`](https://cfgsec.northstarventurestudio.com/.well-known/mcp.json), [`/.well-known/agent.json`](https://cfgsec.northstarventurestudio.com/.well-known/agent.json), [`/.well-known/agent-card.json`](https://cfgsec.northstarventurestudio.com/.well-known/agent-card.json), [`/openapi.json`](https://cfgsec.northstarventurestudio.com/openapi.json)
- Health: [`/health`](https://cfgsec.northstarventurestudio.com/health)
- Official MCP Registry name: `io.github.northstar-venture-studio/config-security-oracle`

## License

MIT. See [LICENSE](LICENSE).
