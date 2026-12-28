# Claude Code hook

[`cfgsec-hook.mjs`](cfgsec-hook.mjs) is a `PreToolUse` hook. When Claude Code is about to write a configuration file (`.env`, `Dockerfile`, `mcp.json`, IAM/CORS/Kubernetes/Firebase/Supabase config), it calls `POST /v1/audit_config`.

- `BLOCK` denies the tool call.
- `WARN` allows it and returns the masked findings.
- Network errors fail open so the hook cannot brick the session.
- The free tier is 10 single-file audits per day per IP.

Install:

```bash
claude mcp add --transport http config-security-oracle https://cfgsec.northstarventurestudio.com/mcp
```

Then merge [`settings.snippet.json`](settings.snippet.json) into `.claude/settings.json`, with the hook path pointing at this file.

Verify a saved result:

```bash
node verify-receipt.mjs result.json https://cfgsec.northstarventurestudio.com/.well-known/cfgsec-jwks.json
```
