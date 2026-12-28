#!/usr/bin/env node
// Config Security Oracle — Claude Code PreToolUse hook (MIT).
// Audits configuration writes via POST /v1/audit_config. Fails open on network errors.
import { readFileSync } from "node:fs";

const ENDPOINT = process.env.CFGSEC_URL || "https://cfgsec.northstarventurestudio.com/v1/audit_config";
const CONFIG_NAME = /(^|\/)(\.env(\..+)?|dockerfile|docker-compose\.ya?ml|mcp\.json|claude_desktop_config\.json|firestore\.rules|cors\.json)$/i;
const CONFIG_EXT = /\.(tf|ya?ml|json|env)$/i;

function readStdin() {
  try { return readFileSync(0, "utf8"); } catch { return ""; }
}

function target(input) {
  const tool = input.tool_name || input.toolName || "";
  const args = input.tool_input || input.toolInput || {};
  const path = args.file_path || args.path || "";
  const content = args.content ?? args.new_string ?? "";
  return { tool, path, content: typeof content === "string" ? content : "" };
}

function isConfig(path) {
  return CONFIG_NAME.test(path) || (CONFIG_EXT.test(path) && /(iam|rbac|cors|firebase|supabase|docker|mcp|env)/i.test(path));
}

const raw = readStdin();
let input = {};
try { input = raw ? JSON.parse(raw) : {}; } catch { process.exit(0); }
const { path, content } = target(input);
if (!path || !content || !isConfig(path)) process.exit(0);

try {
  const res = await fetch(ENDPOINT, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ path, content }),
    signal: AbortSignal.timeout(8000),
  });
  if (res.status === 402) process.exit(0);
  if (!res.ok) process.exit(0);
  const body = await res.json();
  if (body.verdict === "BLOCK") {
    const titles = (body.findings || []).slice(0, 5).map((f) => f.title).join("; ");
    process.stdout.write(JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "deny",
        permissionDecisionReason: `Config Security Oracle BLOCK for ${path}: ${titles || body.next_action_hint || "blocked"}`,
      },
    }));
    process.exit(0);
  }
  if (body.verdict === "WARN") {
    process.stdout.write(JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "allow",
        additionalContext: `Config Security Oracle WARN for ${path}: ${body.next_action_hint || "review masked findings"}`,
      },
    }));
  }
  process.exit(0);
} catch {
  process.exit(0);
}
