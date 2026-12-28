#!/usr/bin/env node
// Config Security Oracle GitHub Action (MIT).
import { readFileSync, existsSync } from "node:fs";

const endpoint = process.env.CFGSEC_URL || "https://cfgsec.northstarventurestudio.com/v1/audit_config";
const failOn = (process.env.CFGSEC_FAIL_ON || "BLOCK").toUpperCase();
const paths = (process.env.CFGSEC_PATHS || "").split(/\s+/).filter(Boolean);
if (paths.length === 0) {
  console.log("No paths provided; nothing to audit.");
  process.exit(0);
}

let failed = false;
for (const path of paths) {
  if (!existsSync(path)) {
    console.log(`skip missing ${path}`);
    continue;
  }
  const content = readFileSync(path, "utf8");
  const res = await fetch(endpoint, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ path, content }),
  });
  const body = await res.json();
  if (!res.ok) {
    console.log(`${path}: HTTP ${res.status} ${body?.error?.message || body?.error || ""}`);
    if (res.status !== 402) failed = true;
    continue;
  }
  console.log(`${path}: ${body.verdict} grade=${body.grade} findings=${body.summary?.total_findings ?? body.findings?.length ?? 0} kid=${body.receipt?.kid}`);
  if (body.verdict === "BLOCK" && failOn === "BLOCK") failed = true;
  if ((body.verdict === "WARN" || body.verdict === "BLOCK") && failOn === "WARN") failed = true;
}
process.exit(failed ? 1 : 0);
