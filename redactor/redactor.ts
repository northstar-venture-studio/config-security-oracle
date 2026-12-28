import { findRawSecretMatches } from "./secrets.js";
import { sha256Hex } from "./signing.js";
import type {
  BundleFileInput,
  ConfigType,
  RedactedBundleResult,
  RedactedConfigFile,
  RedactionEntry,
  RedactionResult,
} from "./types.js";

export interface RedactOptions {
  path?: string;
}

/**
 * Synchronous zero-dependency client-side redactor.
 * Run this locally BEFORE calling auditConfig / auditConfigBundle so raw secrets never leave the caller.
 * Replaces raw secrets in-place with structured tokens:
 *   [REDACTED:<RULE_ID>:mask=<masked>:len=<len>]
 */
export function redactText(text: string, opts?: RedactOptions): RedactionResult {
  const path = opts?.path ?? "config";
  const matches = findRawSecretMatches(text, path);
  if (matches.length === 0) {
    return {
      redacted_text: text,
      redaction_manifest: [],
      redaction_count: 0,
      contains_secrets: false,
    };
  }

  const manifest: RedactionEntry[] = [];
  let out = "";
  let cursor = 0;

  for (const m of matches) {
    if (m.start < cursor) continue;
    out += text.slice(cursor, m.start);
    const token = "[REDACTED:" + m.rule_id + ":mask=" + m.masked_value + ":len=" + m.raw_value.length + "]";
    out += token;
    cursor = m.end;
    manifest.push({
      rule_id: m.rule_id,
      severity: m.severity,
      path,
      line: m.line,
      masked_preview: m.masked_value,
      token,
    });
  }
  out += text.slice(cursor);

  return {
    redacted_text: out,
    redaction_manifest: manifest,
    redaction_count: manifest.length,
    contains_secrets: manifest.length > 0,
  };
}

/**
 * Async client-side redactor that also embeds a 12-char SHA-256 short fingerprint of each
 * secret value inside the redaction token (one-way hash, zero raw secret transmission):
 *   [REDACTED:<RULE_ID>:mask=<masked>:len=<len>:sha256=<12hex>]
 */
export async function redactTextWithFingerprints(
  text: string,
  opts?: RedactOptions
): Promise<RedactionResult> {
  const path = opts?.path ?? "config";
  const matches = findRawSecretMatches(text, path);
  if (matches.length === 0) {
    return {
      redacted_text: text,
      redaction_manifest: [],
      redaction_count: 0,
      contains_secrets: false,
    };
  }

  const hashes = await Promise.all(matches.map((m) => sha256Hex(m.raw_value)));
  const manifest: RedactionEntry[] = [];
  let out = "";
  let cursor = 0;

  for (let i = 0; i < matches.length; i++) {
    const m = matches[i];
    if (m.start < cursor) continue;
    const shortHash = hashes[i].slice(0, 12);
    out += text.slice(cursor, m.start);
    const token =
      "[REDACTED:" + m.rule_id + ":mask=" + m.masked_value + ":len=" + m.raw_value.length + ":sha256=" + shortHash + "]";
    out += token;
    cursor = m.end;
    manifest.push({
      rule_id: m.rule_id,
      severity: m.severity,
      path,
      line: m.line,
      masked_preview: m.masked_value,
      token,
      sha256_short: shortHash,
    });
  }
  out += text.slice(cursor);

  return {
    redacted_text: out,
    redaction_manifest: manifest,
    redaction_count: manifest.length,
    contains_secrets: manifest.length > 0,
  };
}

export async function redactConfigFile(
  file: { path: string; content: string; config_type?: ConfigType },
  opts?: { withFingerprints?: boolean }
): Promise<RedactedConfigFile> {
  const res = opts?.withFingerprints
    ? await redactTextWithFingerprints(file.content, { path: file.path })
    : redactText(file.content, { path: file.path });

  return {
    path: file.path,
    content: res.redacted_text,
    config_type: file.config_type,
    client_redacted: res.contains_secrets,
    redaction_manifest: res.redaction_manifest,
  };
}

export async function prepareRedactedBundle(
  files: BundleFileInput[],
  opts?: { withFingerprints?: boolean }
): Promise<RedactedBundleResult> {
  const redactedFiles: Array<{ path: string; content: string; config_type?: ConfigType }> = [];
  const allManifest: RedactionEntry[] = [];
  let filesWithRedactions = 0;

  for (const f of files) {
    const res = await redactConfigFile(f, opts);
    redactedFiles.push({
      path: res.path,
      content: res.content,
      config_type: res.config_type,
    });
    if (res.client_redacted) {
      filesWithRedactions++;
      allManifest.push(...res.redaction_manifest);
    }
  }

  return {
    files: redactedFiles,
    redaction_manifest: allManifest,
    total_redactions: allManifest.length,
    files_with_redactions: filesWithRedactions,
    client_redacted: allManifest.length > 0,
  };
}
