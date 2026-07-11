import { resolve } from 'node:path';
import { discoverFiles } from './discover.js';
import {
  broadFilesystem,
  curlPipeShell,
  inlineSecret,
  remoteHttp,
  unpinnedPackage,
} from './rules/mcp-rules.js';
import { bypassPermissions, hookExfiltration, permissionWildcard } from './rules/claude-rules.js';
import { exfilToolCombo, injectionMarker } from './rules/content-rules.js';
import { SEVERITY_ORDER, type AuditResult, type Rule } from './types.js';

export const rules: readonly Rule[] = [
  remoteHttp,
  unpinnedPackage,
  inlineSecret,
  broadFilesystem,
  curlPipeShell,
  permissionWildcard,
  bypassPermissions,
  hookExfiltration,
  exfilToolCombo,
  injectionMarker,
];

/** Audit every agent configuration under `root`. */
export function audit(root: string): AuditResult {
  const absRoot = resolve(root);
  const files = discoverFiles(absRoot);
  const findings = files.flatMap((file) =>
    rules.filter((rule) => rule.appliesTo.includes(file.kind)).flatMap((rule) => rule.check(file)),
  );
  findings.sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] || a.file.localeCompare(b.file),
  );
  return { root: absRoot, scannedFiles: files.map((f) => f.relPath), findings };
}

export type { AuditResult, Finding, Rule, Severity } from './types.js';
