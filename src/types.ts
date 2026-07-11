export type Severity = 'info' | 'warning' | 'error';

export type FileKind =
  | 'mcp-config' // .mcp.json, mcp.json, claude_desktop_config.json, .vscode/mcp.json
  | 'claude-settings' // .claude/settings.json, .claude/settings.local.json
  | 'agent-definition' // .claude/agents/*.md
  | 'skill'; // .claude/skills/**/SKILL.md, .claude/commands/*.md

export interface ScanFile {
  /** Absolute path on disk. */
  path: string;
  /** Path relative to the scanned root — used in reports. */
  relPath: string;
  kind: FileKind;
  raw: string;
  /** Parsed JSON body, when the file is JSON and parses cleanly. */
  json?: unknown;
}

export interface Finding {
  rule: string;
  severity: Severity;
  message: string;
  file: string;
  line?: number | undefined;
  /** Offending fragment, redacted where it may contain a secret. */
  snippet?: string | undefined;
}

export interface Rule {
  id: string;
  title: string;
  appliesTo: readonly FileKind[];
  check(file: ScanFile): Finding[];
}

export interface AuditResult {
  root: string;
  scannedFiles: string[];
  findings: Finding[];
}

/** One MCP server entry, normalised across config dialects. */
export interface McpServer {
  name: string;
  command?: string | undefined;
  args: string[];
  url?: string | undefined;
  env: Record<string, string>;
  /** Raw JSON text of this entry, for line lookup. */
  configFile: ScanFile;
}

export const SEVERITY_ORDER: Record<Severity, number> = { info: 0, warning: 1, error: 2 };
