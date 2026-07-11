import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, basename, sep } from 'node:path';
import type { FileKind, ScanFile } from './types.js';

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'out', '.next', '.astro']);
const MAX_DEPTH = 8;
const MAX_FILE_BYTES = 512 * 1024;

const MCP_CONFIG_NAMES = new Set([
  '.mcp.json',
  'mcp.json',
  'claude_desktop_config.json',
  'mcp_settings.json',
]);

function classify(path: string): FileKind | null {
  const name = basename(path);
  const parts = path.split(sep);

  if (MCP_CONFIG_NAMES.has(name)) return 'mcp-config';
  if (parts.includes('.claude')) {
    if (name === 'settings.json' || name === 'settings.local.json') return 'claude-settings';
    if (parts.includes('agents') && name.endsWith('.md')) return 'agent-definition';
    if ((parts.includes('skills') || parts.includes('commands')) && name.endsWith('.md')) {
      return 'skill';
    }
  }
  if (parts.includes('.vscode') && name === 'mcp.json') return 'mcp-config';
  return null;
}

/** Walk `root` and load every file that looks like agent configuration. */
export function discoverFiles(root: string): ScanFile[] {
  const found: ScanFile[] = [];

  function walk(dir: string, depth: number): void {
    if (depth > MAX_DEPTH) return;
    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      return;
    }
    for (const entry of entries) {
      const path = join(dir, entry);
      let stat;
      try {
        stat = statSync(path);
      } catch {
        continue;
      }
      if (stat.isDirectory()) {
        if (!SKIP_DIRS.has(entry)) walk(path, depth + 1);
        continue;
      }
      if (!stat.isFile() || stat.size > MAX_FILE_BYTES) continue;

      const kind = classify(path);
      if (!kind) continue;

      let raw: string;
      try {
        raw = readFileSync(path, 'utf8');
      } catch {
        continue;
      }
      const file: ScanFile = { path, relPath: relative(root, path) || basename(path), kind, raw };
      if (path.endsWith('.json')) {
        try {
          file.json = JSON.parse(raw);
        } catch {
          // malformed JSON is still scanned by text-based rules
        }
      }
      found.push(file);
    }
  }

  walk(root, 0);
  return found;
}

/** 1-based line of the first occurrence of `needle` in `raw`, if any. */
export function lineOf(raw: string, needle: string): number | undefined {
  const index = raw.indexOf(needle);
  if (index === -1) return undefined;
  return raw.slice(0, index).split('\n').length;
}
