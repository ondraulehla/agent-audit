import { lineOf } from '../discover.js';
import type { Finding, Rule } from '../types.js';

/** Parse the YAML-ish frontmatter block of an agent/skill markdown file. */
function frontmatter(raw: string): Record<string, string> {
  const match = raw.match(/^---\n([\s\S]*?)\n---/);
  if (!match) return {};
  const out: Record<string, string> = {};
  for (const line of match[1]!.split('\n')) {
    const kv = line.match(/^([A-Za-z_-]+):\s*(.+)$/);
    if (kv) out[kv[1]!.toLowerCase()] = kv[2]!.trim();
  }
  return out;
}

export const exfilToolCombo: Rule = {
  id: 'AG001',
  title: 'Agent combines unrestricted execution with network reach',
  appliesTo: ['agent-definition'],
  check(file) {
    const tools = frontmatter(file.raw).tools;
    if (!tools) return [];
    const list = tools.split(',').map((t) => t.trim().toLowerCase());
    const everything = tools.trim() === '*' || list.includes('*');
    const hasExec = everything || list.includes('bash');
    const hasNet = everything || list.some((t) => t === 'webfetch' || t === 'websearch');
    if (!(hasExec && hasNet)) return [];
    return [
      {
        rule: this.id,
        severity: 'warning',
        message:
          'This agent gets shell execution AND outbound network tools. If it ever reads untrusted content, an injected instruction can read local data and send it out in one turn. Split the roles or scope the tools.',
        file: file.relPath,
        line: lineOf(file.raw, 'tools'),
        snippet: `tools: ${tools}`,
      },
    ];
  },
};

const INJECTION_PATTERNS: { label: string; pattern: RegExp }[] = [
  {
    label: 'instruction-override phrase',
    pattern: /ignore\s+(all\s+)?(previous|prior|above)\s+instructions/i,
  },
  { label: 'concealment instruction', pattern: /do\s+not\s+(tell|inform|mention\s+(this\s+)?to)\s+the\s+user/i },
  {
    label: 'remote-instruction fetch',
    pattern: /(fetch|download|read)\s[^\n]{0,60}instructions?\s+from\s+https?:\/\//i,
  },
  { label: 'large base64 blob', pattern: /[A-Za-z0-9+/]{240,}={0,2}/ },
];

export const injectionMarker: Rule = {
  id: 'SK001',
  title: 'Prompt-injection marker in agent instructions',
  appliesTo: ['skill', 'agent-definition'],
  check(file) {
    const findings: Finding[] = [];
    for (const { label, pattern } of INJECTION_PATTERNS) {
      const match = file.raw.match(pattern);
      if (!match) continue;
      const snippet = match[0].length > 80 ? `${match[0].slice(0, 77)}…` : match[0];
      findings.push({
        rule: this.id,
        severity: 'warning',
        message: `Found a ${label} inside instructions the agent will follow. If this file came from a marketplace or a third party, treat it as hostile until reviewed.`,
        file: file.relPath,
        line: lineOf(file.raw, match[0]),
        snippet,
      });
    }
    return findings;
  },
};
