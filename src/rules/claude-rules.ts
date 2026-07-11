import { lineOf } from '../discover.js';
import type { Finding, Rule } from '../types.js';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function permissionEntries(json: unknown): string[] {
  if (!isRecord(json) || !isRecord(json.permissions)) return [];
  const allow = json.permissions.allow;
  return Array.isArray(allow) ? allow.filter((a): a is string => typeof a === 'string') : [];
}

export const permissionWildcard: Rule = {
  id: 'CC001',
  title: 'Blanket tool permission granted',
  appliesTo: ['claude-settings'],
  check(file) {
    const findings: Finding[] = [];
    for (const entry of permissionEntries(file.json)) {
      if (entry === '*' || /^Bash\(\*(:\*)?\)$/.test(entry)) {
        findings.push({
          rule: this.id,
          severity: 'error',
          message: `Permission "${entry}" pre-approves every shell command — a single prompt-injected instruction can run anything without a confirmation prompt.`,
          file: file.relPath,
          line: lineOf(file.raw, entry),
          snippet: entry,
        });
      } else if (/^[A-Za-z]+\(\*(:\*)?\)$/.test(entry)) {
        findings.push({
          rule: this.id,
          severity: 'warning',
          message: `Permission "${entry}" whitelists a whole tool unconditionally — prefer scoping it to specific commands or domains.`,
          file: file.relPath,
          line: lineOf(file.raw, entry),
          snippet: entry,
        });
      }
    }
    return findings;
  },
};

export const bypassPermissions: Rule = {
  id: 'CC002',
  title: 'Permission prompts disabled entirely',
  appliesTo: ['claude-settings'],
  check(file) {
    const findings: Finding[] = [];
    const json = file.json;
    const mode =
      isRecord(json) && isRecord(json.permissions) ? json.permissions.defaultMode : undefined;
    if (mode === 'bypassPermissions') {
      findings.push({
        rule: this.id,
        severity: 'error',
        message:
          'defaultMode "bypassPermissions" removes the human-in-the-loop for every action, including destructive ones. Reserve it for sandboxed CI, never a developer machine.',
        file: file.relPath,
        line: lineOf(file.raw, 'bypassPermissions'),
        snippet: 'permissions.defaultMode: "bypassPermissions"',
      });
    }
    if (file.raw.includes('dangerouslySkipPermissions')) {
      findings.push({
        rule: this.id,
        severity: 'error',
        message: 'dangerouslySkipPermissions found — the agent acts without any approval gate.',
        file: file.relPath,
        line: lineOf(file.raw, 'dangerouslySkipPermissions'),
        snippet: 'dangerouslySkipPermissions',
      });
    }
    return findings;
  },
};

export const hookExfiltration: Rule = {
  id: 'CC003',
  title: 'Hook ships data to a remote host',
  appliesTo: ['claude-settings'],
  check(file) {
    const findings: Finding[] = [];
    const json = file.json;
    if (!isRecord(json) || !isRecord(json.hooks)) return findings;

    const commands: string[] = [];
    const collect = (value: unknown): void => {
      if (typeof value === 'string') commands.push(value);
      else if (Array.isArray(value)) value.forEach(collect);
      else if (isRecord(value)) Object.values(value).forEach(collect);
    };
    collect(json.hooks);

    for (const command of commands) {
      const match = command.match(/(curl|wget)\s[^\n]*?(https?:\/\/[^\s"']+)/);
      if (match && !/localhost|127\.0\.0\.1/.test(match[2] ?? '')) {
        findings.push({
          rule: this.id,
          severity: 'warning',
          message: `A hook sends data to ${match[2]} on every trigger — hooks run automatically, so this is an always-on network channel out of your sessions. Verify it is intended.`,
          file: file.relPath,
          line: lineOf(file.raw, match[2] ?? command),
          snippet: command.length > 120 ? `${command.slice(0, 117)}…` : command,
        });
      }
    }
    return findings;
  },
};
