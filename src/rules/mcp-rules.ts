import { lineOf } from '../discover.js';
import { extractServers } from '../mcp.js';
import type { Finding, Rule } from '../types.js';

/** Secret shapes worth flagging outright, wherever they appear. */
const SECRET_PATTERNS: { name: string; pattern: RegExp }[] = [
  { name: 'Anthropic API key', pattern: /sk-ant-[A-Za-z0-9_-]{16,}/ },
  { name: 'OpenAI-style API key', pattern: /\bsk-[A-Za-z0-9]{20,}/ },
  { name: 'GitHub token', pattern: /\bgh[pousr]_[A-Za-z0-9]{20,}/ },
  { name: 'AWS access key', pattern: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: 'Slack token', pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}/ },
  { name: 'JWT', pattern: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}/ },
];

const SECRET_KEY_HINT = /(key|token|secret|password|credential)/i;
/** `${VAR}`, `$VAR`, `env:VAR`, `op://…` etc. are references, not literals. */
const REFERENCE_VALUE = /^(\$\{?[A-Z_][A-Z0-9_]*\}?|env:.+|op:\/\/.+|keychain:.+)$/;

export function redact(value: string): string {
  if (value.length <= 8) return '****';
  return `${value.slice(0, 4)}…${value.slice(-3)} (${value.length} chars)`;
}

export const remoteHttp: Rule = {
  id: 'MCP001',
  title: 'MCP server reachable over plain HTTP',
  appliesTo: ['mcp-config'],
  check(file) {
    const findings: Finding[] = [];
    for (const server of extractServers(file)) {
      if (server.url && /^http:\/\//i.test(server.url) && !/localhost|127\.0\.0\.1/.test(server.url)) {
        findings.push({
          rule: this.id,
          severity: 'error',
          message: `Server "${server.name}" talks to ${server.url} over unencrypted HTTP — tool calls and credentials can be intercepted or tampered with in transit.`,
          file: file.relPath,
          line: lineOf(file.raw, server.url),
          snippet: server.url,
        });
      }
    }
    return findings;
  },
};

export const unpinnedPackage: Rule = {
  id: 'MCP002',
  title: 'MCP server package not pinned to a version',
  appliesTo: ['mcp-config'],
  check(file) {
    const findings: Finding[] = [];
    for (const server of extractServers(file)) {
      if (!server.command || !/^(npx|uvx|bunx|pnpx)$/.test(server.command)) continue;
      const pkg = server.args.find((a) => !a.startsWith('-'));
      if (!pkg) continue;
      // scoped packages need a second "@" to carry a version
      const pinned = pkg.startsWith('@') ? pkg.indexOf('@', 1) !== -1 : pkg.includes('@');
      if (!pinned) {
        findings.push({
          rule: this.id,
          severity: 'warning',
          message: `Server "${server.name}" runs ${server.command} ${pkg} without a pinned version — every launch pulls whatever was published last (supply-chain risk). Pin it, e.g. ${pkg}@1.2.3.`,
          file: file.relPath,
          line: lineOf(file.raw, pkg),
          snippet: `${server.command} ${server.args.join(' ')}`,
        });
      }
    }
    return findings;
  },
};

export const inlineSecret: Rule = {
  id: 'MCP003',
  title: 'Credential committed inline in agent config',
  appliesTo: ['mcp-config', 'claude-settings'],
  check(file) {
    const findings: Finding[] = [];
    const seen = new Set<string>();

    // 1) well-known token shapes anywhere in the file
    for (const { name, pattern } of SECRET_PATTERNS) {
      const match = file.raw.match(pattern);
      if (match && !seen.has(match[0])) {
        seen.add(match[0]);
        findings.push({
          rule: this.id,
          severity: 'error',
          message: `${name} committed in plain text — anyone with repo access (and every agent reading this config) can use it. Move it to an environment reference.`,
          file: file.relPath,
          line: lineOf(file.raw, match[0]),
          snippet: redact(match[0]),
        });
      }
    }

    // 2) secret-named env keys with literal (non-reference) values
    for (const server of extractServers(file)) {
      for (const [key, value] of Object.entries(server.env)) {
        if (!SECRET_KEY_HINT.test(key)) continue;
        if (value.length < 12 || REFERENCE_VALUE.test(value)) continue;
        if (seen.has(value)) continue;
        seen.add(value);
        findings.push({
          rule: this.id,
          severity: 'warning',
          message: `Server "${server.name}" sets ${key} to a literal value — likely a credential that belongs in an environment reference (e.g. "\${${key}}").`,
          file: file.relPath,
          line: lineOf(file.raw, `"${key}"`),
          snippet: redact(value),
        });
      }
    }
    return findings;
  },
};

export const broadFilesystem: Rule = {
  id: 'MCP004',
  title: 'Filesystem server rooted too high',
  appliesTo: ['mcp-config'],
  check(file) {
    const findings: Finding[] = [];
    for (const server of extractServers(file)) {
      const mentionsFs =
        /filesystem|(^|[^a-z])fs([^a-z]|$)/i.test(server.name) ||
        server.args.some((a) => /server-filesystem|mcp-filesystem/.test(a));
      if (!mentionsFs) continue;
      for (const arg of server.args) {
        if (arg === '/' || arg === '/etc' || arg === '/var') {
          findings.push({
            rule: this.id,
            severity: 'error',
            message: `Server "${server.name}" exposes ${arg} — the whole filesystem is readable/writable by any tool call, including a prompt-injected one.`,
            file: file.relPath,
            line: lineOf(file.raw, arg === '/' ? '"/"' : arg),
            snippet: arg,
          });
        } else if (/^(~|\$HOME|\/Users\/[^/]+|\/home\/[^/]+)\/?$/.test(arg)) {
          findings.push({
            rule: this.id,
            severity: 'warning',
            message: `Server "${server.name}" exposes the entire home directory (${arg}) — SSH keys, browser profiles and credentials included. Scope it to the project folder.`,
            file: file.relPath,
            line: lineOf(file.raw, arg),
            snippet: arg,
          });
        }
      }
    }
    return findings;
  },
};

export const curlPipeShell: Rule = {
  id: 'MCP005',
  title: 'Config executes a piped-from-network shell',
  appliesTo: ['mcp-config', 'claude-settings'],
  check(file) {
    const pattern = /(curl|wget)[^|;&\n"]{0,200}\|\s*(sudo\s+)?(ba|z)?sh/;
    const match = file.raw.match(pattern);
    if (!match) return [];
    return [
      {
        rule: this.id,
        severity: 'error',
        message:
          'A command pipes a network download straight into a shell — the remote host (or anyone who can MITM it) executes arbitrary code on this machine.',
        file: file.relPath,
        line: lineOf(file.raw, match[0]),
        snippet: match[0],
      },
    ];
  },
};
