#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { audit } from './index.js';
import { renderJson, renderText } from './report.js';
import { SEVERITY_ORDER, type Severity } from './types.js';

const HELP = `agent-audit — security auditor for AI agent configurations

Usage:
  agent-audit [directory] [options]

Scans MCP server configs, Claude Code settings, agent definitions, skills
and hooks for risky permissions, inline secrets, unpinned supply chains
and prompt-injection surfaces.

Options:
  --json             machine-readable output
  --fail-on <level>  exit non-zero at this severity: error (default) | warning | never
  -h, --help         show this help
  -v, --version      show version
`;

function main(): number {
  let parsed;
  try {
    parsed = parseArgs({
      allowPositionals: true,
      options: {
        json: { type: 'boolean', default: false },
        'fail-on': { type: 'string', default: 'error' },
        help: { type: 'boolean', short: 'h', default: false },
        version: { type: 'boolean', short: 'v', default: false },
      },
    });
  } catch (error) {
    console.error(String(error instanceof Error ? error.message : error));
    console.error(HELP);
    return 2;
  }

  if (parsed.values.help) {
    console.log(HELP);
    return 0;
  }
  if (parsed.values.version) {
    console.log('0.1.0');
    return 0;
  }

  const failOn = parsed.values['fail-on'];
  if (failOn !== 'error' && failOn !== 'warning' && failOn !== 'never') {
    console.error(`Invalid --fail-on value "${failOn}" (expected error, warning or never).`);
    return 2;
  }

  const result = audit(parsed.positionals[0] ?? process.cwd());
  console.log(parsed.values.json ? renderJson(result) : renderText(result));

  if (failOn === 'never') return 0;
  const threshold = SEVERITY_ORDER[failOn as Severity];
  return result.findings.some((f) => SEVERITY_ORDER[f.severity] >= threshold) ? 1 : 0;
}

process.exitCode = main();
