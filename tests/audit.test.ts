import { describe, expect, it } from 'vitest';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { audit } from '../src/index.js';

const fixtures = join(dirname(fileURLToPath(import.meta.url)), 'fixtures');

describe('audit — vulnerable fixture', () => {
  const result = audit(join(fixtures, 'vulnerable'));
  const ruleIds = new Set(result.findings.map((f) => f.rule));

  it('discovers all three config files', () => {
    expect(result.scannedFiles).toHaveLength(3);
  });

  it.each([
    ['MCP001', 'plain-HTTP remote server'],
    ['MCP002', 'unpinned npx package'],
    ['MCP003', 'inline API key'],
    ['MCP004', 'home-rooted filesystem server'],
    ['MCP005', 'curl | bash'],
    ['CC001', 'Bash(*) permission'],
    ['CC002', 'bypassPermissions mode'],
    ['CC003', 'exfiltrating hook'],
    ['AG001', 'Bash + WebFetch agent combo'],
    ['SK001', 'injection phrases in agent body'],
  ])('flags %s (%s)', (ruleId) => {
    expect(ruleIds).toContain(ruleId);
  });

  it('redacts the secret value in the report', () => {
    const secretFinding = result.findings.find((f) => f.rule === 'MCP003');
    expect(secretFinding?.snippet).not.toContain('EXAMPLEEXAMPLE');
  });

  it('sorts errors before warnings', () => {
    const severities = result.findings.map((f) => f.severity);
    const firstWarning = severities.indexOf('warning');
    const lastError = severities.lastIndexOf('error');
    expect(lastError).toBeLessThan(firstWarning);
  });

  it('attaches line numbers to findings', () => {
    const withLines = result.findings.filter((f) => f.line !== undefined);
    expect(withLines.length).toBeGreaterThan(5);
  });
});

describe('audit — clean fixture', () => {
  const result = audit(join(fixtures, 'clean'));

  it('discovers the config files', () => {
    expect(result.scannedFiles).toHaveLength(2);
  });

  it('reports zero findings', () => {
    expect(result.findings).toEqual([]);
  });
});

describe('audit — empty directory', () => {
  it('reports nothing scanned and nothing found', () => {
    const result = audit(join(fixtures, 'clean', '.claude'));
    expect(result.findings).toEqual([]);
  });
});
