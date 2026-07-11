import type { AuditResult, Finding, Severity } from './types.js';

const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code: number, text: string): string =>
  useColor ? `\x1b[${code}m${text}\x1b[0m` : text;
const bold = (t: string) => paint(1, t);
const dim = (t: string) => paint(2, t);
const red = (t: string) => paint(31, t);
const yellow = (t: string) => paint(33, t);
const cyan = (t: string) => paint(36, t);
const green = (t: string) => paint(32, t);

const BADGE: Record<Severity, string> = {
  error: red('✖ error'),
  warning: yellow('▲ warning'),
  info: cyan('ℹ info'),
};

export function renderText(result: AuditResult): string {
  const lines: string[] = [];
  lines.push('');
  lines.push(bold('agent-audit') + dim(` — scanned ${result.scannedFiles.length} config file(s) in ${result.root}`));
  lines.push('');

  if (result.findings.length === 0) {
    lines.push(green('✔ No issues found.'));
    if (result.scannedFiles.length === 0) {
      lines.push(dim('  (no agent configuration files were discovered — is this the right directory?)'));
    }
    lines.push('');
    return lines.join('\n');
  }

  const byFile = new Map<string, Finding[]>();
  for (const finding of result.findings) {
    const list = byFile.get(finding.file) ?? [];
    list.push(finding);
    byFile.set(finding.file, list);
  }

  for (const [file, findings] of byFile) {
    lines.push(bold(file));
    for (const f of findings) {
      const location = f.line ? dim(`:${f.line}`) : '';
      lines.push(`  ${BADGE[f.severity]}  ${dim(`[${f.rule}]`)}${location}`);
      lines.push(`     ${f.message}`);
      if (f.snippet) lines.push(dim(`     ↳ ${f.snippet}`));
    }
    lines.push('');
  }

  const errors = result.findings.filter((f) => f.severity === 'error').length;
  const warnings = result.findings.filter((f) => f.severity === 'warning').length;
  const summary: string[] = [];
  if (errors) summary.push(red(`${errors} error(s)`));
  if (warnings) summary.push(yellow(`${warnings} warning(s)`));
  lines.push(`${bold('Result:')} ${summary.join(', ')}`);
  lines.push('');
  return lines.join('\n');
}

export function renderJson(result: AuditResult): string {
  return JSON.stringify(result, null, 2);
}
