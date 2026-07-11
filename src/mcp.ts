import type { McpServer, ScanFile } from './types.js';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function looksLikeServer(value: unknown): value is Record<string, unknown> {
  return isRecord(value) && ('command' in value || 'url' in value || 'serverUrl' in value);
}

/**
 * Normalise the various MCP config dialects (`mcpServers`, `servers`, or a
 * bare map of name → server) into a flat list of servers.
 */
export function extractServers(file: ScanFile): McpServer[] {
  if (!isRecord(file.json)) return [];
  const json = file.json;

  let map: Record<string, unknown> | undefined;
  if (isRecord(json.mcpServers)) map = json.mcpServers;
  else if (isRecord(json.servers)) map = json.servers;
  else if (Object.values(json).some(looksLikeServer)) map = json;
  if (!map) return [];

  const servers: McpServer[] = [];
  for (const [name, entry] of Object.entries(map)) {
    if (!looksLikeServer(entry)) continue;
    servers.push({
      name,
      command: typeof entry.command === 'string' ? entry.command : undefined,
      args: Array.isArray(entry.args) ? entry.args.filter((a): a is string => typeof a === 'string') : [],
      url:
        typeof entry.url === 'string'
          ? entry.url
          : typeof entry.serverUrl === 'string'
            ? entry.serverUrl
            : undefined,
      env: isRecord(entry.env)
        ? Object.fromEntries(
            Object.entries(entry.env).filter((e): e is [string, string] => typeof e[1] === 'string'),
          )
        : {},
      configFile: file,
    });
  }
  return servers;
}
