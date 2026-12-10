export const MCP_SUPPORTED_METHODS = [
  'initialize',
  'notifications/initialized',
  'ping',
  'tools/list',
  'tools/call',
] as const;

export const MCP_ALLOWED_HTTP_METHODS = [
  'GET',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'HEAD',
] as const;

export * from './mcp-body';
export * from './mcp-errors';
export * from './mcp-truncation';
