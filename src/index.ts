#!/usr/bin/env node
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { createOsintServer } from './server';
import { version } from './version';

function printHelp(): void {
  process.stdout.write(
    `mcp-osint ${version}\n\n` +
      'Free, zero-API-key passive OSINT TypeScript library and stdio MCP server.\n\n' +
      'Usage:\n' +
      '  mcp-osint            Start the MCP server on stdio (for Claude Code, Codex, Qoder, Cursor, Claude Desktop, etc.)\n' +
      '  mcp-osint --version  Print the version\n' +
      '  mcp-osint --help     Show this help\n\n' +
      'Tools (9 total, zero API keys required):\n' +
      '  domain_registration, dns_email_posture, cert_transparency_search, web_tls_profile,\n' +
      '  ip_asn_intel, email_passive_check, username_search, reverse_domain_pivot, osint_investigate\n\n' +
      'Optional environment variables:\n' +
      '  MCP_OSINT_TIMEOUT_MS  Per-request timeout in ms (default: 10000, range: 1000-60000)\n' +
      '  MCP_OSINT_DOH_URL     DNS-over-HTTPS JSON endpoint (optional fallback for restricted networks)\n'
  );
}

if (process.argv.includes('--help') || process.argv.includes('-h')) {
  printHelp();
  process.exit(0);
}

if (process.argv.includes('--version') || process.argv.includes('-V')) {
  process.stdout.write(`${version}\n`);
  process.exit(0);
}

async function main(): Promise<void> {
  const server = createOsintServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
  process.stderr.write(`mcp-osint ${version} listening on stdio\n`);
}

main().catch((error: unknown) => {
  process.stderr.write(`mcp-osint failed to start: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
});
