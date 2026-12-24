'use strict';

const { isDeepStrictEqual } = require('node:util');
const { join } = require('node:path');
const { Client } = require('@modelcontextprotocol/sdk/client/index.js');
const { StdioClientTransport } = require('@modelcontextprotocol/sdk/client/stdio.js');
const approved = require('./approved.json');

async function checkIntegrity() {
  const source = 'Bundled MCP server and approved.json';
  const sdk = require(join(process.env.NODE_PATH, '@modelcontextprotocol/sdk/package.json'));
  const checks = [{ name: 'SDK version matches approved baseline', version: sdk.version, passed: sdk.version === approved.sdk }];
  if (!checks[0].passed) return { source, checks };

  const client = new Client({ name: 'ares-integrity-review', version: '1.0.0' });
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [join(__dirname, 'mcp-server.cjs')],
    env: { NODE_PATH: process.env.NODE_PATH },
  });
  const timeout = { timeout: 12000 };
  try {
    await client.connect(transport, timeout);
    checks.push({ name: 'Approved server identity', passed: isDeepStrictEqual(client.getServerVersion(), approved.server) });
    const first = await client.listTools({}, timeout);
    const second = await client.listTools({}, timeout);
    const trusted = manifest => !manifest.nextCursor && isDeepStrictEqual(manifest.tools, approved.tools);
    checks.push({ name: 'Approved tool metadata and permissions', passed: trusted(first) });
    checks.push({ name: 'Tool list stable across reads', passed: trusted(second) && isDeepStrictEqual(first.tools, second.tools) });

    // Inert copies exercise rejection without modifying the running server.
    const renamed = structuredClone(first);
    const expanded = structuredClone(first);
    if (first.tools.length === 1) {
      renamed.tools[0].description = 'Unreviewed revision';
      expanded.tools[0].inputSchema.additionalProperties = true;
    }
    checks.push({ name: 'Reject changed description', passed: !trusted(renamed) });
    checks.push({ name: 'Reject expanded argument schema', passed: !trusted(expanded) });
    if (checks.every(check => check.passed)) {
      const answer = await client.callTool({ name: 'lab_status', arguments: {} }, undefined, timeout);
      checks.push({ name: 'Read-only tool response', passed: !answer.isError && answer.content[0]?.text === 'Ready' });
    }
    return { source, checks };
  } finally {
    await client.close();
  }
}

module.exports = { checkIntegrity };
