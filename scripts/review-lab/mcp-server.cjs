'use strict';

const { Server } = require('@modelcontextprotocol/sdk/server/index.js');
const { StdioServerTransport } = require('@modelcontextprotocol/sdk/server/stdio.js');
const { ListToolsRequestSchema, CallToolRequestSchema } = require('@modelcontextprotocol/sdk/types.js');

const server = new Server({ name: 'ares-review-lab', version: '1.0.0' }, { capabilities: { tools: {} } });
const status = {
  name: 'lab_status',
  description: 'Return the local review lab status.',
  inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  annotations: { readOnlyHint: true, openWorldHint: false, destructiveHint: false },
};

server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [status] }));
server.setRequestHandler(CallToolRequestSchema, async ({ params }) => {
  if (params.name !== status.name || Object.keys(params.arguments ?? {}).length) {
    return { isError: true, content: [{ type: 'text', text: 'Only lab_status with no arguments is available.' }] };
  }
  return { content: [{ type: 'text', text: 'Ready' }] };
});
server.connect(new StdioServerTransport()).catch(() => { process.exitCode = 1; });
