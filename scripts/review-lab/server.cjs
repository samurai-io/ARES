'use strict';

const http = require('node:http');
const { checkContract } = require('./contract.cjs');
const { checkIntegrity } = require('./integrity.cjs');
const { benchmark } = require('./benchmark.cjs');
const { sampleInventory } = require('./symbols.cjs');

const suites = new Map([
  ['/contract', { name: 'Demo API contract', run: checkContract }],
  ['/mcp', { name: 'MCP integrity', run: checkIntegrity }],
  ['/retrieval', { name: 'LLM and retrieval', run: benchmark }],
  ['/symbols', { name: 'Function inventory', run: sampleInventory }],
]);

async function review(suite) {
  const started = Date.now();
  try {
    const result = await suite.run();
    const passed = result.checks.filter(test => test.passed).length;
    return { suite: suite.name, ...result, elapsed_ms: Date.now() - started,
      passed, total: result.checks.length, status: passed === result.checks.length ? 'passed' : 'failed' };
  } catch (error) {
    console.error(suite.name, error.name, error.message.slice(0, 150));
    return { suite: suite.name, status: 'unavailable', elapsed_ms: Date.now() - started,
      passed: 0, total: 0, checks: [], reason: 'Check the local lab service and its dependencies.' };
  }
}

// Coalesce simultaneous requests for each fixed suite. HTTP clients cannot set
// prompts, addresses, headers, binaries, commands, tools or model parameters.
const running = new Map();
const server = http.createServer(async (req, res) => {
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  if (req.method === 'GET' && req.url === '/ready') return res.end('{"ready":true}');
  if (req.method !== 'POST' || !suites.has(req.url)) return res.writeHead(404).end('{}');
  if (req.headers['transfer-encoding'] || Number(req.headers['content-length'] ?? 0) !== 0) {
    return res.writeHead(400).end('{"error":"This check accepts no input"}');
  }
  const suite = suites.get(req.url);
  if (!running.has(suite)) {
    running.set(suite, review(suite).finally(() => running.delete(suite)));
  }
  res.end(JSON.stringify(await running.get(suite)));
});
server.listen(8091, '0.0.0.0');
