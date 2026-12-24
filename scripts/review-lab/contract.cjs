'use strict';

const http = require('node:http');
const { once } = require('node:events');

// Only this bundled demo supplies the script. No input controls an origin or a request.
const script = 'export const endpoints = ' + JSON.stringify([
  { method: 'GET', path: '/status', headers: [] },
  { method: 'HEAD', path: '/status', headers: [] },
  { method: 'GET', path: '/catalog', headers: ['X-Lab-View'] },
]) + ';';

function demo(req, res) {
  if (req.url === '/demo.js' && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'text/javascript' }).end(script);
  } else if (req.url === '/status' && ['GET', 'HEAD'].includes(req.method)) {
    res.writeHead(200).end('ready');
  } else if (req.url === '/catalog' && req.method === 'GET') {
    res.writeHead(req.headers['x-lab-view'] === 'sample' ? 200 : 400).end();
  } else {
    res.writeHead(404).end();
  }
}

function readDemoContract(source) {
  const match = /^export const endpoints = (\[.*\]);$/.exec(source);
  if (!match) throw Error('Unexpected demo module');
  const records = JSON.parse(match[1]);
  const allowed = new Map([['GET /status', []], ['HEAD /status', []], ['GET /catalog', ['X-Lab-View']]]);
  for (const { method, path, headers } of records) {
    const key = method + ' ' + path;
    if (!allowed.has(key) || JSON.stringify(headers) !== JSON.stringify(allowed.get(key))) {
      throw Error('Outside demo contract');
    }
    allowed.delete(key);
  }
  if (allowed.size) throw Error('Incomplete demo contract');
  return records;
}

async function checkContract() {
  const server = http.createServer(demo);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    const origin = 'http://127.0.0.1:' + server.address().port;
    const request = async (path, method = 'GET', headers = {}) => {
      const result = await fetch(origin + path, {
        method, headers, redirect: 'error', signal: AbortSignal.timeout(3000),
      });
      return { status: result.status, text: await result.text() };
    };
    const module = await request('/demo.js');
    if (module.status !== 200) throw Error('Demo script missing');
    const entries = readDemoContract(module.text);
    const checks = [];
    for (const entry of entries) {
      const response = await request(entry.path, entry.method,
        entry.headers.length ? { 'X-Lab-View': 'sample' } : {});
      checks.push({ ...entry, status: response.status, passed: response.status === 200 });
      if (entry.headers.length) {
        const missing = await request(entry.path, entry.method);
        checks.push({ name: 'Missing required demo header', status: missing.status, passed: missing.status === 400 });
      }
    }
    return { source: 'Bundled loopback demo', checks };
  } finally {
    server.close();
    server.closeAllConnections();
  }
}

module.exports = { readDemoContract, checkContract };
