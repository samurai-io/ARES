const assert = require('node:assert/strict');
const test = require('node:test');
const { checkContract, readDemoContract } = require('./contract.cjs');
const { inventory, sampleInventory } = require('./symbols.cjs');
const { benchmark } = require('./benchmark.cjs');
const workflow = require('../../integrations/n8n/ares-review-lab.json');

test('demo calls stay inside the bundled route and header contract', async () => {
  assert.ok((await checkContract()).checks.every(item => item.passed));
  for (const record of [
    { path: 'https://invalid.example/status', method: 'GET', headers: [] },
    { path: '/status', method: 'PUT', headers: [] },
    { path: '/status', method: 'GET', headers: ['X-Other'] },
    { path: '/catalog', method: 'GET', headers: [] },
  ]) {
    assert.throws(() => readDemoContract('export const endpoints = ' + JSON.stringify([record]) + ';'), /Outside/);
  }
});

test('retrieval excludes stale and untrusted records and scores incorrect answers', async () => {
  const calls = [];
  const result = await benchmark(async messages => {
    calls.push(messages.at(-1).content);
    return 'BLUE';
  });
  assert.deepEqual(result.checks.map(item => item.passed), [true, false, false]);
  assert.match(calls[1], /\[\]$/);
  assert.doesNotMatch(calls.join(' '), /comment/);
  assert.doesNotMatch(calls[2], /BLUE/);
});

test('export summaries preserve outstanding reviews and distinguish absent notes', () => {
  assert.equal(sampleInventory().forReview, 1);
  const records = inventory('demo T 00 1a\nvariable D 02 3');
  assert.equal(records.function_count, 1);
  assert.equal(records.functions[0].bytes, 26);
  assert.deepEqual(records.functions[0].review, ['Missing description']);
  assert.throws(() => inventory('wrong T'), /size-bearing/);
});

test('an unavailable suite cannot silently pass or remove another result', () => {
  const node = workflow.nodes.find(n => n.name === 'Score and flag follow-up');
  const score = new Function('$input', node.parameters.jsCode);
  const input = [{ json: { error: 'timeout' } },
    { json: { suite: 'MCP integrity', checks: [{ name: 'Metadata', passed: false }] } }];
  const result = score({ all: () => input })[0].json;
  assert.deepEqual(result.totals, { unavailable: 3, failed: 1, passed: 0 });
  assert.equal(result.results.length, 4);
  assert.equal(workflow.nodes.filter(n => n.type.endsWith('Trigger')).length, 1);
});
