'use strict';

const fs = require('node:fs');
const path = require('node:path');

function inventory(text, annotations = {}) {
  const functions = [];
  const seen = new Set();
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const [name, type, address, size, extra] = line.trim().split(/\s+/);
    if (type !== 't' && type !== 'T') continue;
    if (extra || !/^[0-9a-f]+$/i.test(address) || !/^[0-9a-f]{1,12}$/i.test(size)) {
      throw Error('Expected size-bearing POSIX nm records');
    }
    const metadata = Object.hasOwn(annotations, name) ? annotations[name] : null;
    const summary = typeof metadata?.summary === 'string' ? metadata.summary.trim().slice(0, 300) : '';
    const review = [];
    if (!summary) review.push('Missing description');
    if (seen.has(name)) review.push('Repeated name');
    if (metadata?.reviewRequested === true) review.push('Review requested in supplied notes');
    seen.add(name);
    functions.push({ name, visibility: type === 'T' ? 'global' : 'local',
      bytes: Number.parseInt(size, 16), summary, review });
  }
  if (!functions.length) throw Error('No text symbols with sizes in this export');
  return { functions, function_count: functions.length, forReview: functions.filter(f => f.review.length).length };
}

function sampleInventory() {
  const result = inventory(fs.readFileSync(path.join(__dirname, 'sample.nm'), 'utf8'), {
    clamp_percent: { summary: 'Caps a percentage at 100.' },
    display_percent: { summary: 'Returns the capped percentage for display.' },
    count_labels: { summary: 'Totals blue and gold labels.', reviewRequested: true },
  });
  return { source: 'sample.c · saved GNU nm export', ...result,
    checks: [
      { name: 'All three sample symbols present', passed: result.function_count === 3 },
      { name: 'Existing analyst review request retained', passed: result.forReview === 1 },
    ] };
}

// Read reports only. The CLI accepts no executable or debugger command.
if (require.main === module) {
  const notes = process.argv[2] ? JSON.parse(fs.readFileSync(process.argv[2], 'utf8')) : {};
  console.log(JSON.stringify(inventory(fs.readFileSync(0, 'utf8'), notes), null, 2));
}
module.exports = { inventory, sampleInventory };
