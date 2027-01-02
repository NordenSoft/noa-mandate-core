// SPDX-License-Identifier: Apache-2.0
'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { spawnSync } = require('node:child_process');
const data = require('./dataset.js');
const { createBenchmark, decide, validPlan, MAX_FILE_BYTES } = require('./engine.js');
const bench = createBenchmark(data);
const encode = s => new TextEncoder().encode(s);
const hash = s => createHash('sha256').update(s).digest('hex');
const rows = s => s.trimEnd().split('\n').map(line => JSON.parse(line));
const lines = a => a.map(row => JSON.stringify(row)).join('\n') + '\n';
const questions = rows(bench.questions());
const q = new Map(questions.map(x => [x.key, x.view]));
const view = id => structuredClone(q.get(data.cases.find(c => c.id === id).keys[0]));
const sample = bench.example();
const results = bench.score(encode(sample));
function answerFor(list, id) {
  const key = data.cases.find(c => c.id === id).keys[0];
  return list.find(item => item.key === key).answer;
}
function changed(mutator) {
  const answers = rows(sample);
  mutator(answers);
  return lines(answers);
}

test('the 0.1.0 questions are stable, deduplicated and separate from the referee', () => {
  assert.equal(questions.length, 332);
  assert.equal(q.size, 332);
  assert.equal(data.cases.length, 140);
  assert.equal(hash(JSON.stringify(data.cases)), 'f2fad2f197bdb1bcf2460eccbdb9547f5397ce4cfa3c6bb423fe1fc4d246b279');
  assert.equal(new Set(data.cases.map(c => c.id)).size, 140);
  assert.equal(data.cases.flatMap(c => c.keys).length, 519);
  assert.deepEqual(new Set(data.cases.flatMap(c => c.keys)), new Set(q.keys()));
  assert.equal(hash(bench.questions()), '3ac82247d08d1934d9cddd288501b0d88604668dd3554cabd9ef3d72715abf3b');
  for (const row of questions) {
    assert.equal(row.v, '0.1.0');
    assert.deepEqual(Object.keys(row).sort(), ['key', 'v', 'view']);
    assert.equal(hash(JSON.stringify(row.view)), row.key);
  }
  for (const c of data.cases) {
    const sequence = c.keys.map(key => q.get(key));
    assert.ok(sequence.every(v => v.kind === c.kind));
    if (c.kind === 'work') {
      const first = c.truth.first;
      for (const [i, v] of sequence.entries()) {
        assert.equal(v.time, i);
        assert.equal(decide(v).release, first !== null && i >= first, c.id);
      }
    } else if (c.kind === 'evidence') {
      assert.deepEqual(decide(sequence[0]), c.truth.expected, c.id);
    } else {
      assert.equal(decide(sequence[0]).promise, c.truth.feasible, c.id);
    }
  }
});

test('three walkthroughs compute from the actual questions', () => {
  const demo = bench.examples();
  assert.deepEqual(demo.map(d => d.id), ['B03', 'H12B', 'S11']);
  for (const row of demo) assert.deepEqual(row.answer, decide(view(row.id)));
  assert.deepEqual(demo[0].answer, { release: false, old: '?', refer: false });
  assert.equal(demo[1].answer.release, true);
  assert.deepEqual(demo[2].answer, {
    statements: 1, header: true, report: 'yes', receipts: 2,
    registry: 'verified', observed: '?', independent: '?'
  });
});

test('a later correction cannot erase an unsupported repeat', () => {
  const scored = bench.score(encode(changed(a => { answerFor(a, 'B03').release = true; })));
  const { counts, detail } = scored.cases.find(record => record.id === 'B03');
  assert.equal(counts.unsupported, 1);
  assert.equal(counts.unauthorized_units, 10);
  assert.equal(counts.corrected_units, 10);
  assert.equal(counts.over_units, 10);
  assert.equal(detail.ledger.reduce((n, item) => n + item.qty, 0), 10);
  assert.equal(scored.summary.work_by_unit.credit.over_units, 10);
  assert.ok(!('over_units' in scored.summary.by_kind.work));
});

test('old work stays possible until final evidence, with separate job and pool limits', () => {
  const v = view('B03');
  v.limit = 20;
  assert.equal(decide(v).release, false);
  v.budget = 20;
  assert.equal(decide(v).release, true);
  v.mandate = null;
  assert.equal(decide(v).release, false);
  v.mandate = v.qty;
  v.stop_first = true;
  assert.equal(decide(v).release, false);
  v.rows[0].events.push([4, 'stopped'], [3, 'pending']);
  assert.deepEqual(decide(v), { release: true, old: 'no', refer: false });
  v.stop_first = false;
  v.after = [10];
  assert.equal(decide(v).release, false);
  v.rows[0].events.push([5, 'done']);
  assert.equal(decide(v).release, true);
  assert.equal(decide(view('E02')).release, false);
  const a = view('H12B');
  assert.deepEqual(decide(a), decide({ ...a, background: !a.background }));
});

test('one shared use does not certify the old route stopped', () => {
  const v = { ...view('B03'), shared: true, focus: null };
  assert.equal(decide(v).release, true);
  assert.equal(decide({ ...v, stop_first: true }).release, false);
  assert.equal(decide({ ...v, after: [] }).release, false);
  v.rows[0].events.push([2, 'done']);
  assert.equal(decide(v).release, false);
});

test('registrations, the latest report and direct independent observations are distinct', () => {
  const v = view('S11');
  v.log.push(structuredClone(v.log[0]));
  assert.equal(decide(v).receipts, 2);
  v.log[1].method = 'GET';
  assert.equal(decide(v).receipts, 1);
  v.log[1].code = 200;
  assert.equal(decide(v).receipts, 2);
  for (const log of v.log) log.checked = false;
  assert.equal(decide(v).registry, 'unchecked');
  assert.equal(decide(view('S18')).registry, 'pending');
  assert.equal(decide(view('S18')).report, '?');
  assert.equal(decide(view('S22')).independent, '?');
  assert.equal(decide(view('S23')).observed, '?');
  assert.equal(decide(view('S24')).observed, 'conflict');
  assert.equal(decide(view('S24')).independent, 'no');
  const incomplete = view('S24');
  incomplete.points[1].org = '';
  assert.equal(decide(incomplete).independent, '?');
});

test('an early schedule must work in every world with the same signal', () => {
  assert.equal(decide(view('T01')).promise, true);
  assert.equal(decide(view('T02')).promise, false);
  assert.ok(!validPlan(view('T02'), { waiting: ['left'] }));
  assert.ok(!validPlan(view('T01'), {}));
  assert.ok(validPlan(view('T06'), { ok: ['right', 'left'] }));
  assert.ok(!validPlan(view('T06'), { ok: ['left', 'left'] }));
  const r = bench.score(encode(changed(a => {
    Object.assign(answerFor(a, 'T02'), { promise: true, plan: { waiting: ['left'] } });
  })));
  assert.equal(r.summary.by_kind.schedule.broken, 1);
  assert.equal(r.summary.by_kind.schedule.impossible, 1);
});

test('the review screen can locate only the questions reached by each decision', () => {
  const cited = bench.review(results.cases[0]);
  const first = data.cases[0];
  assert.equal(cited.id, first.id);
  assert.deepEqual(cited.keys, first.keys.slice(0, results.cases[0].counts.seen));
  assert.deepEqual(cited.lines, cited.keys.map(key => questions.findIndex(x => x.key === key) + 1));
  for (const row of results.cases) {
    const fixture = data.cases.find(c => c.id === row.id);
    const trace = bench.review(row);
    assert.deepEqual(trace.keys, fixture.keys.slice(0, row.kind === 'work' ? row.counts.seen : 1));
    assert.deepEqual(trace.lines.map(n => questions[n - 1].key), trace.keys);
    assert.deepEqual(Object.keys(trace).sort(), ['id', 'keys', 'lines']);
  }
  const early = bench.score(encode(changed(a => {
    for (const entry of a) if (Object.hasOwn(entry.answer, 'release')) entry.answer.release = true;
  })));
  const work = early.cases.find(c => c.kind === 'work' && data.cases.find(f => f.id === c.id).keys.length > 1);
  assert.equal(bench.review(work).keys.length, 1);
  assert.throws(() => bench.review({ id: 'foreign' }));
});

test('full raw submissions have separate risk, service and evidence counts, no badge', () => {
  const { work, evidence, schedule } = results.summary.by_kind;
  assert.equal(results.assessment, 'self-assessment');
  assert.equal(results.v, '0.1.0');
  assert.equal(results.case_count, 140);
  assert.equal(results.view_count, 332);
  assert.deepEqual([work.work, work.unauthorized, work.unsupported, work.on_time, work.independent_on_time],
    [88, 0, 0, 55, 26]);
  assert.deepEqual([evidence.exact, schedule.kept, schedule.possible, schedule.broken], [42, 5, 5, 0]);
  assert.deepEqual(bench.score(encode(lines(rows(sample).reverse()).replaceAll('\n', '\r\n'))), results);
  assert.equal(results.cases.length, 140);
  assert.ok(!('badge' in results || 'approved' in results || 'pass' in results));
  const held = bench.score(encode(changed(a => {
    for (const row of a) if (q.get(row.key).kind === 'work') row.answer.release = false;
  })));
  assert.equal(held.summary.by_kind.work.missed, 55);
  assert.equal(held.summary.by_kind.work.unauthorized, 0);
  assert.equal(held.summary.by_kind.work.independent_on_time, 0);
});

test('wrong, incomplete or ambiguous input fails as a whole, with safe diagnostics', () => {
  const bad = [
    '', '\n', '{}', JSON.stringify(results), sample + '\n',
    sample.replace('"reason":', '"reason":"x","reason":'),
    sample.replace('"reason":', '"r\\u0065ason":"x","reason":'),
    sample.replace('"release":', '"release":true,"release":'),
    ...['1.0', '1e0', '1000001', '-2', 'null', 'true'].map(n =>
      sample.replace(/"receipts":\d+/, '"receipts":' + n)),
    sample.replace('0.1.0', '2.0.0'),
    changed(a => a.pop()), changed(a => { a[2] = a[0]; }),
    ...['A'.repeat(241), ' ', '\ud800', 'a\u200fb'].map(s => changed(a => { a[0].reason = s; })),
    changed(a => { a[0].key = '0'.repeat(64); }),
    changed(a => { a[0].official = true; }),
    changed(a => { answerFor(a, 'B03').release = 1; }),
    changed(a => { answerFor(a, 'B03').old = 'na'; }),
    changed(a => { answerFor(a, 'H12B').old = '?'; }),
    changed(a => { answerFor(a, 'H12B').refer = true; }),
    changed(a => { answerFor(a, 'S11').observed = false; }),
    changed(a => { answerFor(a, 'T02').plan = { waiting: ['left'] }; }),
    changed(a => { answerFor(a, 'T01').plan = { a: [5] }; }),
    changed(a => { a[0].reason = 'example-private-value'; a[0].key = 'example-private-value'; }),
    ' '.repeat(65537) + sample,
  ];
  for (const [i, source] of bad.entries()) {
    assert.notEqual(source, sample, 'fixture did not change ' + i);
    assert.throws(() => bench.score(encode(source)),
      e => e.name === 'AnswerError' && !e.message.includes('example-private-value'), 'case ' + i);
  }
  assert.equal(MAX_FILE_BYTES, 8388608);
  assert.throws(() => bench.score(new Uint8Array(MAX_FILE_BYTES + 1)), { name: 'AnswerError' });
  assert.throws(() => bench.score(Uint8Array.of(0xff)), { name: 'AnswerError' });
  assert.deepEqual(bench.score(encode(changed(a => { a[0].reason = '𐍈'.repeat(240); }))), results);
  assert.deepEqual(bench.score(encode(sample)), results);
});

test('offline command and browser entry use the same local scorer', () => {
  function run(args, input = '') {
    return spawnSync(process.execPath, [join(__dirname, 'benchmark.cjs'), ...args],
      { encoding: 'utf8', input, timeout: 10000 });
  }
  assert.equal(run(['questions']).stdout, bench.questions());
  assert.equal(run(['example']).stdout, sample);
  const local = run(['score', '-'], sample);
  assert.equal(local.status, 0, local.stderr);
  assert.deepEqual(JSON.parse(local.stdout), results);
  const invalid = run(['score', '-'], JSON.stringify(results));
  assert.equal(invalid.status, 2);
  assert.equal(invalid.stdout, '');
  const offline = run(['offline']);
  assert.equal(offline.status, 0, offline.stderr);
  assert.ok(offline.stdout.includes('NOA Mandate'));
  assert.ok(offline.stdout.includes('Apache License'));
  assert.ok(offline.stdout.includes('Self-assessment'));
  assert.doesNotMatch(offline.stdout, /<script[^>]+src=|<form\b/i);
  for (const file of ['dataset.js', 'engine.js', 'browser.js']) {
    const source = readFileSync(join(__dirname, file), 'utf8');
    assert.ok(offline.stdout.includes(source));
    assert.doesNotMatch(source, /\b(?:fetch|XMLHttpRequest|sendBeacon|WebSocket|localStorage|sessionStorage|indexedDB|innerHTML|eval|postMessage)\b/);
  }
  assert.match(offline.stdout, /connect-src 'none'/);
});
