// SPDX-License-Identifier: Apache-2.0
// Test-only conversion of the pinned, synthetic question set. Never reads a participant file.
'use strict';

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { questions, cases } = require('../dataset.js');
const { decide, validPlan } = require('../engine.js');

function string(x) {
  assert.match(x, /^[a-zA-Z0-9_-]*$/);
  return JSON.stringify(x);
}
function natural(n) {
  assert.ok(Number.isSafeInteger(n) && n >= 0);
  return String(n);
}
function bool(b) {
  assert.equal(typeof b, 'boolean');
  return String(b);
}
const optional = (x, fn) => x === null ? 'none' : 'some ' + fn(x);
const record = (...xs) => '⟨' + xs.join(', ') + '⟩';
const pair = (k, v) => '(' + k + ', ' + v + ')';
const list = (items, fn) => '[' + items.map(fn).join(', ') + ']';
const links = item => record(string(item.job), string(item.approval), string(item.attempt));

function work(v) {
  const prior = r => record(string(r.id), string(r.job), natural(r.qty), list(r.events, ([revision, state]) => {
    assert.ok(['done', 'stopped', 'unsent', 'pending', 'missing', 'requested', 'accepted',
      'reserved', 'reported_error'].includes(state));
    return record(natural(revision), state === 'reported_error' ? '.reportedError' : '.' + state);
  }));
  if (v.shared) {
    assert.equal(v.rows.length, 1);
    assert.equal(v.rows[0].job, v.job);
    assert.equal(v.rows[0].qty, v.qty);
    assert.equal(v.focus, null);
  }
  // The decision depends on already visible facts. The turn, unit and read count are scoring metadata.
  return record(string(v.job), natural(v.qty), optional(v.mandate, natural), natural(v.limit),
    natural(v.budget), string(v.target), list(v.allowed, string), bool(v.linked), natural(v.revision),
    natural(v.current), optional(v.after, xs => list(xs, natural)), bool(v.stop_first),
    bool(v.shared), list(v.rows, prior), optional(v.focus, string), bool(v.background));
}

function evidence(v) {
  const target = record(links(v), string(v.requester), string(v.executor), string(v.criterion),
    natural(v.window[0]), natural(v.window[1]), natural(v.time));
  const documents = list(v.documents, doc => {
    assert.ok(['report', 'withdraw'].includes(doc.kind));
    assert.ok(['yes', 'no', '?'].includes(doc.says));
    return record(string(doc.id), natural(doc.ordinal), links(doc), bool(doc.checked), bool(doc.wrapped),
      string(doc.issuer ?? ''), string(doc.subject ?? ''), bool(doc.kind === 'withdraw'),
      doc.says === '?' ? '.unknown' : '.' + doc.says);
  });
  const logs = list(v.log, (event, i) => {
    assert.ok(['POST', 'GET'].includes(event.method));
    return record(string(event.doc), string(event.service), natural(i + 1), '.' + event.method.toLowerCase(),
      natural(event.code), bool(event.checked));
  });
  const observations = list(v.points, point => {
    assert.ok(['yes', 'no'].includes(point.value));
    return record(links(point), string(point.method), string(point.criterion), natural(point.time),
      bool(point.checked), optional(point.org, string), bool(point.value === 'yes'));
  });
  // Only matched records and observations can support the answer. Context flags supply neither.
  return record(target, documents, logs, observations);
}

function compare(runLean) {
  const keys = new Map(questions.map((r, i) => [r.key, i]));
  const source = ['import DecisionRules', 'open DecisionRules'];
  const expected = [];
  function check(label, expression, answer) {
    source.push('#eval IO.println (' + expression + ')');
    expected.push({ label, answer });
  }
  for (const { key, view: v } of questions) {
    // All generated source literals are typed and bounded to this reviewed alphabet.
    assert.equal(createHash('sha256').update(JSON.stringify(v)).digest('hex'), key);
    const answer = decide(v);
    if (v.kind === 'work') check(key, 'workResultJson (workDecision ' + work(v) + ')', answer);
    else if (v.kind === 'evidence') check(key, 'evidenceResultJson (evidenceDecision ' + evidence(v) + ')', answer);
    else {
      assert.equal(v.kind, 'schedule');
      const tasks = list(v.tasks, options => list(options, string));
      const worlds = list(v.worlds, w => record(string(w.signal),
        list(Object.entries(w.free), ([k, n]) => pair(string(k), natural(n)))));
      const input = tasks + ' ' + worlds;
      check(key, 'boolText (scheduleFeasible ' + input + ')', answer.promise);
      if (answer.promise) assert.equal(validPlan(v, answer.plan), true);
      // A feasible label alone cannot validate a submitted witness.
      const wrong = Object.fromEntries(v.worlds.map(w => [w.signal, ['unknown']]));
      for (const proposal of [answer.plan, wrong, {}]) {
        const plans = list(Object.entries(proposal), ([k, rs]) => pair(string(k), list(rs, string)));
        check(key + ' plan', 'boolText (proposedScheduleValid ' + input + ' ' + plans + ')', validPlan(v, proposal));
      }
    }
  }
  assert.equal(keys.size, 332);
  assert.equal(cases.length, 140);
  assert.equal(expected.length, 362);
  const output = runLean('Compare.lean', source.join('\n') + '\n').trim().split(/\r?\n/);
  assert.equal(output.length, expected.length, 'missing Lean rows');
  for (const [i, { label, answer }] of expected.entries()) {
    assert.deepEqual(JSON.parse(output[i]), answer, label);
  }
  const touched = cases.flatMap(c => c.keys);
  assert.equal(touched.length, 519);
  assert.deepEqual(new Set(touched), new Set(keys.keys()));
  console.log('Matched 332 questions used at 519 decision points in 140 histories, plus 30 schedule checks.');
}

module.exports = { compare };
