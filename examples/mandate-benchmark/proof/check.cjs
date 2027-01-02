// SPDX-License-Identifier: Apache-2.0
// Check only this edition's model. External checkers consume the same exported declarations.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const { spawnSync } = require('node:child_process');
const { join } = require('node:path');
const { tmpdir } = require('node:os');
const { compare } = require('./compare.cjs');

const tmp = fs.mkdtempSync(join(tmpdir(), 'decision-proof-'));
const env = { ...process.env, LEAN_PATH: tmp };
const read = file => fs.readFileSync(join(__dirname, file), 'utf8');
const source = read('DecisionRules.lean');
const revision = '6be762c4573d467cf3159beda61a8e74cc269a36';
const names = [...source.matchAll(/^theorem (\w+)/gm)].map(m => 'DecisionRules.' + m[1]);

function run(cmd, args, options = {}) {
  const r = spawnSync(cmd, args, { cwd: __dirname, env, encoding: 'utf8', timeout: 180000,
    maxBuffer: 64 * 1024 * 1024, ...options });
  if (r.error) throw r.error;
  if (r.status !== 0) throw new Error(cmd + ' failed\n' + (r.stderr + r.stdout).slice(-2000));
  return r.stdout;
}

function sourceFile(name, body) {
  const path = join(tmp, name);
  fs.writeFileSync(path, body, { flag: 'wx' });
  return path;
}

function checkTheoremSet(bytes) {
  const texts = new Map([[0, '']]);
  const exported = new Set();
  for (const line of bytes.trimEnd().split('\n')) {
    const row = JSON.parse(line);
    if (row.meta) assert.equal(row.meta.lean.githash, revision);
    if (row.str) {
      const prefix = texts.get(row.str.pre);
      if (prefix !== undefined) texts.set(row.in, (prefix ? prefix + '.' : '') + row.str.str);
    }
    if (row.thm) exported.add(texts.get(row.thm.name));
  }
  for (const name of names) assert.ok(exported.has(name), 'missing theorem ' + name);
}

function checkAssumptions(output) {
  const allowed = new Set(['propext', 'Quot.sound', 'Classical.choice']);
  const claims = [...output.matchAll(/'(DecisionRules\.\w+)' (?:does not depend on any axioms|depends on axioms: \[([^\]]*)\])/g)];
  assert.deepEqual(claims.map(m => m[1]), names);
  for (const claim of claims) {
    for (const axiom of (claim[2] ?? '').split(',').map(a => a.trim()).filter(Boolean)) {
      assert.ok(allowed.has(axiom), 'additional assumption in ' + claim[1]);
    }
  }
}

function negativeTest() {
  const guard = ' && !(org == requester)';
  assert.equal(source.split(guard).length, 2);
  const mutant = sourceFile('Changed.lean', source.replace(guard, ''));
  const r = spawnSync('lean', ['-j1', mutant], { cwd: __dirname, env, encoding: 'utf8', timeout: 120000 });
  if (r.error) throw r.error;
  assert.equal(r.status, 1, 'a faulty independence rule must fail');
  const output = r.stdout + r.stderr;
  assert.match(output, /unsolved goals/);
  assert.match(output, /result\.observed = Answer\.yes ∧ result\.independent = Answer\.unknown/);
  assert.match(output, /executableCases\.all/);
  console.log('The altered independence rule failed its proof and examples as expected.');
}

function verify() {
  assert.equal(read('lean-toolchain').trim(), 'leanprover/lean4:v4.37.1');
  assert.equal(run('lean', ['--githash']).trim(), revision);
  assert.equal(names.length, 50);
  assert.equal(new Set(names).size, names.length);
  assert.deepEqual(source.match(/^import .+$/gm), ['import Init']);
  assert.doesNotMatch(source, /\b(?:sorry|admit|axiom|native_decide|unsafe|extern)\b/);
  const local = ['-j1', '-DwarningAsError=true'];
  run('lean', [...local, '-o', join(tmp, 'DecisionRules.olean'), 'DecisionRules.lean']);
  const evaluate = (name, body) => run('lean', [...local, sourceFile(name, body)]);
  checkAssumptions(evaluate('Assumptions.lean',
    'import DecisionRules\n' + names.map(n => '#print axioms ' + n).join('\n') + '\n'));
  const witnesses = run('lean', [...local, '--run', 'DecisionRules.lean'])
    .trim().split(/\r?\n/).map(line => JSON.parse(line));
  assert.equal(witnesses.length, 42);
  assert.equal(new Set(witnesses.map(w => w.name)).size, 42);
  for (const w of witnesses) {
    assert.equal(typeof w.expected, 'boolean');
    assert.equal(w.actual, w.expected, w.name);
  }
  console.log('Lean checked ' + names.length + ' theorems and ' + witnesses.length + ' examples.');
  const bytes = run('leanexport', ['DecisionRules', '--', ...names]);
  assert.match(bytes.split('\n', 1)[0], /"meta"/);
  checkTheoremSet(bytes);
  const proof = sourceFile('proof.ndjson', bytes);
  const native = run('leanchecker', ['--verbose', '--from-export', proof]);
  assert.match(native, /Lean default kernel accepts the solution/);
  console.log(native.trim());
  const alternate = run('lean4lean', ['--import', proof]);
  assert.match(alternate, /checked [1-9]\d* declarations/);
  console.log('lean4lean ' + alternate.trim());
  const nano = run('nanoda_bin', ['nanoda.json'], { input: bytes });
  assert.match(nano, /Checked [1-9]\d* declarations with no errors/);
  console.log('NanoDa ' + nano.trim().split('\n').at(-1));
  compare(evaluate);
  negativeTest();
}

try {
  verify();
} finally {
  // The directory is created exclusively for this invocation.
  fs.rmSync(tmp, { recursive: true, force: true });
}
