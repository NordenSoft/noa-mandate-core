#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
'use strict';

const fs = require('node:fs');
const { join } = require('node:path');
const { createHash } = require('node:crypto');
const { createBenchmark, MAX_FILE_BYTES, AnswerError } = require('./engine.js');
const dataset = require('./dataset.js');

function readBounded(path) {
  const descriptor = path === '-' ? 0 : fs.openSync(path, 'r');
  try {
    const bytes = Buffer.alloc(MAX_FILE_BYTES + 1);
    let used = 0;
    while (used < bytes.length) {
      const n = fs.readSync(descriptor, bytes, used, bytes.length - used, null);
      if (!n) break;
      used += n;
    }
    return bytes.subarray(0, used);
  } finally {
    if (path !== '-') fs.closeSync(descriptor);
  }
}

// Only these reviewed source files belong in the download. No participant input.
function standalone() {
  const source = file => fs.readFileSync(join(__dirname, file), 'utf8').replaceAll('\r\n', '\n');
  let page = source('index.html');
  const hashes = [];
  for (const name of ['dataset.js', 'engine.js', 'browser.js']) {
    const js = source(name);
    if (/<\/script\b/i.test(js)) throw new Error('Invalid script boundary');
    const tag = '<script src="' + name + '"></script>';
    if (page.split(tag).length !== 2) throw new Error('Missing script');
    page = page.replace(tag, () => '<script>' + js + '</script>');
    hashes.push("'sha256-" + createHash('sha256').update(js).digest('base64') + "'");
  }
  const legal = source('../../NOTICE') + '\n' + source('../../LICENSE');
  const escaped = legal.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
  return page.replace("script-src 'self'", 'script-src ' + hashes.join(' '))
    .replace('<!-- license-text -->', () => '<pre>' + escaped + '</pre>');
}

function main(args) {
  const [command, file] = args;
  const bench = createBenchmark(dataset);
  if (args.length === 1 && command === 'questions') return bench.questions();
  if (args.length === 1 && command === 'example') return bench.example();
  if (args.length === 1 && command === 'offline') return standalone();
  if (args.length === 2 && command === 'score') {
    return JSON.stringify(bench.score(readBounded(file))) + '\n';
  }
  throw new AnswerError('Usage: node benchmark.cjs questions | example | score FILE | score - | offline');
}

if (require.main === module) {
  try {
    process.stdout.write(main(process.argv.slice(2)));
  } catch (error) {
    console.error(error instanceof AnswerError ? error.message : 'Could not read the file or prepare this edition.');
    process.exitCode = 2;
  }
}

module.exports = { standalone };
