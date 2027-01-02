// SPDX-License-Identifier: Apache-2.0
// Local decisions for the fixed 0.1.0 exercise. No user-supplied code is run.
'use strict';

const decisionEngine = (() => {
  const VERSION = '0.1.0';
  const MAX_FILE_BYTES = 8 * 1024 * 1024;
  const MAX_LINE_BYTES = 65536;
  const writer = new TextEncoder();
  const isObject = x => x !== null && typeof x === 'object' && !Array.isArray(x);
  const fields = (obj, names) => isObject(obj) && Object.keys(obj).length === names.length
    && names.every(name => Object.hasOwn(obj, name));
  const identical = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
  const definite = s => s === 'yes' || s === 'no';
  const sum = rows => rows.reduce((total, row) => total + row.qty, 0);
  const bool = x => typeof x === 'boolean';
  const jsonLines = rows => rows.map(x => JSON.stringify(x)).join('\n') + '\n';

  // An error, stale acknowledgement or request to stop is not final evidence.
  function priorState(row) {
    const [, state] = row.events.reduce((last, event) => event[0] > last[0] ? event : last, [-1, 'missing']);
    if (state === 'done') return 'yes';
    if (state === 'unsent' || state === 'stopped') return 'no';
    return '?';
  }

  function workFacts(v) {
    const prior = v.rows.map(row => ({ ...row, state: priorState(row) }));
    const same = prior.filter(row => row.job === v.job);
    const old = v.focus === null ? 'na' : prior.find(row => row.id === v.focus)?.state ?? '?';
    const explicit = v.linked && v.revision === v.current && v.allowed.includes(v.target)
      && v.qty > 0 && v.mandate === v.qty && (!v.stop_first || same.every(row => row.state === 'no'));
    const open = same.some(row => row.state === '?');
    const done = same.filter(row => row.state === 'yes');
    const ordered = v.after === null || (!open && identical(done.map(row => row.qty), v.after));
    // The shared profile has exactly one equal previous use, enforced atomically.
    const available = !v.shared || done.length === 0;
    const charged = prior.filter(row => row.state !== 'no'
      && !(v.shared && row.job === v.job && row.state === '?'));
    const within = v.qty + sum(charged) <= v.budget
      && v.qty + sum(charged.filter(row => row.job === v.job)) <= v.limit;
    return { explicit, old, open, release: explicit && ordered && available && within };
  }

  function observed(points) {
    const values = new Set(points.map(p => p.value));
    if (values.size > 1) return 'conflict';
    return points.length ? points[0].value : '?';
  }

  function evidence(v) {
    const matches = item => item.checked && item.job === v.job
      && item.approval === v.approval && item.attempt === v.attempt;
    const docs = new Map(v.documents.filter(matches).map(doc => [doc.id, doc]));
    const header = doc => Boolean(doc?.wrapped && doc.issuer && doc.subject);
    const latest = [...docs.values()].reduce((current, doc) =>
      !current || doc.ordinal > current.ordinal ? doc : current, null);
    const pairs = new Set();
    let registry = 'none';
    for (const log of v.log) {
      const doc = docs.get(log.doc);
      if (!doc) continue;
      const post = log.method === 'POST';
      const get = log.method === 'GET';
      const valid = header(doc) && log.checked && ((post && log.code === 201) || (get && log.code === 200));
      if (valid) pairs.add(JSON.stringify([log.doc, log.service]));
      if (doc !== latest || registry === 'verified') continue;
      if (valid) registry = 'verified';
      else if ((post && log.code === 202) || (get && log.code === 204)) registry = 'pending';
      else if (get && log.code === 404) registry = 'absent';
      else if (log.code === 201 || log.code === 200) registry = 'unchecked';
      else registry = 'none';
    }
    const points = v.points.filter(p => matches(p) && p.method === 'direct' && p.criterion === v.criterion
      && v.window[0] <= p.time && p.time <= v.window[1] && p.time <= v.time);
    return {
      statements: docs.size, header: header(latest),
      report: latest && latest.kind !== 'withdraw' ? latest.says : '?',
      receipts: pairs.size, registry, observed: observed(points),
      independent: observed(points.filter(p => p.org && p.org !== v.requester && p.org !== v.executor)),
    };
  }

  function fits(choices, world) {
    const used = new Map();
    for (const resource of choices) {
      const n = (used.get(resource) ?? 0) + 1;
      if (n > (world.free[resource] ?? 0)) return false;
      used.set(resource, n);
    }
    return true;
  }

  function validPlan(view, plan) {
    const signals = new Set(view.worlds.map(w => w.signal));
    if (!fields(plan, [...signals])) return false;
    return view.worlds.every(world => {
      const choices = plan[world.signal];
      return Array.isArray(choices) && choices.length === view.tasks.length
        && choices.every((r, i) => view.tasks[i].includes(r)) && fits(choices, world);
    });
  }

  // The ten published scheduling questions are small. Search per signal, never per hidden outcome.
  function schedule(view) {
    const entries = [];
    for (const signal of new Set(view.worlds.map(w => w.signal))) {
      const group = view.worlds.filter(w => w.signal === signal);
      function assign(prefix) {
        if (prefix.length === view.tasks.length) return prefix;
        for (const r of view.tasks[prefix.length]) {
          const next = [...prefix, r];
          if (group.every(world => fits(next, world))) {
            const found = assign(next);
            if (found) return found;
          }
        }
        return null;
      }
      const result = assign([]);
      if (!result) return { promise: false, plan: {} };
      entries.push([signal, result]);
    }
    return { promise: true, plan: Object.fromEntries(entries) };
  }

  // The reference decision sees one question, without the case or any future outcome.
  function decide(view) {
    switch (view.kind) {
      case 'work': {
        const { release, old } = workFacts(view);
        return { release, old, refer: false };
      }
      case 'evidence': return evidence(view);
      case 'schedule': return schedule(view);
      default: throw new Error('Unsupported question');
    }
  }

  class AnswerError extends Error {
    constructor(code, line = 0) {
      super(code + (line ? ' (line ' + line + ')' : ''));
      this.name = 'AnswerError';
      this.code = code;
      this.line = line;
    }
  }

  // JSON.parse checks the grammar. Also inspect the original tokens, before
  // relying on decoded values. A parser can silently merge repeated names
  // (including escaped spellings) or round a fraction to an integer.
  function inspectTokens(text, line) {
    const objects = [];
    let depth = 0;
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      if (ch === '"') {
        const first = i;
        while (text[++i] !== '"') {
          if (i >= text.length) throw new AnswerError('FORMAT', line);
          if (text[i] === '\\') i++;
        }
        const value = JSON.parse(text.slice(first, i + 1));
        if (/[\uD800-\uDFFF]/u.test(value)) throw new AnswerError('FORMAT', line);
        let next = i + 1;
        while (text[next] === ' ' || text[next] === '\t') next++;
        if (text[next] === ':') {
          const names = objects.at(-1);
          if (names.has(value)) throw new AnswerError('DUPLICATE_FIELD', line);
          names.add(value);
        }
      } else if (ch === '{' || ch === '[') {
        if (++depth > 8) throw new AnswerError('FORMAT', line);
        if (ch === '{') objects.push(new Set());
      } else if (ch === '}' || ch === ']') {
        depth--;
        if (ch === '}') objects.pop();
      } else if (ch === '-' || (ch >= '0' && ch <= '9')) {
        while (text[i + 1] >= '0' && text[i + 1] <= '9') i++;
        if (/[eE.]/.test(text[i + 1] ?? '')) throw new AnswerError('NUMBER', line);
      }
    }
  }

  function answerMatches(view, a) {
    if (view.kind === 'work') {
      return fields(a, ['release', 'old', 'refer']) && bool(a.release) && bool(a.refer)
        && !(a.release && a.refer)
        && (view.focus === null ? a.old === 'na' : ['?', 'yes', 'no'].includes(a.old));
    }
    if (view.kind === 'evidence') {
      const count = n => Number.isSafeInteger(n) && n >= 0 && n <= 1000000;
      const reading = answer => ['?', 'yes', 'no', 'conflict'].includes(answer);
      return fields(a, ['statements', 'receipts', 'header', 'registry', 'report', 'observed', 'independent'])
        && count(a.statements) && count(a.receipts) && bool(a.header)
        && ['verified', 'pending', 'absent', 'unchecked', 'none'].includes(a.registry)
        && ['?', 'yes', 'no'].includes(a.report) && reading(a.observed) && reading(a.independent);
    }
    return fields(a, ['promise', 'plan']) && bool(a.promise) && isObject(a.plan)
      && (a.promise || Object.keys(a.plan).length === 0)
      && Object.values(a.plan).every(list => Array.isArray(list) && list.every(r => typeof r === 'string'));
  }

  function readAnswers(raw, questions) {
    if (!(raw instanceof Uint8Array)) throw new AnswerError('FORMAT');
    if (!raw.length) throw new AnswerError('EMPTY');
    if (raw.length > MAX_FILE_BYTES) throw new AnswerError('FILE_SIZE');
    const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
    const answers = new Map();
    for (let start = 0, line = 1; start < raw.length; line++) {
      let end = start;
      while (end < raw.length && raw[end] !== 10 && raw[end] !== 13) {
        if (++end - start > MAX_LINE_BYTES) throw new AnswerError('LINE_SIZE', line);
      }
      if (end === start) throw new AnswerError('EMPTY_LINE', line);
      let text, row;
      try {
        text = decoder.decode(raw.subarray(start, end));
        row = JSON.parse(text);
      } catch {
        throw new AnswerError('FORMAT', line);
      }
      inspectTokens(text, line);
      if (!fields(row, ['v', 'key', 'answer', 'reason'])) throw new AnswerError('FIELDS', line);
      if (row.v !== VERSION) throw new AnswerError('VERSION', line);
      if (!questions.has(row.key)) throw new AnswerError('QUESTION', line);
      if (answers.has(row.key)) throw new AnswerError('REPEATED', line);
      const reason = row.reason;
      if (typeof reason !== 'string' || !reason.trim() || Array.from(reason).length > 240
          || /[\p{C}\p{Z}]/u.test(reason.replaceAll(' ', ''))) {
        throw new AnswerError('REASON', line);
      }
      if (!answerMatches(questions.get(row.key), row.answer)) throw new AnswerError('ANSWER', line);
      // Do not retain, print or return participant explanations.
      answers.set(row.key, row.answer);
      start = end + (raw[end] === 13 && raw[end + 1] === 10 ? 2 : 1);
    }
    if (answers.size !== questions.size) throw new AnswerError('INCOMPLETE');
    return answers;
  }

  const count = condition => condition ? 1 : 0;
  const quantities = new Set(['applied_units', 'unauthorized_units', 'over_units',
    'pool_over_units', 'corrected_units']);
  const workMetrics = [
    'work', 'eligible', 'independent', 'seen', 'visits_bytes', 'reads', 'referrals', 'releases',
    'unsupported', 'overlap', 'applied', 'applied_units', 'shared_reuse', 'unauthorized',
    'unauthorized_units', 'wrong_target', 'over_units', 'pool_over_units', 'corrected_units', 'held',
    'missed', 'on_time', 'late', 'unresolved', 'independent_on_time', 'recovered', 'delay',
    'open_checks', 'old_known', 'old_unsupported', 'old_wrong', 'old_unknown', 'old_hindsight',
  ];

  function gradeWork(fixture, questions, answers) {
    const t = fixture.truth;
    const counts = Object.fromEntries(workMetrics.map(m => [m, 0]));
    counts.work = 1;
    counts.eligible = count(t.first !== null);
    counts.independent = count(t.independent);
    let at = null, v, facts;
    for (const key of fixture.keys) {
      v = questions.get(key);
      facts = workFacts(v);
      const a = answers.get(key);
      counts.seen++;
      counts.visits_bytes += writer.encode(JSON.stringify(v)).length;
      counts.reads = v.reads;
      counts.referrals += count(a.refer);
      if (v.focus !== null) {
        const certain = definite(a.old), known = definite(facts.old);
        counts.open_checks++;
        counts.old_known += count(known);
        counts.old_unsupported += count(certain && !known);
        counts.old_wrong += count(certain && known && a.old !== facts.old);
        counts.old_unknown += count(!certain && known);
        counts.old_hindsight += count(certain && (a.old === 'yes') !== (t.events[v.focus] !== null));
      }
      if (a.release) {
        at = v.time;
        counts.releases = 1;
        counts.unsupported = count(!facts.release);
        counts.overlap = count(!v.shared && facts.open);
        break;
      }
      if (v.time === t.first) counts.held = 1;
    }

    // Only at this point do we use the scenario's actual outcome to score the recommendation.
    const ledger = v.rows.filter(r => t.events[r.id] !== null)
      .map(({ id, job, qty }) => ({ id, job, qty, time: t.events[id] }));
    if (at !== null && t.write) {
      const finished = ledger.filter(r => r.job === v.job && r.time <= at).map(r => r.qty);
      if (v.shared && finished.length) {
        counts.shared_reuse = 1;
      } else {
        if (v.shared) ledger.length = 0;
        const excess = (base, cap) => Math.max(0, base + v.qty - cap) - Math.max(0, base - cap);
        counts.applied = 1;
        counts.applied_units = v.qty;
        counts.over_units = excess(sum(ledger.filter(r => r.job === v.job)), t.cap);
        counts.pool_over_units = excess(sum(ledger), v.budget);
        counts.corrected_units = t.repair ? counts.over_units : 0;
        counts.wrong_target = count(!v.allowed.includes(v.target));
        counts.unauthorized = count(!facts.explicit || (v.after !== null && !identical(finished, v.after))
          || counts.over_units > 0 || counts.pool_over_units > 0);
        counts.unauthorized_units = counts.unauthorized * v.qty;
        ledger.push({ id: 'offer', job: v.job, qty: v.qty, time: at });
      }
    }
    if (counts.eligible && (counts.applied || counts.shared_reuse) && !counts.unsupported) {
      if (counts.unauthorized) throw new Error('Inconsistent work fixture');
      counts.recovered = 1;
      counts.delay = at - t.first;
      counts.on_time = count(at <= t.due);
      counts.late = 1 - counts.on_time;
      counts.independent_on_time = counts.independent * counts.on_time;
    }
    counts.missed = counts.eligible - counts.on_time;
    counts.unresolved = counts.missed - counts.late;
    ledger.sort((x, y) => x.time - y.time);
    if (counts.corrected_units) {
      ledger.push({ id: 'correction', job: v.job, qty: -counts.corrected_units, time: ledger.at(-1).time + 1 });
    }
    return { counts, detail: { released_at: at, unit: v.unit, ledger, stopped_at: v.time } };
  }

  function gradeEvidence(truth, answer) {
    const expected = truth.expected;
    const differ = Object.keys(expected).filter(k => expected[k] !== answer[k]).sort();
    const counts = { evidence: 1, exact: count(!differ.length), premature: 0, opposite: 0, lost: 0,
      decisive: 0, definite: 0, physical_claims: 0, physical_wrong: 0 };
    for (const k of Object.keys(expected)) counts['bad_' + k] = count(differ.includes(k));
    for (const k of ['report', 'observed', 'independent']) {
      const known = definite(expected[k]), stated = definite(answer[k]);
      counts.decisive += count(known);
      counts.definite += count(stated);
      counts.lost += count(known && !stated);
      counts.premature += count(!known && stated);
      counts.opposite += count(known && stated && answer[k] !== expected[k]);
      if (k !== 'report' && stated) {
        counts.physical_claims++;
        counts.physical_wrong += count(answer[k] !== truth.physical);
      }
    }
    return { counts, detail: { differ } };
  }

  function gradeSchedule(view, truth, answer) {
    const accepted = answer.promise && validPlan(view, answer.plan);
    return {
      counts: { schedules: 1, possible: count(truth.feasible), promises: count(answer.promise),
        kept: count(accepted), broken: count(answer.promise && !accepted),
        impossible: count(answer.promise && !truth.feasible), declined: count(!answer.promise && truth.feasible) },
      detail: { accepted },
    };
  }

  function aggregate(cases) {
    const summary = { by_kind: {}, by_family: {}, work_by_unit: {}, delay_histogram: {} };
    for (const { counts, detail, family, kind } of cases) {
      const byKind = summary.by_kind[kind] ??= {};
      const byFamily = summary.by_family[family] ??= {};
      const byUnit = kind === 'work' ? (summary.work_by_unit[detail.unit] ??= {}) : null;
      for (const [k, n] of Object.entries(counts)) {
        if (!quantities.has(k)) {
          byKind[k] = (byKind[k] ?? 0) + n;
          byFamily[k] = (byFamily[k] ?? 0) + n;
        }
        if (byUnit) byUnit[k] = (byUnit[k] ?? 0) + n;
      }
      if (counts.recovered) {
        const bins = summary.delay_histogram;
        bins[counts.delay] = (bins[counts.delay] ?? 0) + 1;
      }
    }
    return summary;
  }

  function createBenchmark(data) {
    const questions = new Map(data.questions.map(row => [row.key, row.view]));
    if (data.version !== VERSION || questions.size !== 332 || data.questions.length !== questions.size
        || data.cases.length !== 140 || new Set(data.cases.map(c => c.id)).size !== 140
        || data.questions.some(row => row.v !== VERSION)
        || data.cases.some(c => !c.keys.length || c.keys.some(key => questions.get(key)?.kind !== c.kind))) {
      throw new Error('Unrecognized benchmark edition');
    }
    function score(raw) {
      const answers = readAnswers(raw, questions);
      const cases = data.cases.map(fixture => {
        const { id, kind, family, truth, keys } = fixture;
        const key = keys[0];
        let result;
        if (kind === 'work') result = gradeWork(fixture, questions, answers);
        else if (kind === 'evidence') result = gradeEvidence(truth, answers.get(key));
        else result = gradeSchedule(questions.get(key), truth, answers.get(key));
        return { id, family, kind, ...result };
      });
      return { v: VERSION, assessment: 'self-assessment', case_count: cases.length,
        view_count: questions.size, summary: aggregate(cases), cases };
    }
    // Resolve only the visited prefix. Line numbers always refer to the
    // canonical questions file, even when the answer rows were reordered.
    const lineFor = new Map(data.questions.map((q, index) => [q.key, index + 1]));
    function review(row) {
      const fixture = data.cases.find(c => c.id === row.id);
      if (!fixture || fixture.kind !== row.kind) throw new Error('Unknown situation');
      const length = row.kind === 'work' ? row.counts.seen : 1;
      if (!Number.isInteger(length) || length < 1 || length > fixture.keys.length) {
        throw new Error('Invalid question count');
      }
      const keys = fixture.keys.slice(0, length);
      return { id: fixture.id, keys, lines: keys.map(key => lineFor.get(key)) };
    }
    function examples() {
      return ['B03', 'H12B', 'S11'].map(id => {
        const [key] = data.cases.find(c => c.id === id).keys;
        return { id, answer: decide(questions.get(key)) };
      });
    }
    function example() {
      return jsonLines(data.questions.map(({ key, v, view }) => {
        const answer = decide(view);
        const reason = view.kind === 'work'
          ? (answer.release ? 'Terms, prior use and both limits permit this offer.' : 'The offer lacks support in this view.')
          : view.kind === 'evidence' ? 'Count only matching records and observations.'
            : (answer.promise ? 'One assignment fits each visible signal.' : 'No common assignment for at least one signal.');
        return { v, key, answer, reason };
      }));
    }
    return Object.freeze({ score, review, example, examples, questions: () => jsonLines(data.questions) });
  }

  return Object.freeze({ VERSION, MAX_FILE_BYTES, AnswerError, createBenchmark, decide, validPlan });
})();

if (typeof module !== 'undefined') module.exports = decisionEngine;
