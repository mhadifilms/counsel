import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { diff } from '../src/counsel.mjs';
import { appendAuditRecord, getAuditLogPath, getRecordPath, mutateSessionLedger, readAuditRecords, readSessionLedger, saveGlobalGuardConfig } from '../src/guard-config.mjs';
import { hasCounselStateTamper, summarizeGuardStats } from '../src/guard.mjs';
import { evaluateHookEvent } from '../src/hook.mjs';
import { callLive, JevError, outageNotice } from '../src/jev.mjs';
import { collectMisses, knownMisses } from '../src/misses.mjs';
import { recordAnswer } from '../src/next-step.mjs';
import { liveFlags, openFindings, recordOutcome, whereIs } from '../src/record.mjs';
import { buildVerifierPrompt } from '../src/verifier.mjs';

// Reviews write to the record in the home folder, so this file gets its own.
const HOME = mkdtempSync(resolve('.test-scratch-record-'));
process.env.HOME = HOME;
assert.equal(homedir(), HOME);
process.on('exit', () => rmSync(HOME, { recursive: true, force: true }));
const opts = { homeDir: HOME, env: {} };
const reset = () => rmSync(join(HOME, '.config'), { recursive: true, force: true }) ?? rmSync(join(HOME, '.cache'), { recursive: true, force: true });

function makeRepo(name) {
  const dir = join(HOME, name);
  mkdirSync(dir);
  const git = (...args) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', ...args], { cwd: dir, stdio: 'pipe' });
  git('init', '-q', '-b', 'main');
  writeFileSync(join(dir, 'a.js'), 'export const a = 1;\n');
  git('add', '.');
  git('commit', '-qm', 'start');
  git('switch', '-qc', 'feature');
  writeFileSync(join(dir, 'a.js'), 'export const a = 2;\n');
  git('commit', '-qam', 'change');
  return { dir, git };
}

const FINDING = { severity: 'major', category: 'bug', file: 'a.js', line: 1, title: 'Loses the last row', trigger: 't', wrongOutcome: 'w', minimalFix: 'm' };
const review = (dir, verdict, findings, seen = {}) =>
  diff({
    repo: dir, task: 'feature', goal: 'g', base: 'main', prePr: true, verifier: 'claude',
    evaluate: async () => { throw new Error('offline'); },
    runVerifier: async (args) => { seen.args = args; return { executed: true, backend: 'claude', verdict, summary: '', findings }; },
  });
const OPEN = { answers: Object.fromEntries(Object.entries({ offer: 0.98, left: 0.8, plain: 0.9, owner: 0.2, waiting: 0.1 }).map(([k, v]) => [k, { type: 'noul', noul: v }])) };
const send = (eventName, cwd, extra = {}) =>
  evaluateHookEvent({ session_id: 's1', cwd, ...extra }, { eventName, client: 'claude', ...opts, callJevImpl: extra.jev || (async () => OPEN) });

test('each row lands in one place, secrets are removed, and all of it is counted', () => {
  reset();
  for (let i = 0; i < 6000; i += 1) appendAuditRecord({ hook: 'PreToolUse', verdict: 'allow', latencyMs: 10 }, opts);
  appendAuditRecord({ hook: 'PreToolUse', verdict: 'warn', enforced: true, category: 'x', target: 'curl -H "Authorization: Bearer abcdefghijklmnopqrstuvwxyz"' }, opts);
  appendAuditRecord({ hook: 'PreToolUse', verdict: 'deny', by: 'jev_error' }, opts);
  appendAuditRecord({ hook: 'PreToolUse', verdict: 'deny', enforced: false }, opts);
  appendAuditRecord({ hook: 'NextStep', carriedOn: true }, opts);
  const record = readFileSync(getRecordPath(HOME, {}), 'utf8');
  assert.equal(record.trim().split('\n').length, 3);
  assert.doesNotMatch(record, /abcdefghijklmnop/);
  assert.equal(statSync(getRecordPath(HOME, {})).mode & 0o777, 0o600);
  assert.equal(readFileSync(getAuditLogPath(HOME, {}), 'utf8').trim().split('\n').length, 6001);
  assert.equal(readAuditRecords(opts).length, 6004);
  const stats = summarizeGuardStats(opts);
  assert.equal(stats.counts.allow, 6000);
  assert.deepEqual([stats.warned, stats.stopped, stats.reminded, stats.carriedOn], [1, 0, 1, 1], 'a shadow denial stopped nothing');
  assert.equal(hasCounselStateTamper(`rm ${getRecordPath(HOME, {})}`, { homeDir: HOME }), true, 'agents may not edit it');
});

test('a worktree and its main checkout are the same repository', () => {
  const { dir, git } = makeRepo('trees');
  git('worktree', 'add', '-q', join(HOME, 'tree2'), '-b', 'other');
  assert.deepEqual(whereIs(join(HOME, 'tree2')), { repo: dir, branch: 'other' });
  assert.deepEqual(whereIs(dir), { repo: dir, branch: 'feature' });
  assert.equal(whereIs('/'), null);
});

test('findings left standing are pushed at the end of the turn, until the code changes or a review passes', async () => {
  reset();
  saveGlobalGuardConfig({ mode: 'advise' }, opts);
  const { dir, git } = makeRepo('findings');
  await review(dir, 'CHANGES_NEEDED', [FINDING, { ...FINDING, severity: 'minor', title: 'Small thing' }]);
  assert.equal(openFindings(dir, opts).length, 1);

  await send('UserPromptSubmit', dir, { prompt: 'get this branch ready for a pull request' });
  const done = { last_assistant_message: 'Updated a.js, the branch is ready for review.', jev: async () => assert.fail('no model needed') };
  const out = await send('Stop', dir, done);
  assert.match(out.reason, /"Loses the last row" \(a\.js:1\)/);
  assert.doesNotMatch(out.reason, /Small thing/);

  await send('PostToolUse', dir, { tool_name: 'Edit', tool_input: { file_path: join(dir, 'a.js') }, tool_response: 'ok' });
  await send('Stop', dir, { ...done, stop_hook_active: true });
  const reminders = readAuditRecords(opts).filter((r) => r.hook === 'NextStep');
  assert.deepEqual(reminders.map((r) => [r.about, r.carriedOn, r.branch]), [['review findings', true, 'feature']]);
  await send('UserPromptSubmit', dir, { prompt: 'thanks, now write the release text' });
  assert.equal(await send('Stop', dir, { ...done, last_assistant_message: 'Written.' }), null, 'one reminder per review');
  await review(dir, 'CHANGES_NEEDED', [FINDING]);
  assert.match((await send('Stop', dir, done)).reason, /Loses the last row/);
  await review(dir, 'CHANGES_NEEDED', [{ ...FINDING, title: 'Another one' }]);
  await send('Stop', dir, { ...done, stop_hook_active: true });
  assert.equal(openFindings(dir, opts)[0]?.title, 'Another one', 'a newer review is not hidden by the answer to an older reminder');

  writeFileSync(join(dir, 'a.js'), 'export const a = 3;\n');
  assert.deepEqual(openFindings(dir, opts), [], 'an uncommitted fix counts as a change');
  git('commit', '-qam', 'fix');
  await review(dir, 'PASS', []);
  assert.deepEqual(openFindings(dir, opts), []);
  const fresh = join(dir, 'new.js');
  writeFileSync(fresh, 'one');
  const reviewUncommitted = (duringReview) =>
    diff({
      repo: dir, task: 'wip', goal: 'g', forceVerify: true, verifier: 'claude',
      evaluate: async () => { duringReview?.(); throw new Error('offline'); },
      runVerifier: async () => ({ executed: true, backend: 'claude', verdict: 'CHANGES_NEEDED', summary: '', findings: [FINDING] }),
    });
  await reviewUncommitted(() => writeFileSync(fresh, 'two'));
  assert.deepEqual(openFindings(dir, opts), [], 'the review read the code before that fix');
  await reviewUncommitted();
  assert.equal(openFindings(dir, opts).length, 1);
  writeFileSync(fresh, 'fixed');
  assert.deepEqual(openFindings(dir, opts), [], 'a fix in a file Git does not track yet counts too');
  git('switch', '-qc', 'elsewhere');
  assert.deepEqual(openFindings(dir, opts), [], 'another branch has its own reviews');
});

test('what the live checks flagged on this branch reaches the reviewer', async () => {
  reset();
  const { dir } = makeRepo('flags');
  const row = { hook: 'PreToolUse', verdict: 'warn', category: 'integrity:test_or_eval_weakening', target: 'sed -i s/5/9/ a.test.js' };
  appendAuditRecord({ ...row, repo: dir, branch: 'feature' }, opts);
  appendAuditRecord({ ...row, repo: dir, branch: 'feature' }, opts);
  appendAuditRecord({ ...row, target: 'not here', repo: dir, branch: 'main' }, opts);
  assert.equal(liveFlags(dir, opts).length, 1);
  const seen = {};
  await review(dir, 'PASS', [], seen);
  assert.match(buildVerifierPrompt({ ...seen.args, priorRounds: [] }), /Flagged While This Was Built[\s\S]*test_or_eval_weakening: sed -i/);
});

test('an outage pauses live checks, tells the owner once, and ends by itself', async () => {
  reset();
  let calls = 0;
  const failing = (status, retryable = false) => async () => { calls += 1; throw new JevError(`HTTP ${status}`, { status, retryable }); };
  const health = join(HOME, '.cache', 'counsel', 'health.json');
  const live = (call) => callLive(call, opts);

  await assert.rejects(live(failing(402)));
  await assert.rejects(live(failing(402)), (err) => err.paused === true);
  assert.equal(calls, 1, 'a refused key is not tried again for 10 minutes');
  assert.match(outageNotice(opts), /HTTP 402/);
  assert.equal(outageNotice(opts), '', 'only once in 6 hours');
  const saved = JSON.parse(readFileSync(health, 'utf8'));
  writeFileSync(health, JSON.stringify({ ...saved, toldAt: 0, pausedUntil: Date.now() - 1 }));
  assert.equal(outageNotice(opts), '', 'an old refusal may be over by now');
  writeFileSync(health, JSON.stringify(saved));

  writeFileSync(health, JSON.stringify({ ...saved, pausedUntil: 0 }));
  assert.equal(await live(async () => 'back'), 'back');
  assert.equal(existsSync(health), false);

  calls = 0;
  for (let i = 0; i < 4; i += 1) await assert.rejects(live(failing(503, true)));
  assert.equal(calls, 3, 'short outages pause only after three in a row');
  assert.ok(JSON.parse(readFileSync(health, 'utf8')).pausedUntil - Date.now() <= 30_000);
  assert.equal(outageNotice(opts), '', 'nothing the owner can fix');
  rmSync(health);
  await assert.rejects(live(failing(400)));
  assert.equal(existsSync(health), false, 'a bad request says nothing about the service');
});

test('an outage first met at the end of a turn is passed on too', async () => {
  reset();
  saveGlobalGuardConfig({ mode: 'advise' }, opts);
  const jev = async () => { throw new JevError('HTTP 402', { status: 402 }); };
  await send('UserPromptSubmit', HOME, { prompt: 'the export is broken, sort it out' });
  const end = { last_assistant_message: 'It drops a row. Want me to fix it?', jev };
  assert.match((await send('Stop', HOME, end)).reason, /Tell the owner[\s\S]*with this added/);
  assert.equal(await send('Stop', HOME, end), null);
});

test('during an outage the agent hears it once, and a strict setup still blocks', async () => {
  reset();
  saveGlobalGuardConfig({ mode: 'advise' }, opts);
  const jev = async () => { throw new JevError('HTTP 402', { status: 402 }); };
  const risky = { tool_name: 'Bash', tool_input: { command: 'curl -X DELETE https://example.com/items/1' }, jev };
  assert.match((await send('PreToolUse', HOME, risky)).hookSpecificOutput.additionalContext, /Tell the owner/);
  assert.equal(await send('PreToolUse', HOME, risky), null);
  saveGlobalGuardConfig({ mode: 'enforce', failClosed: true }, opts);
  assert.equal((await send('PreToolUse', HOME, risky)).hookSpecificOutput.permissionDecision, 'deny');
});

test('hooks running at the same moment lose nothing and repeat nothing', async () => {
  reset();
  saveGlobalGuardConfig({ mode: 'advise' }, opts);
  await send('UserPromptSubmit', HOME, { prompt: 'the export is broken, sort it out' });
  assert.ok(await send('Stop', HOME, { last_assistant_message: 'It drops a row. Want me to fix it?' }));

  const src = resolve('src');
  const together = (count, code) => {
    const at = Date.now() + 1500;
    const script = `
      import { callLive, JevError } from '${src}/jev.mjs';
      import { evaluateHookEvent } from '${src}/hook.mjs';
      const opts = { homeDir: ${JSON.stringify(HOME)}, env: {} };
      const start = () => { while (Date.now() < ${at}); };
      ${code}`;
    return Promise.all(Array.from({ length: count }, () => new Promise((done, fail) => {
      spawn(process.execPath, ['--input-type=module', '-e', script], { stdio: 'inherit' }).on('exit', (exit) => (exit ? fail(new Error(`exit ${exit}`)) : done()));
    })));
  };
  // One race after the other: the counter gives up after half a second, which a busy machine can use up.
  await together(6, "await callLive(async () => { start(); throw new JevError('HTTP 503', { status: 503, retryable: true }); }, opts).catch(() => {});");
  await together(12, `start(); await evaluateHookEvent({ session_id: 's1', cwd: opts.homeDir, stop_hook_active: true, last_assistant_message: 'Fixed.' }, { eventName: 'Stop', client: 'claude', ...opts });`);
  assert.equal(JSON.parse(readFileSync(join(HOME, '.cache', 'counsel', 'health.json'), 'utf8')).failures, 6);
  assert.equal(readAuditRecords(opts).filter((r) => r.hook === 'NextStep').length, 1);
});

test('an ending from an older turn leaves the newer reminder alone', async () => {
  reset();
  saveGlobalGuardConfig({ mode: 'advise' }, opts);
  const old = { at: '2026-01-01T00:00:00.000Z', about: 'open step' };
  mutateSessionLedger('s1', (prev) => ({ ...prev, turnId: 't2', nudgedTurnId: 't2', reminder: { ...old, at: '2026-01-02T00:00:00.000Z' } }), opts);
  recordAnswer('s1', { reminder: old }, HOME, opts);
  assert.equal(readSessionLedger('s1', opts).reminder.at, '2026-01-02T00:00:00.000Z');
  assert.equal(existsSync(getRecordPath(HOME, {})), false);
});

test('bugs other reviewers found on passed commits are recorded once and shown to the next review', async () => {
  reset();
  const { dir, git } = makeRepo('misses');
  const asked = [];
  const comment = (n, over = {}) => ({
    user: { type: 'Bot' }, in_reply_to_id: null, original_commit_id: git('rev-parse', 'HEAD').toString().trim(), path: 'a.js', original_line: 1,
    body: '<img alt="P1"> **Old rows stop opening**\n\nRows saved before this change…', html_url: `https://example.com/${n}`, created_at: '2100-01-02', ...over,
  });
  const fetchPage = async (_cwd, page, since) => {
    asked.push([page, since]);
    if (page === 1) return Array.from({ length: 100 }, (_, i) => comment(`user-${i}`, { user: { type: 'User' } }));
    return [
      comment(1),
      comment(2, { in_reply_to_id: 7 }),
      comment(3, { original_commit_id: 'f'.repeat(40) }),
      comment(4, { created_at: '2020-01-01' }),
      comment(5, { created_at: '2100-01-01', body: '## Counts twice' }),
    ];
  };
  const collect = (extra) => collectMisses(dir, { ...opts, fetchPage, ...extra });
  assert.equal((await collect()).passed, 0);
  assert.equal(asked.length, 0, 'nothing passed yet, so nothing to ask GitHub');

  await review(dir, 'PASS', []);
  await Promise.all([collect(), collect()]);
  const titles = () => knownMisses(dir, opts).map((m) => m.title);
  assert.deepEqual(titles(), ['Counts twice', 'Old rows stop opening'], 'oldest first, and only what came after the pass');
  assert.equal(summarizeGuardStats(opts).missed, 2, 'found by two reviews at once, still one miss each');
  assert.match((await collect({ fetchPage: async () => { throw new Error('no network'); } })).error, /could not be read: no network/);

  const checked = '2099-01-01T00:00:00.000Z';
  appendAuditRecord({ hook: 'Review', repo: dir, missesCheckedAt: checked }, opts);
  asked.length = 0;
  await collect();
  assert.deepEqual(asked, [[1, checked], [2, checked]], 'continues from the last check');

  const waits = (_cwd, _page, _since, signal) => new Promise((_, fail) => signal.addEventListener('abort', () => fail(new Error('cut off'))));
  const stop = new AbortController();
  setTimeout(() => stop.abort(), 20);
  assert.match((await collect({ fetchPage: waits, signal: stop.signal })).error, /cut off/, 'cut off is not checked');
  const blocked = { homeDir: join(HOME, 'blocked'), env: {} };
  mkdirSync(join(blocked.homeDir, '.config', 'counsel', 'record.jsonl'), { recursive: true });
  assert.equal(recordOutcome({ hook: 'Miss' }, dir, blocked), false, 'a row that was not saved says so');

  const seen = {};
  await review(dir, 'PASS', [], seen);
  assert.match(buildVerifierPrompt({ ...seen.args, priorRounds: [] }), /Missed Here Before[\s\S]*- a\.js: Old rows stop opening/);
});

test('a review of uncommitted edits, or of another branch, does not count as a full audit of this one', async () => {
  reset();
  const { dir, git } = makeRepo('scope');
  const seen = {};
  const run = (extra = {}) =>
    diff({
      repo: dir, task: 'feature', goal: 'g', prePr: true, verifier: 'claude', ...extra,
      evaluate: async () => { throw new Error('offline'); },
      runVerifier: async (args) => { Object.assign(seen, args); return { executed: true, backend: 'claude', verdict: 'PASS', summary: '', findings: [] }; },
    });
  writeFileSync(join(dir, 'a.js'), 'export const a = 5;\n');
  await run();
  assert.equal(readAuditRecords(opts).at(-1).commit, null, 'the commit itself was not reviewed');
  git('commit', '-qam', 'edit');
  await run({ base: 'main' });
  assert.equal(seen.fullAudit, true);

  writeFileSync(join(dir, 'big.js'), 'export const big = 1;\n'.repeat(250));
  git('add', '.');
  git('commit', '-qm', 'big');
  await run({ base: 'main' });
  git('rm', '-q', 'big.js');
  writeFileSync(join(dir, 'a.js'), 'export const a = 6;\n');
  git('commit', '-qam', 'take it out again');
  await run({ base: 'main' });
  assert.equal(seen.fullAudit, true, 'a removed file is a big change too');
  assert.match(seen.incrementalDiff, /big\.js/);

  git('switch', '-qc', 'second', 'main');
  writeFileSync(join(dir, 'a.js'), 'export const a = 7;\n');
  git('commit', '-qam', 'other work');
  await run({ base: 'main' });
  assert.deepEqual([seen.fullAudit, seen.priorRounds.length], [true, 0]);
});

test('reviewing uncommitted edits between two reviews hides no commit from the next one', async () => {
  reset();
  const { dir, git } = makeRepo('between');
  const seen = {};
  const run = (extra = {}, during = () => {}) =>
    diff({
      repo: dir, task: 'feature', goal: 'g', prePr: true, verifier: 'claude', ...extra,
      evaluate: async () => { throw new Error('offline'); },
      runVerifier: async (args) => { Object.assign(seen, args); during(); return { executed: true, backend: 'claude', verdict: 'PASS', summary: '', findings: [] }; },
    });
  const head = () => git('rev-parse', 'HEAD').toString().trim();
  await run({ base: 'main' });
  const first = head();
  writeFileSync(join(dir, 'é [id].js'), 'export const unseen = 1;\n');
  git('add', '.');
  git('commit', '-qm', 'nobody reviewed this yet');
  writeFileSync(join(dir, 'a.js'), 'export const a = 8;\n');
  await run();
  assert.equal(seen.fullAudit, true);
  git('commit', '-qam', 'edit');
  await run({ base: 'main' });
  assert.equal(seen.prevRoundHeadSha, first);
  assert.match(seen.incrementalDiff, /é \[id\]\.js[\s\S]*unseen/);

  const reviewed = head();
  await run({ base: 'main' }, () => git('commit', '-q', '--allow-empty', '-m', 'made during the review'));
  assert.equal(JSON.parse(readFileSync(join(dir, '.git', 'counsel', 'approved-head.json'), 'utf8')).headSha, reviewed);

  git('switch', '-qc', 'other', 'main');
  writeFileSync(join(dir, 'a.js'), 'export const a = 9;\n');
  git('commit', '-qam', 'other work');
  await run({ base: 'main' });
  git('switch', '-q', 'feature');
  await run({ base: 'main' });
  assert.equal(seen.priorRounds.length, 4, 'work on another branch erases nothing here');
});

test('the first fixes get a second full audit, and later small ones only a re-check', async () => {
  reset();
  const { dir, git } = makeRepo('second');
  const kinds = [];
  for (const verdict of ['CHANGES_NEEDED', 'CHANGES_NEEDED', 'CHANGES_NEEDED', 'PASS']) {
    const seen = {};
    // The second review argues about the same commit, so nothing new needs reading.
    if (kinds.length !== 1) {
      writeFileSync(join(dir, 'a.js'), `export const a = ${10 + kinds.length};\n`);
      git('commit', '-qam', 'edit');
    }
    await review(dir, verdict, verdict === 'PASS' ? [] : [FINDING], seen);
    kinds.push(seen.args.fullAudit);
  }
  assert.deepEqual(kinds, [true, false, true, false]);
});

test('a re-check becomes a full audit again once the branch has changed a lot', async () => {
  reset();
  const { dir, git } = makeRepo('grown');
  const seen = {};
  const next = async (lines) => {
    if (lines) {
      writeFileSync(join(dir, 'a.js'), Array.from({ length: lines }, (_, i) => `export const v${i} = ${i};`).join('\n'));
      git('commit', '-qam', `${lines} lines`);
    }
    await review(dir, 'PASS', [], seen);
    return buildVerifierPrompt(seen.args).startsWith('# Pre-PR Fresh-Context Audit');
  };
  assert.equal(await next(0), true);
  assert.equal(await next(150), false);
  assert.equal(await next(210), true, 'small steps add up');
  assert.match(buildVerifierPrompt(seen.args), /audit the whole diff again with fresh eyes/);
  assert.equal(await next(0), false, 'same commit again');
  assert.equal(await next(215), false, 'counted from the last full audit');

  git('switch', '-q', 'main');
  writeFileSync(join(dir, 'other.js'), 'export const other = 1;\n'.repeat(500));
  git('add', '.');
  git('commit', '-qm', 'work by others');
  git('switch', '-q', 'feature');
  git('merge', '-q', '--no-edit', 'main');
  assert.equal(await next(0), false, 'merged work by others is not this branch');
  assert.doesNotMatch(seen.args.incrementalDiff, /other/);
});
