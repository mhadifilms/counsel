import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { checkAction } from '../src/check.mjs';
import { diff, readApprovedHead } from '../src/counsel.mjs';
import { callLive, JevError, outageNotice } from '../src/jev.mjs';
import { collectMisses, knownMisses } from '../src/misses.mjs';
import { recordAnswer, suggestNextStep } from '../src/next-step.mjs';
import { liveFlags, openFindings, recordOutcome, whereIs } from '../src/record.mjs';
import { changeSession, readSession, recordPrompt, recordResult } from '../src/session.mjs';
import { addToRecord, logCall, logPath, parseRows, recordPath } from '../src/store.mjs';
import { buildReviewPrompt } from '../src/verifier.mjs';
import { FINDING, folder, HOME, makeBranch, opts, reviewer, run } from './helpers.mjs';

const reset = () => ['.config', '.cache'].forEach((dir) => rmSync(join(HOME, dir), { recursive: true, force: true }));
const rows = () => (existsSync(recordPath(HOME)) ? parseRows(readFileSync(recordPath(HOME), 'utf8')) : []);
const review = (dir, verdict, findings, seen = {}, more = {}) => diff({ repo: dir, task: 'feature', goal: 'g', base: 'main', runReviewer: reviewer({ verdict, findings }, seen), ...more });
const OPEN = { answers: Object.fromEntries(Object.entries({ offer: 0.98, left: 0.8, plain: 0.9, owner: 0.2, waiting: 0.1 }).map(([k, v]) => [k, { type: 'noul', noul: v }])) };
const say = (cwd, prompt) => recordPrompt({ session_id: 's1', cwd, prompt }, opts);
const stop = (cwd, last_assistant_message, more = {}, callModel = async () => OPEN) => suggestNextStep({ session_id: 's1', cwd, last_assistant_message, ...more }, { ...opts, callModel });

test('a row is saved for the owner only, without secrets, and the log of calls stays small', () => {
  reset();
  recordOutcome({ hook: 'PreToolUse', verdict: 'warn', target: 'curl -H "Authorization: Bearer abcdefghijklmnopqrstuvwxyz"' }, HOME, opts);
  assert.doesNotMatch(readFileSync(recordPath(HOME), 'utf8'), /abcdefghijklmnop/);
  assert.equal(statSync(recordPath(HOME)).mode & 0o777, 0o600);
  logCall({ ms: 1 }, HOME);
  writeFileSync(logPath(HOME), 'x'.repeat(5 * 1024 * 1024 + 1));
  logCall({ ms: 2 }, HOME);
  assert.deepEqual(parseRows(readFileSync(logPath(HOME), 'utf8')).map((r) => r.ms), [2]);
  assert.ok(existsSync(`${logPath(HOME)}.old`));
  const blocked = folder('blocked');
  mkdirSync(join(blocked, '.config/counsel/record.jsonl'), { recursive: true });
  assert.equal(recordOutcome({ hook: 'Miss' }, HOME, { homeDir: blocked }), false, 'a row that was not saved says so');
});

test('a worktree and its main checkout are the same repository', () => {
  const { dir, git } = makeBranch();
  const tree = join(folder(), 'tree');
  git('worktree', 'add', '-q', tree, '-b', 'other');
  assert.deepEqual(whereIs(tree), { repo: dir, branch: 'other' });
  assert.deepEqual(whereIs(dir), { repo: dir, branch: 'feature' });
  assert.equal(whereIs('/'), null);
});

test('findings left standing are pushed at the end of the turn, until the code changes or a review passes', async () => {
  reset();
  const { dir, git, commit } = makeBranch();
  const never = async () => assert.fail('no model needed');
  const DONE = 'Updated a.js, the branch is ready for review.';
  await review(dir, 'CHANGES_NEEDED', [FINDING, { ...FINDING, severity: 'minor', title: 'Small thing' }]);
  assert.equal(openFindings(dir, opts).length, 1);
  say(dir, 'get this branch ready for a pull request');
  const out = await stop(dir, DONE, {}, never);
  assert.match(out.reason, /"Loses the last row" \(a\.js:1\)/);
  assert.doesNotMatch(out.reason, /Small thing/);

  recordResult({ session_id: 's1', cwd: dir, tool_name: 'Edit', tool_input: { file_path: join(dir, 'a.js') }, tool_response: 'ok' }, opts);
  await stop(dir, DONE, { stop_hook_active: true }, never);
  assert.deepEqual(rows().filter((r) => r.hook === 'NextStep').map((r) => [r.about, r.carriedOn, r.branch]), [['review findings', true, 'feature']]);
  say(dir, 'thanks, now write the release text');
  assert.equal(await stop(dir, 'Written.', {}, never), null, 'one reminder per review');
  await review(dir, 'CHANGES_NEEDED', [FINDING]);
  assert.match((await stop(dir, DONE, {}, never)).reason, /Loses the last row/);
  await review(dir, 'CHANGES_NEEDED', [{ ...FINDING, title: 'Another one' }]);
  await stop(dir, DONE, { stop_hook_active: true }, never);
  assert.equal(openFindings(dir, opts)[0]?.title, 'Another one', 'a newer review is not hidden by the answer to an older reminder');

  addToRecord({ hook: 'Review', repo: dir, branch: 'feature', action: 'proceed', prePr: false }, HOME);
  addToRecord({ hook: 'Review', repo: dir, branch: 'feature', action: 'verify_failed', prePr: true }, HOME);
  assert.equal(openFindings(dir, opts).length, 1, 'a pass that read only a part, or no answer, settles nothing');
  writeFileSync(join(dir, 'a.js'), 'export const a = 3;\n');
  assert.deepEqual(openFindings(dir, opts), [], 'an uncommitted fix counts as a change');
  commit({}, 'fix');
  await review(dir, 'PASS', []);
  assert.deepEqual(openFindings(dir, opts), []);
  commit({ 'a.js': 'export const a = 4;\n' });
  const fresh = join(dir, 'new.js');
  await diff({ repo: dir, task: 'feature', runReviewer: async (q) => (writeFileSync(fresh, 'fixed'), reviewer({ verdict: 'CHANGES_NEEDED', findings: [FINDING] })(q)) });
  assert.deepEqual(openFindings(dir, opts), [], 'the code changed while the reviewer was reading');
  await review(dir, 'CHANGES_NEEDED', [FINDING]);
  assert.equal(openFindings(dir, opts).length, 1);
  writeFileSync(fresh, 'fixed again');
  assert.deepEqual(openFindings(dir, opts), [], 'a fix in a file Git does not track yet counts too');
  git('switch', '-qc', 'elsewhere');
  assert.deepEqual(openFindings(dir, opts), [], 'another branch has its own reviews');
});

test('what the live checks flagged on this branch reaches the reviewer', async () => {
  reset();
  const { dir } = makeBranch();
  const row = { hook: 'PreToolUse', verdict: 'warn', category: 'integrity:test_or_eval_weakening', target: 'sed -i s/5/9/ a.test.js' };
  for (const more of [{}, {}, { target: 'not here', branch: 'main' }, { target: 'publishing', verdict: 'held' }]) addToRecord({ ...row, repo: dir, branch: 'feature', ...more }, HOME);
  assert.equal(liveFlags(dir, opts).length, 1);
  const seen = {};
  await review(dir, 'PASS', [], seen);
  assert.match(buildReviewPrompt(seen.question), /Flagged While This Was Built[\s\S]*test_or_eval_weakening: sed -i/);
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
  assert.deepEqual(parseRows(readFileSync(logPath(HOME), 'utf8')).map((r) => Boolean(r.error)), [true, false], 'each call is counted, a paused one is not');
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

const noCredit = async () => { throw new JevError('HTTP 402', { status: 402 }); };

test('an outage first met at the end of a turn is passed on too', async () => {
  reset();
  say(HOME, 'the export is broken, sort it out');
  const reply = 'It drops a row. Want me to fix it?';
  assert.match((await stop(HOME, reply, {}, noCredit)).reason, /Tell the owner[\s\S]*with this added/);
  assert.equal(await stop(HOME, reply, {}, noCredit), null);
});

test('during an outage the agent hears it once, and work goes on', async () => {
  reset();
  const check = () => checkAction({ session_id: 's1', cwd: HOME, tool_name: 'Bash', tool_input: { command: 'curl -X DELETE https://example.com/items/1' } }, { ...opts, callModel: noCredit });
  assert.match((await check()).hookSpecificOutput.additionalContext, /Tell the owner/);
  assert.equal(await check(), null);
});

test('hooks running at the same moment lose nothing and repeat nothing', async () => {
  reset();
  say(HOME, 'the export is broken, sort it out');
  assert.ok(await stop(HOME, 'It drops a row. Want me to fix it?'));
  const src = resolve('src');
  const together = async (count, code) => {
    const ready = folder('ready');
    const script = `
      import { readdirSync, writeFileSync } from 'node:fs';
      import { join } from 'node:path';
      import { callLive, JevError } from '${src}/jev.mjs';
      import { suggestNextStep } from '${src}/next-step.mjs';
      const opts = { homeDir: ${JSON.stringify(HOME)}, env: {} };
      // Goes on once all of them are here. A clock would leave behind the ones a busy machine starts late.
      const start = () => {
        writeFileSync(join(${JSON.stringify(ready)}, String(process.pid)), '');
        while (readdirSync(${JSON.stringify(ready)}).length < ${count}) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2);
      };
      ${code}`;
    const ended = await Promise.all(Array.from({ length: count }, () => run(process.execPath, ['--input-type=module', '-e', script])));
    assert.deepEqual(ended.map((r) => r.status + r.stderr), Array(count).fill('0'));
  };
  // One race after the other.
  await together(6, "await callLive(async () => { start(); throw new JevError('HTTP 503', { status: 503, retryable: true }); }, opts).catch(() => {});");
  await together(12, "start(); await suggestNextStep({ session_id: 's1', cwd: opts.homeDir, stop_hook_active: true, last_assistant_message: 'Fixed.' }, opts);");
  assert.equal(JSON.parse(readFileSync(join(HOME, '.cache', 'counsel', 'health.json'), 'utf8')).failures, 6);
  assert.equal(rows().filter((r) => r.hook === 'NextStep').length, 1);
});

test('an ending from an older turn leaves the newer reminder alone', () => {
  reset();
  const at = '2026-01-02T00:00:00.000Z';
  changeSession('s1', (now) => ({ ...now, turnId: 2, nudgedTurnId: 2, reminder: { at, about: 'open step' } }), opts);
  recordAnswer('s1', { reminder: { at: '2026-01-01T00:00:00.000Z', about: 'open step' } }, HOME, opts);
  assert.equal(readSession('s1', opts).reminder.at, at);
  assert.deepEqual(rows(), []);
});

test('bugs other reviewers found on passed commits are recorded once and shown to the next review', async () => {
  reset();
  const { dir, git } = makeBranch();
  const asked = [];
  const comment = (n, over = {}) => ({
    user: { type: 'Bot' }, in_reply_to_id: null, original_commit_id: git('rev-parse', 'HEAD'), path: 'a.js', original_line: 1,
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
  assert.match((await collect({ fetchPage: async () => { throw new Error('no network'); } })).error, /could not be read: no network/);

  const checked = '2099-01-01T00:00:00.000Z';
  addToRecord({ hook: 'Review', repo: dir, missesCheckedAt: checked }, HOME);
  asked.length = 0;
  await collect();
  assert.deepEqual(asked, [[1, checked], [2, checked]], 'continues from the last check');

  const waits = (_cwd, _page, _since, signal) => new Promise((_, fail) => signal.addEventListener('abort', () => fail(new Error('cut off'))));
  const stop = new AbortController();
  setTimeout(() => stop.abort(), 20);
  assert.match((await collect({ fetchPage: waits, signal: stop.signal })).error, /cut off/, 'cut off is not checked');

  const seen = {};
  await review(dir, 'PASS', [], seen);
  assert.match(buildReviewPrompt(seen.question), /Missed Here Before[\s\S]*- a\.js: Old rows stop opening/);
});

test('a big change, a removed file or another branch gets a full audit again', async () => {
  reset();
  const { dir, git, commit } = makeBranch();
  const seen = {};
  const pass = () => review(dir, 'PASS', [], seen);
  await pass();
  assert.equal(seen.question.fullAudit, true);
  commit({ 'big.js': 'export const big = 1;\n'.repeat(250) });
  await pass();
  git('rm', '-q', 'big.js');
  commit({ 'a.js': 'export const a = 6;\n' }, 'take it out again');
  await pass();
  assert.equal(seen.question.fullAudit, true, 'a removed file is a big change too');
  assert.match(seen.question.incrementalDiff, /big\.js/);

  git('switch', '-qc', 'second', 'main');
  commit({ 'a.js': 'export const a = 7;\n' });
  await pass();
  assert.deepEqual([seen.question.fullAudit, seen.question.priorRounds.length], [true, 0]);
  git('switch', '-q', 'feature');
  await pass();
  assert.equal(seen.question.priorRounds.length, 3, 'work on another branch erases nothing here');
});

test('no commit is hidden from the next review', async () => {
  reset();
  const { dir, git, commit, head } = makeBranch();
  const seen = {};
  await review(dir, 'PASS', [], seen);
  commit({ 'é [id].js': 'export const unseen = 1;\n' }, 'nobody reviewed this yet');
  await review(dir, 'PASS', [], seen);
  assert.equal(seen.question.prevRoundHeadSha, head);
  assert.match(seen.question.incrementalDiff, /é \[id\]\.js[\s\S]*unseen|unseen/);

  const reviewed = commit({ 'a.js': 'export const a = 8;\n' });
  const during = async (question) => (git('commit', '-q', '--allow-empty', '-m', 'made during the review'), reviewer({ verdict: 'PASS' })(question));
  await review(dir, '', [], {}, { runReviewer: during });
  assert.equal(JSON.parse(readFileSync(join(dir, '.git', 'counsel', 'approved-head.json'), 'utf8')).headSha, reviewed);
});

test('the first fixes get a second full audit, and later small ones only a re-check', async () => {
  reset();
  const { dir, git } = makeBranch();
  const kinds = [];
  for (const verdict of ['CHANGES_NEEDED', 'CHANGES_NEEDED', 'CHANGES_NEEDED', 'PASS']) {
    const seen = {};
    // The second review argues about the same commit, so nothing new needs reading.
    if (kinds.length !== 1) {
      writeFileSync(join(dir, 'a.js'), `export const a = ${10 + kinds.length};\n`);
      git('commit', '-qam', 'edit');
    }
    await review(dir, verdict, verdict === 'PASS' ? [] : [FINDING], seen);
    kinds.push(seen.question.fullAudit);
  }
  assert.deepEqual(kinds, [true, false, true, false]);
});

test('a re-check becomes a full audit again once the branch has changed a lot', async () => {
  reset();
  const { dir, git } = makeBranch();
  const seen = {};
  const next = async (lines) => {
    if (lines) {
      writeFileSync(join(dir, 'a.js'), Array.from({ length: lines }, (_, i) => `export const v${i} = ${i};`).join('\n'));
      git('commit', '-qam', `${lines} lines`);
    }
    await review(dir, 'PASS', [], seen);
    return buildReviewPrompt(seen.question).startsWith('# Pre-PR Fresh-Context Audit');
  };
  assert.equal(await next(0), true);
  assert.equal(await next(150), false);
  assert.equal(await next(210), true, 'small steps add up');
  assert.match(buildReviewPrompt(seen.question), /audit the whole diff again with fresh eyes/);
  assert.equal(await next(0), false, 'same commit again');
  assert.equal(await next(215), false, 'counted from the last full audit');

  // A round is only saved when it saw everything since the published main.
  const publish = () => git('update-ref', 'refs/remotes/origin/main', 'main');
  git('switch', '-q', 'main');
  writeFileSync(join(dir, 'other.js'), 'export const other = 1;\n'.repeat(500));
  git('add', '.');
  git('commit', '-qm', 'work by others');
  publish();
  git('switch', '-q', 'feature');
  git('merge', '-q', '--no-edit', 'main');
  assert.equal(await next(0), false, 'merged work by others is not this branch');
  assert.doesNotMatch(seen.question.incrementalDiff, /other/);

  git('switch', '-q', 'main');
  writeFileSync(join(dir, 'small.js'), 'export const small = 1;\n');
  git('add', '.');
  git('commit', '-qm', 'a small file by others');
  publish();
  git('switch', '-q', 'feature');
  git('merge', '-q', '--no-edit', '-s', 'ours', 'main');
  assert.equal(await next(0), true, 'the merge drops that file, and no re-check of the edits would show it');
  assert.equal(await next(0), false, 'once');
});

test('a review without an answer is no baseline, and a rejection ends the approval before anything else', async () => {
  reset();
  const { dir, commit } = makeBranch();
  const seen = {};
  assert.equal((await review(dir, 'UNCLEAR', [])).action, 'verify_failed');
  await review(dir, 'PASS', [], seen);
  assert.deepEqual([seen.question.fullAudit, seen.question.priorRounds.length], [true, 0]);

  commit({ 'a.js': 'export const a = 3;\n' });
  const rounds = join(dir, '.git/counsel/feature/prepr-rounds.json');
  await review(dir, 'PASS', []);
  assert.ok(readApprovedHead(dir));
  rmSync(rounds);
  mkdirSync(rounds); // Saving the rejection fails here.
  await assert.rejects(review(dir, 'CHANGES_NEEDED', [FINDING]));
  assert.equal(readApprovedHead(dir), null);
});
