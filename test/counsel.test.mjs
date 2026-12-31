import assert from 'node:assert/strict';
import { chmodSync, existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { gunzipSync } from 'node:zlib';
import { debate, diff, discover, readApprovedHead } from '../src/counsel.mjs';
import { buildDiffContextGraph, findReuseCandidates } from '../src/discover.mjs';
import { callJev, validateJevResponse } from '../src/jev.mjs';
import { buildPlanPrompt, buildReviewPrompt } from '../src/verifier.mjs';
import { FINDING, folder, HOME, makeBranch, makeRepo, PASS, put, reviewer, run } from './helpers.mjs';

const review = (dir, answer = PASS, more = {}, seen = {}) => diff({ repo: dir, task: 'feature', goal: 'g', runReviewer: reviewer(answer, seen), ...more });

test('an answer of the wrong shape is refused', () => {
  const questions = { risk: { type: 'choice', criteria: { fine: {}, bad: {} } }, level: { type: 'score', criteria: ['a', 'b'] }, ok: { type: 'noul' } };
  const good = {
    model: 'm', usage: { input_tokens: 42 },
    answers: { risk: { type: 'choice', choice: 'fine', confidence: 0.9, probabilities: { fine: 0.9, bad: 0.1 } }, level: { type: 'score', score: 0.4, confidence: 0.8, probabilities: { 0: 0.6, 1: 0.4 } }, ok: { type: 'noul', noul: 0.1 } },
  };
  const out = validateJevResponse(good, questions);
  assert.deepEqual([out.inputTokens, out.answers.risk.choice, out.answers.ok.noul], [42, 'fine', 0.1]);
  for (const break_ of [(r) => (r.answers.risk.choice = 'invented'), (r) => (r.answers.ok.noul = 2), (r) => delete r.answers.level, (r) => delete r.model, (r) => delete r.usage]) {
    const bad = structuredClone(good);
    break_(bad);
    assert.throws(() => validateJevResponse(bad, questions));
  }
});

test('requests to TypeSafe are compressed, and sent plain when that is refused', async () => {
  const ask = async (status = () => 200) => {
    const sent = [];
    const fetchImpl = async (_url, { headers, body }) => {
      const zipped = headers['Content-Encoding'] === 'gzip';
      sent.push(zipped ? 'gzip' : 'plain');
      assert.deepEqual(JSON.parse(zipped ? gunzipSync(body) : body).state, { text: 'é' });
      return new Response(JSON.stringify({ model: 'm', answers: { ok: { type: 'noul', noul: 0.9 } }, usage: { input_tokens: 5 } }), { status: status(zipped) });
    };
    const result = await callJev({ state: { text: 'é' }, questions: { ok: { type: 'noul' } }, timeoutMs: 1000, fetchImpl, env: { TYPESAFE_AI_API_KEY: 'k' } });
    assert.equal(result.answers.ok.noul, 0.9);
    return sent;
  };
  assert.deepEqual(await ask(), ['gzip']);
  assert.deepEqual(await ask((zipped) => (zipped ? 415 : 200)), ['gzip', 'plain']);
  await assert.rejects(ask(() => 500), /HTTP 500/);
});

test('code that may already do the job is found across languages', () => {
  const { dir } = makeRepo({
    files: {
      'src/billing/invoice-export.ts': 'export async function exportWeeklyCustomerReport(accountId: string) { return []; }\n',
      'src/jobs/friday-scheduler.py': 'def schedule_friday_report(account_id):\n    return True\n',
    },
  });
  const paths = findReuseCandidates({ repoRoot: dir, query: 'Build a new weekly customer report scheduler and export job' }).map((h) => h.path);
  assert.deepEqual(paths.sort(), ['src/billing/invoice-export.ts', 'src/jobs/friday-scheduler.py']);
  assert.equal(discover({ repo: dir, query: 'weekly customer report' }).reuseCandidates[0].path, 'src/billing/invoice-export.ts');
});

test('an untouched list that should name the new entry is found', () => {
  const names = ['primary', 'thumbnail', 'archive'].map((n) => `${n}AttachmentOfRecord`);
  const model = (list) => `model Asset {\n  id String @id\n${list.map((n) => `  ${n} Record[]\n`).join('')}}\n`;
  const { dir, git } = makeRepo({ files: { 'src/model.prisma': model(names), 'src/owner-links.ts': `export const OWNER_LINKS = [\n${names.map((n) => `  "${n}",\n`).join('')}] as const;\n` } });
  put(dir, { 'src/model.prisma': model([...names, 'previewAttachmentOfRecord']) });
  const { siblingRegistries } = buildDiffContextGraph({ repoRoot: dir, diffText: `${git('diff', 'HEAD')}\n` });
  assert.deepEqual(siblingRegistries.map((r) => [r.path, r.addedIdentifier]), [['src/owner-links.ts', 'previewAttachmentOfRecord']]);
});

const OBJECTION = { id: 'obj-1', severity: 'major', category: 'reuse_existing', file: 'a.js', line: 1, title: 'Exists already', concern: 'c', suggestedAlternative: 's' };
const CHALLENGE = { verdict: 'CHALLENGE', objections: [OBJECTION] };

test('a plan is argued about until both agree, and the agreement is kept', async () => {
  const { dir } = makeRepo();
  const contract = join(dir, '.git/counsel/csv/contract.json');
  const seen = {};
  const round = (answer, more) => debate({ repo: dir, task: 'csv', runReviewer: reviewer(answer, seen), ...more });
  const first = await round(CHALLENGE, { goal: 'Export the table', proposal: 'Write a new class', decisions: ['Owner: must work offline'] });
  assert.deepEqual([first.action, first.round, first.remainingRounds, first.objections.length, existsSync(contract)], ['revise', 1, 2, 1, false]);
  await assert.rejects(round(PASS), /changed proposal, or a rebuttal/);

  const second = await round({ verdict: 'AGREED' }, { proposal: 'Use write_csv', rebuttal: 'obj-1: done' });
  assert.deepEqual([second.action, seen.question.goal, seen.question.priorRounds.length, seen.question.rebuttal], ['agreed', 'Export the table', 1, 'obj-1: done']);
  const saved = JSON.parse(readFileSync(contract, 'utf8'));
  assert.deepEqual([saved.goal, saved.agreedPlan, saved.decisions], ['Export the table', 'Use write_csv', [{ source: 'Owner', text: 'must work offline' }]]);

  const never = async () => assert.fail('the debate is over');
  const again = await debate({ repo: dir, task: 'csv', proposal: 'Something else', runReviewer: never });
  assert.deepEqual([again.action, again.agreedPlan], ['agreed', 'Use write_csv']);
  assert.equal((await round(CHALLENGE, { goal: 'New goal', proposal: 'p', reset: true })).round, 1);
  assert.equal(existsSync(contract), false, 'starting over drops the old agreement');
});

test('a debate ends with the owner after three rounds, and a missing reviewer never agrees', async () => {
  const { dir } = makeRepo();
  const round = (answer) => debate({ repo: dir, task: 't', goal: 'g', proposal: 'p', runReviewer: reviewer(answer) });
  assert.equal((await round({ executed: false, error: 'no login' })).action, 'verifier_unavailable');
  assert.deepEqual([(await round(CHALLENGE)).action, (await round(CHALLENGE)).action, (await round(CHALLENGE)).action], ['revise', 'revise', 'escalate_human']);
  const late = await round({ verdict: 'AGREED' });
  assert.deepEqual([late.action, late.objections.length], ['escalate_human', 1]);
  assert.equal((await debate({ repo: dir, task: 'ask', goal: 'g', proposal: 'p', runReviewer: reviewer({ verdict: 'ESCALATE_HUMAN', humanQuestion: 'A or B?' }) })).detail, 'A or B?');
  await assert.rejects(debate({ repo: dir, task: 'x', proposal: 'p' }), /needs the goal/);
  await assert.rejects(debate({ repo: '/', goal: 'g', proposal: 'p' }), /Not a Git repository/);
});

test('a review gets the agreed goal and plan, and approves exactly the commit it read', async () => {
  const { dir, git, head } = makeBranch();
  await debate({ repo: dir, task: 'feature', goal: 'Return 2', proposal: 'Change a', decisions: [{ source: 'Owner', text: 'Keep the name' }], runReviewer: reviewer({ verdict: 'AGREED' }) });
  const seen = {};
  const sentBack = await review(dir, { verdict: 'CHANGES_NEEDED', findings: [FINDING] }, { goal: '' }, seen);
  assert.deepEqual([sentBack.action, sentBack.approved, sentBack.contractUsed, readApprovedHead(dir)], ['revise', false, true, null]);
  const { originalGoal, planText, decisions, diff: read } = seen.question;
  assert.deepEqual([originalGoal, planText, decisions.length], ['Return 2', 'Change a', 1]);
  assert.match(read, /\+export const a = 2/);

  const passed = await review(dir, PASS, { goal: '', rebuttal: 'not a bug' }, seen);
  assert.deepEqual([passed.action, passed.approved, passed.round, passed.reviewed], ['proceed', true, 2, `origin/main...${head.slice(0, 8)}`]);
  assert.deepEqual([seen.question.priorRounds.length, seen.question.rebuttal], [1, 'not a bug']);
  assert.equal(readApprovedHead(dir).headSha, git('rev-parse', 'HEAD'));
});

test('only a clear pass approves', async () => {
  const { dir } = makeBranch();
  const result = async (answer) => {
    const { action, approved } = await review(dir, answer);
    assert.equal(Boolean(approved), Boolean(readApprovedHead(dir)));
    return action;
  };
  assert.equal(await result({ executed: false, error: 'usage limit' }), 'verify_failed');
  assert.equal(await result({ verdict: 'CHANGES_NEEDED', findings: [] }), 'revise', 'it says no without saying why');
  assert.equal(await result({ verdict: 'CHANGES_NEEDED', findings: null }), 'revise');
  assert.equal(await result({ verdict: 'ERROR' }), 'verify_failed');
  assert.equal(await result({ verdict: 'CHANGES_NEEDED', findings: [{ ...FINDING, severity: 'minor' }] }), 'proceed', 'small remarks do not hold it back');
});

test('a later review that finds a problem takes the approval back', async () => {
  const { dir } = makeBranch();
  assert.equal((await review(dir)).approved, true);
  assert.equal((await review(dir, { verdict: 'CHANGES_NEEDED', findings: [FINDING] }, { task: 'second look' })).action, 'revise');
  assert.equal(readApprovedHead(dir), null);
});

test('the result says what was not reviewed', async () => {
  const { dir, git } = makeBranch();
  put(dir, { 'b.js': 'new' });
  const seen = {};
  const result = await review(dir, PASS, { mode: 'working' }, seen);
  assert.match(result.uncommitted, /Commit them first/);
  assert.doesNotMatch(seen.question.diff, /b\.js/);
  assert.equal(result.approved, true, 'the commit itself was read in full');
  git('switch', '-q', 'main');
  assert.deepEqual([(await review(dir)).action, (await review(dir)).detail], ['empty', 'Uncommitted changes were not reviewed. Commit them first.']);
  await assert.rejects(review(dir, PASS, { range: 'HEAD~1..HEAD' }), /pass base/);
  await assert.rejects(review(dir, PASS, { mode: 'staged' }), /pass base/);
  await assert.rejects(review(dir, PASS, { base: 'nothing' }), /"nothing" is not a commit/);
});

test('a review that starts too late approves nothing', async () => {
  const { dir, commit } = makeBranch();
  commit({ 'a.js': 'export const a = 3;\n' });
  const late = await review(dir, PASS, { base: 'HEAD~1' });
  assert.deepEqual([late.action, late.approved, readApprovedHead(dir)], ['proceed', false, null]);
  assert.match(late.detail, /start the review at origin\/main/);
  const seen = {};
  assert.equal((await review(dir, PASS, { base: 'origin/main' }, seen)).approved, true);
  assert.deepEqual([seen.question.fullAudit, seen.question.priorRounds], [true, []], 'nothing is built on the short one');

  const alone = makeRepo();
  alone.commit({ 'a.js': '2' });
  alone.commit({ 'a.js': '3' });
  assert.equal((await review(alone.dir, PASS, { base: 'HEAD~1' })).approved, false, 'nothing was ever published, so all of it is new');
  assert.equal((await review(alone.dir)).approved, true);
});

test('only generated files: approved without a reviewer', async () => {
  const { dir, git, commit } = makeRepo({ remote: true });
  git('switch', '-qc', 'lock');
  commit({ 'package-lock.json': '{"a":1}' });
  const result = await diff({ repo: dir, runReviewer: async () => assert.fail('nothing to read') });
  assert.deepEqual([result.action, result.approved], ['proceed', true]);
});

test('the reviewer is told how to look, and how to re-check', () => {
  const about = { goal: 'Short', originalGoal: 'Exact goal', planText: 'Exact plan', diff: '+x = 1', contextGraph: { sourceFiles: ['a.js'] } };
  const first = buildReviewPrompt(about);
  for (const part of [/Exact goal/, /Exact plan/, /Was it done the right way/, /What Most Reviews Miss/, /Diff to Verify[\s\S]*\+x = 1/]) assert.match(first, part);
  const again = buildReviewPrompt({ ...about, incrementalDiff: '+x = 2', prevRoundHeadSha: 'abc', round: 2, priorRounds: [{ round: 1, verdict: 'CHANGES_NEEDED', findings: [FINDING] }] });
  for (const part of [/Re-Verification Round 2/, /Do NOT move goalposts/, /Incremental Fix Diff[\s\S]*\+x = 2/, /Loses the last row/]) assert.match(again, part);
  assert.match(buildReviewPrompt({ ...about, diff: 'x'.repeat(130_000) }), /DIFF CLIPPED[\s\S]*a\.js/);
  const plan = buildPlanPrompt({ goal: 'g', proposal: 'p', round: 2, maxRounds: 3, priorRounds: [{ round: 1, verdict: 'CHALLENGE', proposal: 'old', objections: [OBJECTION] }], rebuttal: 'changed' });
  for (const part of [/Round 2\/3/, /Exists already/, /changed/]) assert.match(plan, part);
});

/** A folder with stand-ins for the reviewers' programs, and this Node. */
function programs(scripts) {
  const dir = folder('programs');
  for (const [name, script] of Object.entries(scripts)) {
    put(dir, { [`${name}.mjs`]: script, [name]: `#!/bin/sh\nexec "${process.execPath}" "${join(dir, name)}.mjs" "$@"\n` });
    chmodSync(join(dir, name), 0o755);
  }
  return dir;
}
const cli = async (args, { path = '', input = '' } = {}) => {
  const { status, stdout, stderr } = await run(process.execPath, [resolve('bin/counsel.mjs'), ...args], { input, env: { ...process.env, PATH: `${path}:${process.env.PATH}` } });
  return { status, stderr, out: stdout.startsWith('{') && !stdout.startsWith('{"jsonrpc') ? JSON.parse(stdout) : stdout };
};

test('the command line runs a real reviewer process, and moves to the next one when the first fails', async () => {
  const { dir } = makeBranch();
  const path = programs({
    claude: "console.log(JSON.stringify({ is_error: true, api_error: 'usage_limit_reached', result: 'Weekly limit' })); process.exit(1);",
    codex: `import { writeFileSync } from 'node:fs';
      let prompt = ''; for await (const c of process.stdin) prompt += c;
      const ok = process.env.COUNSEL_REVIEWER === '1' && prompt.includes('+export const a = 2') && process.argv.includes('read-only');
      writeFileSync(process.argv[process.argv.indexOf('--output-last-message') + 1], 'Here it is: ' + JSON.stringify({ verdict: ok ? 'PASS' : 'CHANGES_NEEDED', summary: 'read', findings: [] }));`,
  });
  const passed = await cli(['diff', '--repo', dir, '--task', 'feature', '--goal', 'g', '--pre-pr'], { path });
  assert.equal(passed.status, 0, passed.stderr);
  assert.deepEqual([passed.out.action, passed.out.approved, passed.out.backend], ['proceed', true, 'codex']);
  assert.match(passed.out.fallbackFrom[0].error, /usage_limit_reached.*Weekly limit/);

  const failed = await cli(['diff', '--repo', dir, '--verifier', 'claude'], { path });
  assert.deepEqual([failed.status, failed.out.action], [2, 'verify_failed']);
  assert.match((await cli(['diff', '--repo', dir, '--verifier', 'gemini'], { path })).out.error, /Unknown reviewer/);
});

test('the command line explains itself, and counts what Counsel did', async () => {
  assert.match((await cli(['--help'])).out, /counsel install[\s\S]*counsel diff/);
  const wrong = await cli(['guard', 'status']);
  assert.deepEqual([wrong.status, /Unknown command "guard"/.test(wrong.stderr)], [1, true]);
  assert.equal((await cli(['discover'])).status, 1);
  put(HOME, {
    '.config/counsel/record.jsonl': `${[['deny'], ['warn'], ['held']].map(([verdict]) => JSON.stringify({ ts: new Date().toISOString(), hook: 'PreToolUse', verdict })).join('\n')}\n{"ts":"2020-01-01","hook":"PreToolUse","verdict":"deny"}\n`,
    '.cache/counsel/calls.jsonl': `${JSON.stringify({ ts: new Date().toISOString(), ms: 100, tokens: 1_000_000 })}\n{"cut`,
  });
  const { out } = await cli(['stats']);
  assert.deepEqual([out.stopped, out.warned, out.heldBack, out.liveChecks, out.averageMs, out.costUsd], [1, 1, 1, 1, 100, 0.042]);
});

test('the same reviews work as an MCP server, also with arguments older agents still send', async () => {
  const { dir } = makeRepo({ files: { 'export.py': 'def export_csv(rows):\n    return 1\n' } });
  const call = (id, name, args) => ({ id, method: 'tools/call', params: { name, arguments: args } });
  const input = [
    { id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26' } }, { method: 'notifications/initialized' }, { id: 2, method: 'tools/list' },
    call(3, 'counsel_discover', { query: 'export csv', repo: dir, task: null }), call(4, 'counsel_diff', { repo: dir, prePr: true, base: 'main', skipCache: true }), call(5, 'counsel_plan', {}), { id: 6, method: 'nope' },
  ].map((m) => JSON.stringify({ jsonrpc: '2.0', ...m })).join('\n');
  const { status, out } = await cli(['mcp', '--repo', dir], { input: `${input}\nnot json\n` });
  assert.equal(status, 0);
  const replies = out.trim().split('\n').map((line) => JSON.parse(line));
  const textOf = (id) => replies.find((r) => r.id === id).result.content[0].text;
  assert.deepEqual(replies.find((r) => r.id === 2).result.tools.map((t) => t.name), ['counsel_discover', 'counsel_debate', 'counsel_diff']);
  assert.equal(JSON.parse(textOf(3)).reuseCandidates[0].path, 'export.py');
  assert.equal(JSON.parse(textOf(4)).action, 'empty');
  assert.match(textOf(5), /Unknown tool: counsel_plan/);
  assert.deepEqual([replies.find((r) => r.id === 6).error.code, replies.at(-1).error.code, replies.length], [-32601, -32700, 7]);
});
