import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { callJev, validateJevResponse } from '../src/jev.mjs';
import { buildDiffContextGraph, findReuseCandidates } from '../src/discover.mjs';
import { budget, debate, diff, discover, getContract, plan, readApprovedHead, routeDiffAnswers, routePlanAnswers } from '../src/counsel.mjs';
import { readAuditRecords } from '../src/guard-config.mjs';
import { analyzeShellCommand, evaluatePreToolUse, installHooks } from '../src/hook.mjs';
import { buildDiffQuestions, buildPlanQuestions } from '../src/questions.mjs';
import { buildPlanDebatePrompt, buildVerifierPrompt, extractErrorSummary, resolveModelForBackend } from '../src/verifier.mjs';

// Reviews are recorded in the home folder, so tests never touch the real one.
process.env.HOME = mkdtempSync(resolve('.test-scratch-home-'));
process.on('exit', () => rmSync(process.env.HOME, { recursive: true, force: true }));

function makeTempRepo(t) {
  const dir = mkdtempSync(join(tmpdir(), 'counsel-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const git = (...args) =>
    execFileSync('git', ['-c', 'core.hooksPath=/dev/null', ...args], {
      cwd: dir,
      encoding: 'utf8',
    });
  git('init', '-q');
  git('config', 'user.email', 'test@example.org');
  git('config', 'user.name', 'Test User');
  return { dir, git };
}

function mockPlanAnswers(overrides = {}) {
  const base = {
    why_clarity: { type: 'choice', choice: 'clear_and_grounded', confidence: 0.95 },
    reuse_existing: { type: 'choice', choice: 'reuses_or_novel', confidence: 0.95 },
    over_engineering: { type: 'score', score: 0.2, maxScore: 4, confidence: 0.95 },
    ask_human_first: { type: 'noul', noul: 0.1 },
  };
  return { ...base, ...overrides };
}

function mockDiffAnswers(overrides = {}) {
  const base = {
    intent_alignment: { type: 'choice', choice: 'aligned', confidence: 0.95 },
    wheel_reinvention: { type: 'noul', noul: 0.05 },
    over_engineering: { type: 'score', score: 0.2, maxScore: 4, confidence: 0.95 },
    bug_risk: { type: 'score', score: 0.2, maxScore: 4, confidence: 0.95 },
    security_risk: { type: 'score', score: 0.0, maxScore: 4, confidence: 0.99 },
    cross_file_regression_risk: { type: 'score', score: 0.1, maxScore: 4, confidence: 0.95 },
    needs_deep_verify: { type: 'noul', noul: 0.1 },
  };
  return { ...base, ...overrides };
}

test('validateJevResponse enforces strict schema on choice, score, and noul', () => {
  const q = buildPlanQuestions([{ source: 'Owner', text: 'Keep offline' }]);
  const valid = {
    model: 'jev-1.14.0',
    usage: { input_tokens: 420, output_tokens: 10 },
    answers: {
      why_clarity: { type: 'choice', choice: 'clear_and_grounded', confidence: 0.9, probabilities: { clear_and_grounded: 0.92, ambiguous_premise: 0.04, contradicts_decision: 0.02, speculative_unneeded: 0.02 } },
      reuse_existing: { type: 'choice', choice: 'reuses_or_novel', confidence: 0.9, probabilities: { reuses_or_novel: 0.94, likely_duplicates_existing: 0.03, unclear: 0.03 } },
      over_engineering: { type: 'score', score: 0.4, confidence: 0.85, probabilities: { 0: 0.7, 1: 0.25, 2: 0.05, 3: 0, 4: 0 } },
      ask_human_first: { type: 'noul', noul: 0.12 },
      decision_0: { type: 'choice', choice: 'consistent', confidence: 0.95, probabilities: { consistent: 0.97, conflict: 0.01, unclear: 0.01, unrelated: 0.01 } },
    },
  };
  const out = validateJevResponse(valid, q);
  assert.equal(out.inputTokens, 420);
  assert.equal(out.answers.ask_human_first.noul, 0.12);

  // Reject invented choice value
  const bad = structuredClone(valid);
  bad.answers.decision_0.choice = 'invented';
  assert.throws(() => validateJevResponse(bad, q));
});

test('Ponytail v2 Reuse-First Radar finds existing helpers across languages', (t) => {
  const { dir, git } = makeTempRepo(t);
  mkdirSync(join(dir, 'src', 'billing'), { recursive: true });
  mkdirSync(join(dir, 'src', 'jobs'), { recursive: true });
  writeFileSync(
    join(dir, 'src', 'billing', 'invoice-export.ts'),
    'export async function exportWeeklyCustomerReport(accountId: string) { return []; }\n',
  );
  writeFileSync(
    join(dir, 'src', 'jobs', 'friday-scheduler.py'),
    'def schedule_friday_report(account_id):\n    return True\n',
  );
  git('add', '.');
  git('commit', '-qm', 'seed');

  const hits = findReuseCandidates({
    repoRoot: dir,
    query: 'Build a new weekly customer report scheduler and export job',
  });
  assert.ok(hits.length >= 2, `Expected >=2 reuse hits, got ${hits.length}`);
  const paths = hits.map((h) => h.path);
  assert.ok(paths.includes('src/billing/invoice-export.ts'));
  assert.ok(paths.includes('src/jobs/friday-scheduler.py'));
});

test('Sibling Registry Detector catches missing registration in untouched files', (t) => {
  const { dir, git } = makeTempRepo(t);
  mkdirSync(join(dir, 'src', 'schema'), { recursive: true });
  mkdirSync(join(dir, 'src', 'storage'), { recursive: true });

  writeFileSync(
    join(dir, 'src', 'schema', 'model.prisma'),
    [
      'model Asset {',
      '  id String @id',
      '  primaryAttachmentOfRecord Record[]',
      '  thumbnailAttachmentOfRecord Record[]',
      '  archiveAttachmentOfRecord Record[]',
      '}',
    ].join('\n') + '\n',
  );
  writeFileSync(
    join(dir, 'src', 'storage', 'owner-links.ts'),
    [
      'export const OWNER_LINKS = [',
      '  "primaryAttachmentOfRecord",',
      '  "thumbnailAttachmentOfRecord",',
      '  "archiveAttachmentOfRecord",',
      '] as const;',
    ].join('\n') + '\n',
  );
  git('add', '.');
  git('commit', '-qm', 'initial');

  // Add new relation in model.prisma WITHOUT updating owner-links.ts
  writeFileSync(
    join(dir, 'src', 'schema', 'model.prisma'),
    [
      'model Asset {',
      '  id String @id',
      '  primaryAttachmentOfRecord Record[]',
      '  thumbnailAttachmentOfRecord Record[]',
      '  archiveAttachmentOfRecord Record[]',
      '  previewAttachmentOfRecord Record[]',
      '}',
    ].join('\n') + '\n',
  );

  const patch = git('diff', 'HEAD');
  const graph = buildDiffContextGraph({ repoRoot: dir, diffText: patch });
  assert.equal(graph.siblingRegistries.length, 1);
  assert.equal(graph.siblingRegistries[0].path, 'src/storage/owner-links.ts');
  assert.equal(graph.siblingRegistries[0].addedIdentifier, 'previewAttachmentOfRecord');
  assert.ok(graph.siblingRegistries[0].presentSiblings.length >= 2);
});

test('Plan and Diff routing handles reuse, clarify, decision conflicts, and selective Stage 3 verify', () => {
  const decisions = [{ source: 'Slack #eng', text: 'Keep exports offline.' }];

  assert.equal(
    routePlanAnswers(mockPlanAnswers({ reuse_existing: { type: 'choice', choice: 'likely_duplicates_existing', confidence: 0.9 } }), []).action,
    'reuse_existing',
  );
  // Silent mode (default) NEVER stalls unattended workflows on routine ambiguity
  assert.equal(
    routePlanAnswers(mockPlanAnswers({ ask_human_first: { type: 'noul', noul: 0.82 } }), []).action,
    'proceed',
  );
  assert.equal(
    routePlanAnswers(mockPlanAnswers({ ask_human_first: { type: 'noul', noul: 0.82 } }), [], { interactionMode: 'silent' }).askUserAllowed,
    false,
  );
  // Interactive mode (opt-in) surfaces clarifying questions when the user invited them
  assert.equal(
    routePlanAnswers(mockPlanAnswers({ ask_human_first: { type: 'noul', noul: 0.82 } }), [], { interactionMode: 'interactive' }).action,
    'clarify',
  );
  assert.equal(
    routePlanAnswers(mockPlanAnswers({ decision_0: { type: 'choice', choice: 'conflict', confidence: 0.9 } }), decisions).action,
    'revise',
  );

  // Clean diff skips Stage 3 verifier
  const cleanRoute = routeDiffAnswers(mockDiffAnswers(), [], { siblingRegistries: [], reuseCandidates: [] });
  assert.equal(cleanRoute.action, 'proceed');
  assert.equal(cleanRoute.shouldVerify, false);

  // High bug risk triggers Stage 3 verifier
  const riskyRoute = routeDiffAnswers(
    mockDiffAnswers({ bug_risk: { type: 'score', score: 2.6, maxScore: 4, confidence: 0.9 } }),
    [],
    { siblingRegistries: [], reuseCandidates: [] },
  );
  assert.equal(riskyRoute.action, 'verify');
  assert.equal(riskyRoute.shouldVerify, true);

  // Untouched sibling registry automatically triggers Stage 3 verifier
  const siblingRoute = routeDiffAnswers(
    mockDiffAnswers(),
    [],
    { siblingRegistries: [{ path: 'src/storage/owner-links.ts', lineRange: '1-5' }], reuseCandidates: [] },
  );
  assert.equal(siblingRoute.shouldVerify, true);
});

test('End-to-end cache, budget, selective verifier integration, and MCP JSON-RPC protocol', async (t) => {
  const { dir, git } = makeTempRepo(t);
  writeFileSync(join(dir, 'AGENTS.md'), '# Repo rules\nKeep modules lean.\n');
  writeFileSync(join(dir, 'export.py'), 'def export_csv(rows):\n    return ",".join(rows)\n');
  git('add', '.');
  git('commit', '-qm', 'base');

  // 1. Discover works offline at $0.00
  const disc = discover({ repo: dir, query: 'export csv rows' });
  assert.ok(disc.reuseCandidates.some((c) => c.path === 'export.py'));

  // 2. Plan + SHA-256 cache hit
  let calls = 0;
  const mockEval = async ({ questions }) => {
    calls += 1;
    const isPlan = Object.hasOwn(questions, 'why_clarity');
    return {
      model: 'jev-fixture',
      inputTokens: 300,
      outputTokens: 0,
      costUsd: 0.000013,
      latencyMs: 55,
      answers: isPlan ? mockPlanAnswers() : mockDiffAnswers(),
    };
  };

  const p1 = await plan({ repo: dir, task: 'csv-1', goal: 'Add header option', proposal: 'Add header flag to export_csv', evaluate: mockEval });
  assert.equal(p1.action, 'proceed');
  assert.equal(p1.cached, false);

  const p2 = await plan({ repo: dir, task: 'csv-1', goal: 'Add header option', proposal: 'Add header flag to export_csv', evaluate: mockEval });
  assert.equal(p2.cached, true);
  assert.equal(p2.chargedCalls, 0);
  assert.equal(calls, 1);
  const quick = await debate({ repo: dir, task: 'csv-2', goal: 'Add header option', proposal: 'Add header flag to export_csv', forceDebate: false, evaluate: mockEval });
  assert.equal(quick.fastPassed, true);
  await plan({ repo: dir, task: 'csv-3', goal: 'Add header option', proposal: 'Write a second exporter', evaluate: async () => ({ ...(await mockEval({ questions: { why_clarity: 1 } })), answers: mockPlanAnswers({ reuse_existing: { type: 'choice', choice: 'likely_duplicates_existing', confidence: 0.95 } }) }) });
  const plans = readAuditRecords().filter((r) => r.hook === 'Plan' && r.repo === dir);
  assert.deepEqual(plans.map((r) => [r.task, r.action]), [['csv-1', 'proceed'], ['csv-2', 'agreed'], ['csv-3', 'reuse_existing']], 'one row per check, none for a cached answer');
  assert.equal(plans[2].objections[0].category, 'reuse');
  assert.ok(plans[2].objections[0].guidance);

  // 3. Diff triggers selective verifier ONLY when flagged
  writeFileSync(join(dir, 'export.py'), 'def export_csv(rows, header=None):\n    return ",".join(rows)\n');
  let verifierRuns = 0;
  const dClean = await diff({
    repo: dir,
    task: 'csv-1',
    goal: 'Add header option',
    verifier: 'claude',
    evaluate: mockEval,
    runVerifier: async () => {
      verifierRuns += 1;
      return { executed: true, backend: 'claude', verdict: 'PASS', summary: 'ok', findings: [] };
    },
  });
  assert.equal(dClean.action, 'proceed');
  assert.equal(verifierRuns, 0, 'Clean diff must NOT burn Stage 3 verifier spend');

  const dRisky = await diff({
    repo: dir,
    task: 'csv-1',
    goal: 'Add header option',
    verifier: 'claude',
    skipCache: true,
    evaluate: async () => ({
      model: 'jev-fixture',
      inputTokens: 320,
      outputTokens: 0,
      costUsd: 0.000013,
      latencyMs: 60,
      answers: mockDiffAnswers({ bug_risk: { type: 'score', score: 2.9, maxScore: 4, confidence: 0.9 } }),
    }),
    runVerifier: async () => {
      verifierRuns += 1;
      return {
        executed: true,
        backend: 'claude',
        verdict: 'CHANGES_NEEDED',
        summary: 'header parameter ignored',
        findings: [
          {
            severity: 'major',
            category: 'bug',
            file: 'export.py',
            line: 1,
            title: 'header argument is unused',
            trigger: 'Calling export_csv(rows, header="a,b")',
            wrongOutcome: 'Header row is never emitted',
            minimalFix: 'Prepend header when provided',
          },
        ],
      };
    },
  });
  assert.equal(verifierRuns, 1);
  assert.equal(dRisky.action, 'revise');
  assert.equal(dRisky.verification.findings.length, 1);
  assert.match(dRisky.receiptMarkdown, /header argument is unused/);

  // 4. Budget report tracks exact counts
  const rep = budget({ repo: dir, task: 'csv-1' });
  assert.equal(rep.jevCalls, 3);
  assert.equal(rep.verifierRuns, 1);

  // 5. MCP stdio JSON-RPC server exposes all 4 tools & executes counsel_discover live
  const bin = resolve('bin/counsel.mjs');
  const messages = [
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26' } },
    { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'counsel_discover', arguments: { query: 'export csv', repo: dir } } },
  ].map((m) => JSON.stringify(m)).join('\n') + '\n';

  const proc = spawnSync(process.execPath, [bin, 'mcp', '--repo', dir, '--verifier', 'none'], {
    input: messages,
    encoding: 'utf8',
  });
  assert.equal(proc.status, 0, proc.stderr);
  const replies = proc.stdout.trim().split('\n').map((l) => JSON.parse(l));
  assert.equal(replies[1].result.tools.length, 8);
  assert.ok(replies[1].result.tools.some((t) => t.name === 'counsel_debate'));
  assert.ok(replies[1].result.tools.some((t) => t.name === 'counsel_guard_status'));
  assert.ok(replies[1].result.tools.some((t) => t.name === 'counsel_guard_appeal'));
  assert.ok(replies[1].result.tools.some((t) => t.name === 'counsel_guard_pending'));
  const discOut = JSON.parse(replies[2].result.content[0].text);
  assert.ok(discOut.reuseCandidates.some((c) => c.path === 'export.py'));
});

test('Idea-phase plan debate negotiates across rounds, locks contract, and enforces max-rounds escalation', async (t) => {
  const { dir, git } = makeTempRepo(t);
  writeFileSync(join(dir, 'csv_writer.py'), 'def write_csv(file, headers, rows):\n    pass\n');
  git('add', '.');
  git('commit', '-qm', 'base');

  const seenRounds = [];
  const mockReviewer = async ({ round, proposal, rebuttal, priorRounds, reuseCandidates }) => {
    seenRounds.push({ round, proposal, rebuttal, priorCount: priorRounds.length, reuseCount: reuseCandidates.length });
    if (round === 1) {
      return {
        executed: true,
        backend: 'codex',
        model: 'codex-default',
        latencyMs: 1200,
        verdict: 'CHALLENGE',
        summary: 'Plan reinvents csv_writer.write_csv.',
        objections: [
          {
            id: 'obj-1',
            severity: 'blocker',
            category: 'reuse_existing',
            file: 'csv_writer.py',
            line: 1,
            title: 'Reuse existing write_csv',
            concern: 'csv_writer.write_csv already handles CSV formatting.',
            suggestedAlternative: 'Call csv_writer.write_csv directly from export.py.',
          },
        ],
        humanQuestion: '',
      };
    }
    return {
      executed: true,
      backend: 'codex',
      model: 'codex-default',
      latencyMs: 900,
      verdict: 'AGREED',
      summary: 'Revised plan cleanly reuses csv_writer.write_csv.',
      objections: [],
      humanQuestion: '',
    };
  };

  // Round 1 -> CHALLENGE -> action: revise
  const r1 = await debate({
    repo: dir,
    task: 'feat-csv',
    goal: 'Export table to CSV with headers',
    proposal: 'Create a brand new CsvSerializer class in csv_engine.py',
    skipJev: true,
    runDebateReviewer: mockReviewer,
  });
  assert.equal(r1.action, 'revise');
  assert.equal(r1.round, 1);
  assert.equal(r1.remainingRounds, 2);
  assert.equal(r1.objections.length, 1);
  assert.equal(getContract({ repo: dir, task: 'feat-csv' }), null);

  // Round 2 -> AGREED -> locks contract.json with original verbatim goal
  const r2 = await debate({
    repo: dir,
    task: 'feat-csv',
    proposal: 'Reuse csv_writer.write_csv directly in export.py',
    rebuttal: 'obj-1: Accepted — switching to csv_writer.write_csv.',
    skipJev: true,
    runDebateReviewer: mockReviewer,
  });
  assert.equal(r2.action, 'agreed');
  assert.equal(r2.round, 2);
  assert.equal(seenRounds[1].priorCount, 1);

  const contract = getContract({ repo: dir, task: 'feat-csv' });
  assert.ok(contract);
  assert.equal(contract.goal, 'Export table to CSV with headers');
  assert.equal(contract.agreedPlan, 'Reuse csv_writer.write_csv directly in export.py');
  assert.equal(contract.agreedBy, 'codex');

  // Escalates to human when maxRounds reached with unresolved objection
  let capReviewerCalls = 0;
  const rCap = await debate({
    repo: dir,
    task: 'feat-cap',
    goal: 'Choose sync vs async export',
    proposal: 'Make it async',
    maxRounds: 1,
    skipJev: true,
    runDebateReviewer: async () => {
      capReviewerCalls += 1;
      return {
        executed: true,
        backend: 'claude',
        verdict: 'CHALLENGE',
        summary: 'Still contested',
        objections: [
          {
            id: 'obj-1',
            severity: 'major',
            category: 'wrong_goal',
            file: '',
            line: 0,
            title: 'Sync requirement unclear',
            concern: 'Unclear whether caller expects blocking return.',
            suggestedAlternative: 'Confirm with requester.',
          },
        ],
        humanQuestion: '',
      };
    },
  });
  assert.equal(rCap.action, 'escalate_human');
  assert.equal(capReviewerCalls, 1);

  // Calling debate again after escalation (even with higher maxRounds) MUST short-circuit without calling reviewer
  const rCapAgain = await debate({
    repo: dir,
    task: 'feat-cap',
    proposal: 'Try again',
    maxRounds: 5,
    skipJev: true,
    runDebateReviewer: async () => {
      capReviewerCalls += 1;
      return { executed: true, backend: 'claude', verdict: 'AGREED', summary: 'Should not run', objections: [], humanQuestion: '' };
    },
  });
  assert.equal(rCapAgain.action, 'escalate_human');
  assert.equal(rCapAgain.alreadyFinalized, true);
  assert.equal(capReviewerCalls, 1);

  // Calling debate again after agreement MUST short-circuit without overwriting locked contract
  const rAgreedAgain = await debate({
    repo: dir,
    task: 'feat-csv',
    proposal: 'Completely different plan',
    skipJev: true,
    runDebateReviewer: async () => {
      throw new Error('Reviewer must not run after debate is already agreed');
    },
  });
  assert.equal(rAgreedAgain.action, 'agreed');
  assert.equal(rAgreedAgain.alreadyFinalized, true);
  assert.equal(getContract({ repo: dir, task: 'feat-csv' }).agreedPlan, 'Reuse csv_writer.write_csv directly in export.py');

  // Pre-PR diff STILL runs Stage 3 verifier even if Jev call budget (maxCalls) is exhausted
  writeFileSync(join(dir, 'csv_writer.py'), 'def write_csv(file, headers, rows):\n    return True\n');
  let stage3RanOnBudgetCap = false;
  const dBudget = await diff({
    repo: dir,
    task: 'feat-budget',
    goal: 'Update write_csv',
    prePr: true,
    verifier: 'claude',
    maxCalls: 0,
    evaluate: async () => {
      throw new Error('Jev must not be called when maxCalls=0');
    },
    runVerifier: async () => {
      stage3RanOnBudgetCap = true;
      return { executed: true, backend: 'claude', verdict: 'PASS', summary: 'Verified without Jev.', findings: [] };
    },
  });
  assert.equal(stage3RanOnBudgetCap, true);
  assert.equal(dBudget.action, 'proceed');

  // Pre-PR diff STILL runs Stage 3 verifier even if Stage 2 Jev throws a transient error
  let stage3RanOnJevError = false;
  const dJevErr = await diff({
    repo: dir,
    task: 'feat-jev-err',
    goal: 'Update write_csv',
    prePr: true,
    verifier: 'claude',
    evaluate: async () => {
      throw new Error('TypeSafe HTTP 503: upstream unavailable');
    },
    runVerifier: async () => {
      stage3RanOnJevError = true;
      return { executed: true, backend: 'claude', verdict: 'PASS', summary: 'Verified despite Jev 503.', findings: [] };
    },
  });
  assert.equal(stage3RanOnJevError, true);
  assert.equal(dJevErr.action, 'proceed');

  // Resetting a debate clears the previously locked contract.json
  const rReset = await debate({
    repo: dir,
    task: 'feat-csv',
    goal: 'New goal after reset',
    proposal: 'New rough plan',
    reset: true,
    skipJev: true,
    runDebateReviewer: async () => ({
      executed: true,
      backend: 'codex',
      verdict: 'CHALLENGE',
      summary: 'Needs work',
      objections: [
        {
          id: 'obj-r1',
          severity: 'major',
          category: 'flawed_design',
          file: '',
          line: 0,
          title: 'Incomplete',
          concern: 'Missing detail',
          suggestedAlternative: 'Specify file edits',
        },
      ],
      humanQuestion: '',
    }),
  });
  assert.equal(rReset.action, 'revise');
  assert.equal(getContract({ repo: dir, task: 'feat-csv' }), null);

  // Verifier failure never fake-agrees
  const rFail = await debate({
    repo: dir,
    task: 'feat-fail',
    goal: 'Test failure handling',
    proposal: 'Simple edit',
    skipJev: true,
    runDebateReviewer: async () => ({ executed: false, backend: 'gemini', error: 'missing auth' }),
  });
  assert.equal(rFail.action, 'verifier_unavailable');
});

test('Pre-PR fresh-context audit auto-loads locked contract, includes untracked files, tracks rebuttals, and surfaces verifier failures', async (t) => {
  const { dir, git } = makeTempRepo(t);
  writeFileSync(join(dir, 'csv_writer.py'), 'def write_csv(file, headers, rows):\n    pass\n');
  git('add', '.');
  git('commit', '-qm', 'base');

  // Lock contract via debate
  await debate({
    repo: dir,
    task: 'pr-csv',
    goal: 'Export table to CSV with column headers offline',
    proposal: 'Call csv_writer.write_csv in new export_helper.py',
    decisions: [{ source: 'Owner', text: 'Must run 100% offline.' }],
    skipJev: true,
    runDebateReviewer: async () => ({
      executed: true,
      backend: 'claude',
      verdict: 'AGREED',
      summary: 'Looks great.',
      objections: [],
      humanQuestion: '',
    }),
  });

  // Add a brand-new UNTRACKED file (must be included automatically in working mode!)
  writeFileSync(join(dir, 'export_helper.py'), 'def run_export(table, f):\n    return None\n');

  const verifierCalls = [];
  const d1 = await diff({
    repo: dir,
    task: 'pr-csv',
    prePr: true,
    verifier: 'claude',
    evaluate: async () => ({
      model: 'jev-fixture',
      inputTokens: 250,
      outputTokens: 0,
      costUsd: 0.00001,
      latencyMs: 50,
      answers: mockDiffAnswers(),
    }),
    runVerifier: async (args) => {
      verifierCalls.push(args);
      return {
        executed: true,
        backend: 'claude',
        verdict: 'CHANGES_NEEDED',
        summary: 'export_helper.py returns None instead of calling csv_writer.write_csv.',
        findings: [
          {
            severity: 'blocker',
            category: 'intent',
            file: 'export_helper.py',
            line: 1,
            title: 'Does not implement CSV export',
            trigger: 'Calling run_export(table, f)',
            wrongOutcome: 'Nothing written to file',
            minimalFix: 'Call write_csv(f, table.columns, table.rows)',
          },
        ],
      };
    },
  });

  assert.equal(d1.action, 'revise');
  assert.equal(d1.contractUsed, true);
  assert.equal(d1.contextSummary.sourceFiles.includes('export_helper.py'), true);
  assert.equal(verifierCalls[0].originalGoal, 'Export table to CSV with column headers offline');
  assert.equal(verifierCalls[0].planText, 'Call csv_writer.write_csv in new export_helper.py');
  assert.equal(verifierCalls[0].prePr, true);

  // Fix file and re-run Pre-PR audit -> receives priorRounds and PASSes -> action: proceed
  writeFileSync(
    join(dir, 'export_helper.py'),
    'from csv_writer import write_csv\ndef run_export(table, f):\n    write_csv(f, table.columns, table.rows)\n',
  );
  const d2 = await diff({
    repo: dir,
    task: 'pr-csv',
    prePr: true,
    verifier: 'claude',
    rebuttal: 'Implemented write_csv call in export_helper.py.',
    skipCache: true,
    evaluate: async () => ({
      model: 'jev-fixture',
      inputTokens: 260,
      outputTokens: 0,
      costUsd: 0.000011,
      latencyMs: 45,
      answers: mockDiffAnswers(),
    }),
    runVerifier: async (args) => {
      verifierCalls.push(args);
      return { executed: true, backend: 'claude', verdict: 'PASS', summary: 'Matches goal and plan.', findings: [] };
    },
  });
  assert.equal(d2.action, 'proceed');
  assert.equal(verifierCalls[1].priorRounds.length, 1);
  assert.match(d2.receiptMarkdown, /Pre-PR Fresh-Context Audit/);
  assert.match(d2.receiptMarkdown, /Locked Contract/);

  // Stage 3 failure MUST return verify_failed and surface error in receipt (never "not needed")
  const dErr = await diff({
    repo: dir,
    task: 'pr-csv',
    prePr: true,
    verifier: 'auto',
    skipCache: true,
    evaluate: async () => ({
      model: 'jev-fixture',
      inputTokens: 260,
      outputTokens: 0,
      costUsd: 0.000011,
      latencyMs: 45,
      answers: mockDiffAnswers(),
    }),
    runVerifier: async () => ({
      executed: false,
      backend: 'gemini',
      error: 'claude: usage_limit_reached | gemini: Please set an Auth method',
    }),
  });
  assert.equal(dErr.action, 'verify_failed');
  assert.match(dErr.receiptMarkdown, /FAILED/);
  assert.match(dErr.receiptMarkdown, /usage_limit_reached/);
  assert.doesNotMatch(dErr.receiptMarkdown, /Stage 3 Verifier: not needed/);
});

test('extractErrorSummary, resolveModelForBackend, and prompt builders handle edge cases cleanly', () => {
  const claudeErr = {
    stdout: JSON.stringify({ is_error: true, api_error: 'usage_limit_reached', result: 'Weekly limit reached' }),
    stderr: '',
    message: 'claude exited with code 1',
  };
  assert.match(extractErrorSummary(claudeErr), /usage_limit_reached.*Weekly limit reached/);

  const codexErr = {
    stdout: '',
    stderr: 'OpenAI Codex v0.172.0\nworkdir: /tmp\n--------\nERROR: You hit your usage limit.',
    message: 'codex exited with code 1',
  };
  assert.match(extractErrorSummary(codexErr), /hit your usage limit/);

  // Model isolation across fallback backends
  const prev = process.env.COUNSEL_VERIFIER_MODEL;
  process.env.COUNSEL_VERIFIER_MODEL = 'gpt-5.6-luna';
  try {
    assert.equal(resolveModelForBackend('openai', { requested: 'auto' }), 'gpt-5.6-luna');
    assert.equal(resolveModelForBackend('claude', { requested: 'auto' }), null);
    assert.equal(resolveModelForBackend('codex', { requested: 'auto' }), null);
    assert.equal(resolveModelForBackend('claude', { requested: 'claude', explicitModel: 'claude-sonnet-5-5' }), 'claude-sonnet-5-5');
  } finally {
    if (prev === undefined) delete process.env.COUNSEL_VERIFIER_MODEL;
    else process.env.COUNSEL_VERIFIER_MODEL = prev;
  }

  const prompt = buildVerifierPrompt({
    goal: 'Short summary',
    originalGoal: 'Exact verbatim user goal',
    planText: 'Exact agreed plan',
    diff: '+x = 1',
    prePr: true,
  });
  assert.match(prompt, /Exact verbatim user goal/);
  assert.match(prompt, /Exact agreed plan/);
  assert.match(prompt, /Was it done the right way/);

  const debatePrompt = buildPlanDebatePrompt({
    goal: 'Export CSV offline',
    proposal: 'Reuse csv_writer',
    round: 2,
    maxRounds: 3,
    priorRounds: [{ round: 1, verdict: 'CHALLENGE', proposal: 'Build new class', objections: [] }],
    rebuttal: 'Switched to csv_writer',
  });
  assert.match(debatePrompt, /Round 2\/3/);
  assert.match(debatePrompt, /Debate History/);
});

test('PreToolUse hook gates git push, gh pr create, and pull_request_create until HEAD passes Counsel review', async (t) => {
  // 1. Shell command analyzer edge cases
  assert.equal(analyzeShellCommand('git commit -m "mentions git push inside quotes"'), null);
  assert.equal(analyzeShellCommand('git push --dry-run origin main'), null);
  assert.equal(analyzeShellCommand('git push origin --delete old-branch'), null);
  assert.equal(analyzeShellCommand('git push --tags'), null);
  assert.deepEqual(analyzeShellCommand('COUNSEL_SKIP=1 git push origin feat'), { bypassed: true });

  const chained = analyzeShellCommand('git add . && git commit -m "wip" && git push origin feat', '/tmp');
  assert.equal(chained.action, 'git push');
  assert.equal(chained.chainedWithCommit, true);

  const cdPush = analyzeShellCommand('cd subrepo && git push', '/tmp');
  assert.equal(cdPush.targetDir, resolve('/tmp/subrepo'));
  assert.equal(cdPush.chainedWithCommit, false);

  // Subshell, bash -lc, env/command wrappers, and --tags with branch refspec must all be caught
  assert.equal(analyzeShellCommand('(cd subrepo && git push origin feat)', '/tmp')?.action, 'git push');
  assert.equal(analyzeShellCommand("bash -lc 'git push origin feat'", '/tmp')?.action, 'git push');
  assert.equal(analyzeShellCommand('env GIT_TRACE=1 command git push origin feat', '/tmp')?.action, 'git push');
  assert.equal(analyzeShellCommand('git push origin feat --tags', '/tmp')?.action, 'git push');
  assert.equal(analyzeShellCommand('git push --force-with-lease --tags origin feat', '/tmp')?.action, 'git push');

  // 2. End-to-end hook enforcement with real git branch + auto-base prePr diff
  const { dir, git } = makeTempRepo(t);
  writeFileSync(join(dir, 'app.py'), 'def main():\n    return 1\n');
  git('add', '.');
  git('commit', '-qm', 'init');
  git('branch', '-M', 'main');
  git('checkout', '-qb', 'feat-hook-test');
  writeFileSync(join(dir, 'app.py'), 'def main():\n    return 2\n');
  git('add', '.');
  git('commit', '-qm', 'change return value');

  // Unreviewed HEAD -> Claude/Codex git push DENIED
  const denyCodex = evaluatePreToolUse(
    { tool_name: 'exec_command', tool_input: { cmd: 'git push -u origin feat-hook-test' }, cwd: dir },
    { client: 'codex' },
  );
  assert.equal(denyCodex.hookSpecificOutput.permissionDecision, 'deny');
  assert.match(denyCodex.hookSpecificOutput.permissionDecisionReason, /counsel_diff/);

  // Unreviewed HEAD -> Antigravity run_command gh pr create DENIED
  const denyAgy = evaluatePreToolUse({
    toolCall: { name: 'run_command', args: { CommandLine: 'gh pr create --fill' } },
    cwd: dir,
  });
  assert.equal(denyAgy.decision, 'deny');
  assert.match(denyAgy.reason, /Counsel Pre-Push Gate/);

  // Unreviewed HEAD -> Antigravity single-underscore MCP tool_call & pull_request_create DENIED
  const denyAgyMcp = evaluatePreToolUse({
    toolCall: { name: 'mcp_t3-code_tool_call', args: { name: 'pull_request_create', arguments: { title: 'feat' } } },
    cwd: dir,
  });
  assert.equal(denyAgyMcp.decision, 'deny');
  const denyAgyDirectPr = evaluatePreToolUse({
    toolCall: { name: 'mcp_t3-code_pull_request_create', args: { title: 'feat' } },
    cwd: dir,
  });
  assert.equal(denyAgyDirectPr.decision, 'deny');

  // Unreviewed HEAD -> T3 tool_call pull_request_create DENIED
  const denyPrTool = evaluatePreToolUse({
    tool_name: 'mcp__t3-code__tool_call',
    tool_input: { name: 'pull_request_create', arguments: { title: 'feat' } },
    cwd: dir,
  });
  assert.equal(denyPrTool.hookSpecificOutput.permissionDecision, 'deny');

  // Chained git commit && git push DENIED even with a fake/unrelated state
  const denyChained = evaluatePreToolUse({
    tool_name: 'Bash',
    tool_input: { command: 'git commit --allow-empty -m "x" && git push' },
    cwd: dir,
  });
  assert.equal(denyChained.hookSpecificOutput.permissionDecision, 'deny');
  assert.match(denyChained.hookSpecificOutput.permissionDecisionReason, /chained commit/);

  // Run counsel diff with prePr:true (clean working tree auto-falls back to base='main'!)
  const dPass = await diff({
    repo: dir,
    task: 'feat-hook-test',
    goal: 'Return 2 from main',
    prePr: true,
    verifier: 'claude',
    evaluate: async () => ({
      model: 'jev-fixture',
      inputTokens: 150,
      outputTokens: 0,
      costUsd: 0.000006,
      latencyMs: 30,
      answers: mockDiffAnswers(),
    }),
    runVerifier: async () => ({
      executed: true,
      backend: 'claude',
      verdict: 'PASS',
      summary: 'Clean.',
      findings: [],
    }),
  });
  assert.equal(dPass.action, 'proceed');
  assert.equal(dPass.diffLabel, 'main...HEAD');

  const stamp = readApprovedHead(dir);
  assert.equal(stamp.headSha, git('rev-parse', 'HEAD').trim());

  // Now git push, gh pr create, and pull_request_create ALL PASS!
  assert.equal(
    evaluatePreToolUse({ tool_name: 'exec_command', tool_input: { cmd: 'git push' }, cwd: dir }, { client: 'codex' }),
    null,
  );
  assert.deepEqual(
    evaluatePreToolUse({ toolCall: { name: 'run_command', args: { CommandLine: 'gh pr create --fill' } }, cwd: dir }),
    { decision: 'allow' },
  );
  assert.equal(
    evaluatePreToolUse({
      tool_name: 'mcp__t3-code__tool_call',
      tool_input: { name: 'pull_request_create', arguments: {} },
      cwd: dir,
    }),
    null,
  );

  // New commit invalidates the old HEAD stamp -> push is DENIED again
  writeFileSync(join(dir, 'app.py'), 'def main():\n    return 3\n');
  git('add', '.');
  git('commit', '-qm', 'unreviewed follow-up');
  const denyAfterEdit = evaluatePreToolUse(
    { tool_name: 'Bash', tool_input: { command: 'git push' }, cwd: dir },
    { client: 'claude' },
  );
  assert.equal(denyAfterEdit.hookSpecificOutput.permissionDecision, 'deny');
});

test('installHooks idempotently wires Codex, Claude (multi-account), and Antigravity without clobbering existing hooks', (t) => {
  const fakeHome = mkdtempSync(join(tmpdir(), 'counsel-home-'));
  t.after(() => rmSync(fakeHome, { recursive: true, force: true }));

  mkdirSync(join(fakeHome, '.codex'), { recursive: true });
  mkdirSync(join(fakeHome, '.claude'), { recursive: true });
  mkdirSync(join(fakeHome, '.claude-t3', 'new-account'), { recursive: true });
  mkdirSync(join(fakeHome, '.gemini', 'config'), { recursive: true });
  const agyInstDir = join(fakeHome, '.t3', 'userdata', 'providers', 'antigravity', 'inst1', 'config');
  mkdirSync(agyInstDir, { recursive: true });
  // Pre-existing regular hooks.json in per-instance Antigravity config MUST be merged, not deleted!
  writeFileSync(
    join(agyInstDir, 'hooks.json'),
    JSON.stringify({ 'custom-user-hook': { enabled: true, PreToolUse: [] } }),
  );

  // Seed existing user hook in Codex
  writeFileSync(
    join(fakeHome, '.codex', 'hooks.json'),
    JSON.stringify({ hooks: { PreToolUse: [{ matcher: 'slack', hooks: [{ type: 'command', command: 'python3 slack.py' }] }] } }),
  );
  writeFileSync(join(fakeHome, '.codex', 'AGENTS.md'), '# Existing rule\n');

  const bin = resolve('bin/counsel.mjs');
  const r1 = installHooks({ binPath: bin, homeDir: fakeHome });
  const r2 = installHooks({ binPath: bin, homeDir: fakeHome }); // idempotent repeat

  assert.equal(r1.hooks.length, 5); // codex, claude, claude-t3/new-account, gemini/config, inst1/config (merged in-place)
  assert.equal(r2.hooks.length, 5);

  const codexHooks = JSON.parse(readFileSync(join(fakeHome, '.codex', 'hooks.json'), 'utf8'));
  assert.equal(codexHooks.hooks.PreToolUse.length, 2, 'Must preserve existing slack hook and not duplicate counsel hook');
  assert.equal(codexHooks.hooks.PreToolUse[0].matcher, 'slack');

  const agentsMd = readFileSync(join(fakeHome, '.codex', 'AGENTS.md'), 'utf8');
  assert.match(agentsMd, /# Existing rule/);
  assert.equal((agentsMd.match(/<!-- counsel:start -->/g) || []).length, 1, 'Rule block must not duplicate');

  const agyHooks = JSON.parse(
    readFileSync(join(fakeHome, '.t3', 'userdata', 'providers', 'antigravity', 'inst1', 'config', 'hooks.json'), 'utf8'),
  );
  assert.equal(agyHooks['counsel-pre-push'].enabled, true);
  assert.equal(agyHooks['custom-user-hook'].enabled, true, 'Must preserve existing per-instance Antigravity hooks');
});

test('Pre-PR re-verification passes incremental fix diff, keeps monotonic round numbers past 5 rounds, and proceeds on minor-only findings', async (t) => {
  const { dir, git } = makeTempRepo(t);
  writeFileSync(join(dir, 'app.js'), 'export const x = 1;\n');
  git('add', '.');
  git('commit', '-qm', 'base');
  git('branch', '-M', 'main');
  git('checkout', '-b', 'feat-conv');
  writeFileSync(join(dir, 'app.js'), 'export const x = 2;\n');
  git('add', 'app.js');
  git('commit', '-qm', 'round 1 change');

  const seenCalls = [];
  // Round 1: raises a major finding
  const r1 = await diff({
    repo: dir,
    task: 'feat-conv',
    base: 'main',
    prePr: true,
    verifier: 'codex',
    evaluate: async () => ({
      model: 'jev-fixture',
      inputTokens: 100,
      outputTokens: 0,
      costUsd: 0.00001,
      latencyMs: 20,
      answers: mockDiffAnswers(),
    }),
    runVerifier: async (args) => {
      seenCalls.push(args);
      return {
        executed: true,
        backend: 'codex',
        verdict: 'CHANGES_NEEDED',
        summary: 'Major issue on x=2.',
        findings: [
          {
            severity: 'major',
            category: 'bug',
            file: 'app.js',
            line: 1,
            title: 'x should be 3',
            trigger: 'import x',
            wrongOutcome: 'returns 2',
            minimalFix: 'set x = 3',
          },
        ],
      };
    },
  });
  assert.equal(r1.action, 'revise');
  assert.equal(seenCalls[0].round, 1);
  assert.equal(seenCalls[0].incrementalDiff, '');

  // Commit fix for Round 2
  writeFileSync(join(dir, 'app.js'), 'export const x = 3;\n');
  git('add', 'app.js');
  git('commit', '-qm', 'fix x to 3');

  // Round 2: returns minor-only finding -> Counsel proceeds & stamps HEAD, AND receives incremental diff!
  const r2 = await diff({
    repo: dir,
    task: 'feat-conv',
    base: 'main',
    prePr: true,
    verifier: 'codex',
    evaluate: async () => ({
      model: 'jev-fixture',
      inputTokens: 100,
      outputTokens: 0,
      costUsd: 0.00001,
      latencyMs: 20,
      answers: mockDiffAnswers(),
    }),
    runVerifier: async (args) => {
      seenCalls.push(args);
      return {
        executed: true,
        backend: 'codex',
        verdict: 'CHANGES_NEEDED',
        summary: 'Minor nit only.',
        findings: [
          {
            severity: 'minor',
            category: 'docs',
            file: 'app.js',
            line: 1,
            title: 'Consider adding JSDoc',
            trigger: 'read file',
            wrongOutcome: 'no comment',
            minimalFix: 'optional comment',
          },
        ],
      };
    },
  });
  assert.equal(r2.action, 'proceed', 'Minor-only verifier findings must not block Pre-PR proceed');
  assert.equal(seenCalls[1].round, 2);
  assert.match(seenCalls[1].incrementalDiff, /-export const x = 2;/);
  assert.match(seenCalls[1].incrementalDiff, /\+export const x = 3;/);

  const reverifyPrompt = buildVerifierPrompt({
    goal: 'Set x to 3',
    contextGraph: { sourceFiles: ['app.js'] },
    diff: 'full-diff',
    incrementalDiff: seenCalls[1].incrementalDiff,
    prevRoundHeadSha: seenCalls[1].prevRoundHeadSha,
    round: 2,
    prePr: true,
    priorRounds: [{ round: 1, verdict: 'CHANGES_NEEDED', findings: [] }],
  });
  assert.match(reverifyPrompt, /Re-Verification Round 2/i);
  assert.match(reverifyPrompt, /Do NOT move goalposts/i);
  assert.match(reverifyPrompt, /Incremental Fix Diff Since Prior Round/i);

  // Fail-closed: CHANGES_NEEDED with empty findings OR unknown/error verdict MUST NOT convert to proceed!
  const emptyChanges = await diff({
    repo: dir,
    task: 'feat-conv-failclosed',
    base: 'main',
    prePr: true,
    verifier: 'codex',
    evaluate: async () => ({
      model: 'jev-fixture',
      inputTokens: 100,
      outputTokens: 0,
      costUsd: 0.00001,
      latencyMs: 20,
      answers: mockDiffAnswers(),
    }),
    runVerifier: async () => ({
      executed: true,
      backend: 'codex',
      verdict: 'CHANGES_NEEDED',
      summary: 'Refused without populated findings array.',
      findings: [],
    }),
  });
  assert.equal(emptyChanges.action, 'revise', 'CHANGES_NEEDED with empty findings must fail closed to revise');

  const errorVerdict = await diff({
    repo: dir,
    task: 'feat-conv-failclosed',
    base: 'main',
    prePr: true,
    verifier: 'codex',
    evaluate: async () => ({
      model: 'jev-fixture',
      inputTokens: 100,
      outputTokens: 0,
      costUsd: 0.00001,
      latencyMs: 20,
      answers: mockDiffAnswers(),
    }),
    runVerifier: async () => ({
      executed: true,
      backend: 'codex',
      verdict: 'ERROR',
      summary: 'Malformed verdict.',
      findings: [],
    }),
  });
  assert.equal(errorVerdict.action, 'verify_failed', 'Unknown/error verdict must fail closed to verify_failed');
});

test('requests to TypeSafe are compressed, and sent plain when that is refused or the server is another one', async () => {
  const questions = { ok: { type: 'noul', criteria: 'Is it fine?' } };
  const answer = JSON.stringify({ model: 'm', answers: { ok: { type: 'noul', noul: 0.9 } }, usage: { input_tokens: 5 } });
  const ask = async (env, status = () => 200) => {
    const sent = [];
    const fetchImpl = async (_url, { headers, body }) => {
      const zipped = headers['Content-Encoding'] === 'gzip';
      sent.push(zipped ? 'gzip' : 'plain');
      assert.deepEqual(JSON.parse(zipped ? gunzipSync(body) : body).state, { text: 'é' });
      return new Response(answer, { status: status(zipped) });
    };
    const result = await callJev({ state: { text: 'é' }, questions, fetchImpl, env: { TYPESAFE_AI_API_KEY: 'k', ...env } });
    assert.equal(result.answers.ok.noul, 0.9);
    return sent;
  };
  assert.deepEqual(await ask({}), ['gzip']);
  assert.deepEqual(await ask({}, (zipped) => (zipped ? 415 : 200)), ['gzip', 'plain']);
  assert.deepEqual(await ask({ JEV_API_URL: 'http://localhost:1/v1' }), ['plain']);
});
