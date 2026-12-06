import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { validateJevResponse } from '../src/jev.mjs';
import { buildDiffContextGraph, findReuseCandidates } from '../src/discover.mjs';
import { budget, diff, discover, plan, routeDiffAnswers, routePlanAnswers } from '../src/counsel.mjs';
import { buildDiffQuestions, buildPlanQuestions } from '../src/questions.mjs';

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
  assert.equal(replies[1].result.tools.length, 4);
  const discOut = JSON.parse(replies[2].result.content[0].text);
  assert.ok(discOut.reuseCandidates.some((c) => c.path === 'export.py'));
});
