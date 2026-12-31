/**
 * Pre-PR Counsel Core Engine (v1.1.0)
 *
 * Repo-agnostic closed-loop workflow:
 *   Stage 1 (`discover` + `plan` + `debate`):
 *            Reuse-First Radar (Ponytail v2) + Why/Decision & Over-Engineering
 *            gate via TypeSafe Jev (~80ms) + bounded multi-round Idea/Plan
 *            Debate with a fresh-context read-only reasoning reviewer that
 *            locks `.git/counsel/<task>/contract.json` on agreement.
 *   Stage 2 (`diff`):
 *            Auto-loads locked contract (verbatim goal + agreed plan + decisions),
 *            builds Cross-File Context Graph (Callers + Sibling Registries +
 *            Reuse Radar + Repo Docs), and triages via TypeSafe Jev (~80ms).
 *   Stage 3 (`verifier`):
 *            Fresh-context read-only audit disregarding builder chat context:
 *            runs selectively on flagged diffs OR always when `prePr: true` /
 *            `forceVerify: true`, auditing Goal vs. Actual Implementation AND
 *            concrete bugs/cross-file omissions (with optional rebuttal rounds).
 *
 * State and SHA-256 fingerprint receipts live inside the target repo's
 * `.git/counsel/` directory — zero untracked files dirtied in the repo.
 */

import { randomUUID } from 'node:crypto';
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { callJev, DEFAULT_JEV_MODEL, sha256 } from './jev.mjs';
import {
  buildDiffContextGraph,
  collectGitDiff,
  discoverRepoDocs,
  findReuseCandidates,
  git,
  resolveDefaultBaseRef,
} from './discover.mjs';
import { collectMisses, knownMisses } from './misses.mjs';
import { liveFlags, recordOutcome, whereIs, workState } from './record.mjs';
import { buildDiffQuestions, buildPlanQuestions, QUESTION_VERSION } from './questions.mjs';
import { runPlanDebateReviewer, runScopedVerifier } from './verifier.mjs';

export const DEFAULT_MAX_CALLS_PER_TASK = 12;
export const DEFAULT_MAX_DEBATE_ROUNDS = 3;
const MAX_DIFF_STATE_CHARS = 180_000;
/** More edits than this since the last full audit, and a re-check of only the edits is no longer enough. */
const FULL_AUDIT_AFTER_LINES = 200;

function hasJevApiKey() {
  return Boolean((process.env.TYPESAFE_AI_API_KEY || process.env.TYPESAFE_API_KEY || '').trim());
}

function resolveGitRepoRoot(repo) {
  try {
    return git(repo, ['rev-parse', '--show-toplevel']).trim();
  } catch (err) {
    throw new Error(
      `Not a Git repository: "${repo}". When using Counsel as a global MCP server, always pass repo: "<absolute path to your workspace>". (${err.message})`,
    );
  }
}

function stateDirForRepo(repoRoot, task) {
  const gitDir = git(repoRoot, ['rev-parse', '--absolute-git-dir']).trim();
  const safeTask = String(task || 'default').replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 64);
  return join(gitDir, 'counsel', safeTask);
}

function readJson(filePath) {
  return JSON.parse(readFileSync(filePath, 'utf8'));
}

function readOptionalJson(filePath) {
  if (!existsSync(filePath)) return null;
  try {
    return readJson(filePath);
  } catch {
    return null;
  }
}

function readJsonl(filePath) {
  if (!existsSync(filePath)) return [];
  const rows = [];
  for (const line of readFileSync(filePath, 'utf8').split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      rows.push(JSON.parse(trimmed));
    } catch {
      // skip partial line
    }
  }
  return rows;
}

function writeAtomic(filePath, data) {
  mkdirSync(join(filePath, '..'), { recursive: true, mode: 0o700 });
  const tmp = `${filePath}.${randomUUID()}`;
  writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600 });
  renameSync(tmp, filePath);
}

function reserveCallSlot(dir, fingerprint, maxCalls) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  for (let slot = 1; slot <= maxCalls; slot += 1) {
    try {
      writeFileSync(join(dir, `call-${slot}`), fingerprint, { flag: 'wx', mode: 0o600 });
      return slot;
    } catch (err) {
      if (err.code !== 'EEXIST') throw err;
    }
  }
  return null;
}

export function normalizeDecisions(decisions = []) {
  if (!Array.isArray(decisions)) throw new Error('decisions must be an array');
  if (decisions.length > 10) throw new Error('Supply at most 10 sourced decisions.');
  return decisions.map((d, idx) => {
    if (typeof d === 'string') {
      const colon = d.indexOf(':');
      if (colon > 0) {
        return { source: d.slice(0, colon).trim(), text: d.slice(colon + 1).trim() };
      }
      return { source: `decision-${idx + 1}`, text: d.trim() };
    }
    if (!d || typeof d.source !== 'string' || !d.source.trim() || typeof d.text !== 'string' || !d.text.trim()) {
      throw new Error(`Decision at index ${idx} requires non-empty "source" and "text".`);
    }
    return { source: d.source.trim(), text: d.text.trim() };
  });
}

function mergeDecisions(base = [], extra = []) {
  const seen = new Set();
  const out = [];
  for (const d of [...base, ...extra]) {
    const key = `${d.source}::${d.text}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(d);
    if (out.length >= 10) break;
  }
  return out;
}

export function getContract({ repo = '.', task = 'default' } = {}) {
  const root = resolveGitRepoRoot(repo);
  const dir = stateDirForRepo(root, task);
  return readOptionalJson(join(dir, 'contract.json'));
}

function saveContract(dir, contract) {
  const path = join(dir, 'contract.json');
  writeAtomic(path, { version: 1, ...contract, updatedAt: new Date().toISOString() });
  return path;
}

export function readApprovedHead(repo = '.') {
  const root = resolveGitRepoRoot(repo);
  const gitDir = git(root, ['rev-parse', '--absolute-git-dir']).trim();
  return readOptionalJson(join(gitDir, 'counsel', 'approved-head.json'));
}

function resolveReviewedBaseSha(repoRoot, { base = null, range = null } = {}) {
  if (base) {
    return git(repoRoot, ['merge-base', base, 'HEAD'], { allowFail: true }).trim() || null;
  }
  if (range && /\.\.\.?HEAD$/i.test(range)) {
    const left = range.replace(/\.\.\.?HEAD$/i, '').trim() || 'HEAD';
    return git(repoRoot, ['merge-base', left, 'HEAD'], { allowFail: true }).trim() || null;
  }
  return null;
}

function isBranchRef(repoRoot, ref) {
  if (!ref || typeof ref !== 'string') return false;
  const trimmed = ref.trim();
  if (!trimmed) return false;
  const full = git(repoRoot, ['rev-parse', '--symbolic-full-name', '--verify', '--quiet', trimmed], {
    allowFail: true,
  }).trim();
  return full.startsWith('refs/heads/') || full.startsWith('refs/remotes/');
}

function baseCoversExpected(repoRoot, reviewedBaseSha, { base = null } = {}) {
  if (!reviewedBaseSha) return { covered: false, reviewedBaseIsBranch: false };
  const branch = git(repoRoot, ['rev-parse', '--abbrev-ref', 'HEAD'], { allowFail: true }).trim();
  const defaultBase = resolveDefaultBaseRef(repoRoot);
  const upstreamSha = git(repoRoot, ['rev-parse', '--verify', '--quiet', '@{u}'], { allowFail: true }).trim();
  const expectedRef =
    defaultBase && branch !== defaultBase.replace(/^origin\//, '')
      ? defaultBase
      : upstreamSha
        ? '@{u}'
        : defaultBase;
  const reviewedBaseIsBranch = isBranchRef(repoRoot, base);
  if (!expectedRef) {
    // No resolvable default branch or upstream: allow stamping only when caller supplied an
    // actual local/remote branch ref (e.g. "develop" / "origin/develop") OR reviewedBaseSha is the repo root commit.
    if (reviewedBaseIsBranch) return { covered: true, reviewedBaseIsBranch: true };
    const parent = git(repoRoot, ['rev-parse', '--verify', '--quiet', `${reviewedBaseSha}~1`], {
      allowFail: true,
    }).trim();
    return { covered: !parent, reviewedBaseIsBranch: false };
  }
  const expectedBaseSha = git(repoRoot, ['merge-base', expectedRef, 'HEAD'], { allowFail: true }).trim();
  if (!expectedBaseSha) return { covered: true, reviewedBaseIsBranch };
  if (reviewedBaseSha === expectedBaseSha) return { covered: true, reviewedBaseIsBranch };
  const ahead = git(repoRoot, ['rev-list', '--count', `${expectedBaseSha}..${reviewedBaseSha}`], {
    allowFail: true,
  }).trim();
  return { covered: ahead === '0', reviewedBaseIsBranch };
}

/** Lines changed in these files since a commit. A commit that no longer exists counts as everything changed. */
function changedLines(repoRoot, sha, files) {
  try {
    const out = git(repoRoot, ['--literal-pathspecs', 'diff', '--numstat', sha, 'HEAD', '--', ...files]);
    return out.split('\n').reduce((sum, line) => sum + (Number.parseInt(line, 10) || 0) + (Number(line.split('\t')[1]) || 0), 0);
  } catch {
    return Infinity;
  }
}

/** Approves the commit that was reviewed, even when a newer one was made in the meantime. */
function stampApprovedHead(repoRoot, headSha, info) {
  if (!headSha) return null;
  const treeSha = git(repoRoot, ['rev-parse', '--verify', `${headSha}^{tree}`], { allowFail: true }).trim();
  const gitDir = git(repoRoot, ['rev-parse', '--absolute-git-dir']).trim();
  const stampPath = join(gitDir, 'counsel', 'approved-head.json');
  const stamp = {
    version: 1,
    headSha,
    treeSha,
    ...info,
    timestamp: new Date().toISOString(),
  };
  writeAtomic(stampPath, stamp);
  return stamp;
}

/**
 * Deterministic routing for Stage 1 (Plan Challenge).
 */
export function routePlanAnswers(answers, decisions, { interactionMode = 'silent' } = {}) {
  const findings = [];

  const why = answers.why_clarity;
  const reuse = answers.reuse_existing;
  const overEng = answers.over_engineering;
  const askHuman = answers.ask_human_first.noul;

  for (let i = 0; i < decisions.length; i += 1) {
    const d = answers[`decision_${i}`];
    if (!d) continue;
    const uncertain = d.confidence < 0.6 || d.choice === 'unclear';
    if (d.choice === 'conflict' || uncertain) {
      findings.push({
        check: `decision_${i}`,
        category: 'decision_conflict',
        verdict: d.choice,
        confidence: d.confidence,
        uncertain,
        evidence: decisions[i],
        guidance:
          d.choice === 'conflict'
            ? `Proposal conflicts with [${decisions[i].source}]: "${decisions[i].text}"`
            : `Verify from code/history whether proposal preserves [${decisions[i].source}]: "${decisions[i].text}"`,
      });
    }
  }

  if (why.choice === 'contradicts_decision' || why.choice === 'speculative_unneeded') {
    findings.push({
      check: 'why_clarity',
      category: 'why',
      verdict: why.choice,
      confidence: why.confidence,
      guidance:
        why.choice === 'speculative_unneeded'
          ? 'Premise looks speculative or already solved. Double-check whether existing repo code already satisfies the request before adding code.'
          : 'Proposal contradicts a stated decision or repository rule.',
    });
  } else if (why.choice === 'ambiguous_premise' || askHuman >= 0.65) {
    findings.push({
      check: 'why_clarity',
      category: 'clarify',
      verdict: why.choice,
      confidence: why.confidence,
      askHumanProb: askHuman,
      guidance:
        interactionMode === 'interactive'
          ? 'A material ambiguity exists where two interpretations lead to different work. Ask the requester ONE concrete question before building.'
          : 'Minor ambiguity detected. Resolve silently by checking existing code, git history, or connected context and picking the safe minimal default; do not interrupt the user.',
    });
  }

  if (reuse.choice === 'likely_duplicates_existing' || (reuse.choice === 'unclear' && reuse.confidence >= 0.5)) {
    findings.push({
      check: 'reuse_existing',
      category: 'reuse',
      verdict: reuse.choice,
      confidence: reuse.confidence,
      guidance:
        reuse.choice === 'likely_duplicates_existing'
          ? 'Existing repository code in `reuseCandidates` appears to cover this job/helper. Read those files and reuse/extend instead of reinventing.'
          : 'Check whether the discovered `reuseCandidates` already satisfy part or all of this requirement.',
    });
  }

  if (overEng.score >= 1.8) {
    findings.push({
      check: 'over_engineering',
      category: 'over_engineering',
      score: overEng.score,
      confidence: overEng.confidence,
      guidance:
        'Apply the Ponytail ladder: cut single-use abstractions, wrappers, and speculative layers to the shortest working diff.',
    });
  }

  const hasDecisionConflict = findings.some((f) => f.category === 'decision_conflict' && f.verdict === 'conflict');
  const hasHighConfConflict = findings.some(
    (f) => f.category === 'decision_conflict' && f.verdict === 'conflict' && f.confidence >= 0.85,
  );
  const hasClarify =
    why.choice === 'ambiguous_premise' ||
    askHuman >= 0.65 ||
    findings.some((f) => f.category === 'decision_conflict' && f.uncertain);

  let action = 'proceed';
  if (hasDecisionConflict || why.choice === 'contradicts_decision' || why.choice === 'speculative_unneeded') {
    action = 'revise';
  } else if (reuse.choice === 'likely_duplicates_existing') {
    action = 'reuse_existing';
  } else if (overEng.score >= 2.2) {
    action = 'simplify';
  } else if (hasClarify) {
    // Silent mode NEVER stalls unattended runs on routine ambiguity!
    action = interactionMode === 'interactive' ? 'clarify' : 'proceed';
  } else if (findings.length > 0 && interactionMode === 'interactive') {
    action = 'revise';
  }

  return {
    action,
    interactionMode,
    askUserAllowed: interactionMode === 'interactive' || hasHighConfConflict,
    findings,
  };
}

/**
 * Deterministic routing for Stage 2 (Diff Gate + Selective Stage 3 Verifier Trigger).
 */
export function routeDiffAnswers(answers, decisions, contextGraph, { interactionMode = 'silent' } = {}) {
  const findings = [];
  const reasons = [];

  const intent = answers.intent_alignment;
  const wheel = answers.wheel_reinvention.noul;
  const overEng = answers.over_engineering;
  const bug = answers.bug_risk;
  const sec = answers.security_risk;
  const cross = answers.cross_file_regression_risk;
  const deepNeed = answers.needs_deep_verify.noul;

  for (let i = 0; i < decisions.length; i += 1) {
    const d = answers[`decision_${i}`];
    if (!d) continue;
    const uncertain = d.confidence < 0.6 || d.choice === 'unclear';
    if (d.choice === 'conflict' || uncertain) {
      reasons.push(`Decision [${decisions[i].source}] -> ${d.choice} (conf ${d.confidence.toFixed(2)})`);
      findings.push({
        check: `decision_${i}`,
        category: 'decision_conflict',
        verdict: d.choice,
        confidence: d.confidence,
        uncertain,
        evidence: decisions[i],
      });
    }
  }

  if (intent.choice !== 'aligned') {
    reasons.push(`Intent alignment: ${intent.choice} (conf ${intent.confidence.toFixed(2)})`);
    findings.push({
      check: 'intent_alignment',
      category: 'intent',
      verdict: intent.choice,
      confidence: intent.confidence,
    });
  }

  if (wheel >= 0.6) {
    reasons.push(`Wheel-reinvention signal: ${wheel.toFixed(2)}`);
    findings.push({
      check: 'wheel_reinvention',
      category: 'reuse',
      probability: wheel,
      candidates: contextGraph.reuseCandidates.slice(0, 4).map((c) => c.path),
    });
  }

  if (overEng.score >= 2.0) {
    reasons.push(`Over-engineering score: ${overEng.score.toFixed(2)}/4 (conf ${overEng.confidence.toFixed(2)})`);
    findings.push({
      check: 'over_engineering',
      category: 'over_engineering',
      score: overEng.score,
      confidence: overEng.confidence,
    });
  }

  if (bug.score >= 1.6) {
    reasons.push(`Bug risk: ${bug.score.toFixed(2)}/4 (conf ${bug.confidence.toFixed(2)})`);
    findings.push({ check: 'bug_risk', category: 'bug', score: bug.score, confidence: bug.confidence });
  }

  if (sec.score >= 1.4) {
    reasons.push(`Security risk: ${sec.score.toFixed(2)}/4 (conf ${sec.confidence.toFixed(2)})`);
    findings.push({ check: 'security_risk', category: 'security', score: sec.score, confidence: sec.confidence });
  }

  if (cross.score >= 1.6 || (contextGraph.siblingRegistries.length > 0 && cross.score >= 1.0)) {
    reasons.push(
      `Cross-file regression risk: ${cross.score.toFixed(2)}/4 (siblingRegistries=${contextGraph.siblingRegistries.length})`,
    );
    findings.push({
      check: 'cross_file_regression_risk',
      category: 'cross_file',
      score: cross.score,
      confidence: cross.confidence,
      siblingRegistries: contextGraph.siblingRegistries.map((r) => `${r.path}:${r.lineRange}`),
    });
  }

  const uncertainTechnical =
    (bug.score >= 1.7 && bug.confidence < 0.45) ||
    (sec.score >= 1.4 && sec.confidence < 0.45) ||
    (cross.score >= 1.5 && cross.confidence < 0.45);

  const designOrIntentFlagged =
    intent.choice !== 'aligned' || wheel >= 0.65 || overEng.score >= 2.2;

  const shouldVerify =
    bug.score >= 1.9 ||
    sec.score >= 1.9 ||
    cross.score >= 1.7 ||
    (deepNeed >= 0.9 && bug.score >= 1.75) ||
    uncertainTechnical ||
    designOrIntentFlagged ||
    contextGraph.siblingRegistries.length > 0;

  const hasDecisionConflict = findings.some((f) => f.category === 'decision_conflict' && f.verdict === 'conflict');
  const hasDecisionUnclear = findings.some((f) => f.category === 'decision_conflict' && f.uncertain);

  let action = 'proceed';
  if (hasDecisionConflict || intent.choice === 'wrong_goal') {
    action = 'revise';
  } else if (shouldVerify && !designOrIntentFlagged) {
    action = 'verify';
  } else if (hasDecisionUnclear) {
    action = interactionMode === 'interactive' ? 'clarify' : 'proceed';
  } else if (designOrIntentFlagged) {
    action = 'revise';
  } else if (shouldVerify) {
    action = 'verify';
  }

  return { action, interactionMode, shouldVerify, reasons, findings };
}

/**
 * Instant $0.00 Ponytail v2 Reuse-First scan (no Jev call, no API key needed).
 */
export function discover({ repo = '.', query, targetFiles = [], ref = null }) {
  const root = resolveGitRepoRoot(repo);
  const reuseCandidates = findReuseCandidates({
    repoRoot: root,
    query,
    ref,
    excludeFiles: targetFiles,
    maxResults: 8,
  });
  const repoDocs = discoverRepoDocs(root, targetFiles, ref);
  return {
    repoRoot: root,
    query,
    reuseCandidates,
    repoDocs: repoDocs.map((d) => ({ path: d.path, chars: d.excerpt.length })),
  };
}

/**
 * Stage 1: Fast plan check BEFORE writing code (Reuse Radar + TypeSafe Jev).
 */
export async function plan({
  repo = '.',
  task = 'default',
  goal,
  proposal,
  decisions = [],
  targetFiles = [],
  ref = null,
  interactionMode = 'silent',
  model = process.env.COUNSEL_MODEL || DEFAULT_JEV_MODEL,
  maxCalls = DEFAULT_MAX_CALLS_PER_TASK,
  skipCache = false,
  evaluate = callJev,
}) {
  if (!goal?.trim()) throw new Error('plan requires a non-empty goal.');
  if (!proposal?.trim()) throw new Error('plan requires a non-empty proposal.');

  const root = resolveGitRepoRoot(repo);
  const normDecisions = normalizeDecisions(decisions);
  const reuseCandidates = findReuseCandidates({
    repoRoot: root,
    query: `${goal} ${proposal}`,
    ref,
    excludeFiles: targetFiles,
    maxResults: 8,
  });
  const repoDocs = discoverRepoDocs(root, targetFiles, ref);

  const state = {
    stage: 'plan',
    goal: goal.trim(),
    proposal: proposal.trim(),
    targetFiles,
    decisions: normDecisions,
    reuseCandidates: reuseCandidates.map((c) => ({
      path: c.path,
      score: c.score,
      symbols: c.symbols,
    })),
    repoDocs,
  };
  const questions = buildPlanQuestions(normDecisions);
  const fingerprint = sha256({ version: QUESTION_VERSION, stage: 'plan', model, state, questions });
  const dir = stateDirForRepo(root, task);
  const receiptPath = join(dir, `plan-${fingerprint}.json`);

  if (!skipCache && existsSync(receiptPath)) {
    const cached = readJson(receiptPath);
    const routing = routePlanAnswers(cached.answers, normDecisions, { interactionMode });
    return {
      ...cached,
      interactionMode,
      action: routing.action,
      askUserAllowed: routing.askUserAllowed,
      findings: routing.findings,
      cached: true,
      chargedCalls: 0,
    };
  }

  const slot = reserveCallSlot(dir, fingerprint, maxCalls);
  if (!slot) {
    return {
      stage: 'plan',
      action: 'human_review',
      detail: `Budget cap reached (${maxCalls} Jev calls for task "${task}"). Escalate to human owner.`,
      chargedCalls: 0,
      cached: false,
    };
  }

  const jev = await evaluate({ state, questions, model });
  const routing = routePlanAnswers(jev.answers, normDecisions, { interactionMode });
  const result = {
    stage: 'plan',
    task,
    interactionMode,
    fingerprint,
    model: jev.model,
    action: routing.action,
    askUserAllowed: routing.askUserAllowed,
    findings: routing.findings,
    reuseCandidates,
    answers: jev.answers,
    inputTokens: jev.inputTokens,
    costUsd: jev.costUsd,
    latencyMs: jev.latencyMs,
    cached: false,
    chargedCalls: 1,
    timestamp: new Date().toISOString(),
  };

  writeAtomic(receiptPath, result);
  if (result.action === 'proceed') {
    const existingContract = readOptionalJson(join(dir, 'contract.json'));
    if (!existingContract || existingContract.agreedBy === 'jev-fast-pass') {
      saveContract(dir, {
        task,
        goal: goal.trim(),
        agreedPlan: proposal.trim(),
        decisions: normDecisions,
        targetFiles,
        status: 'agreed',
        agreedBy: 'jev-fast-pass',
        rounds: 1,
      });
    }
  }
  appendFileSync(
    join(dir, 'ledger.jsonl'),
    `${JSON.stringify({
      stage: 'plan',
      fingerprint,
      action: result.action,
      inputTokens: result.inputTokens,
      costUsd: result.costUsd,
      latencyMs: result.latencyMs,
      cached: false,
      timestamp: result.timestamp,
    })}\n`,
  );
  recordOutcome({ hook: 'Plan', task, action: result.action, backend: 'jev', objections: result.findings.map(({ check, category, guidance }) => ({ check, category, guidance })) }, root);
  return result;
}

/**
 * Idea-Phase Bounded Plan Debate (Before Writing Code).
 *
 * The builder submits the verbatim goal and exact concrete plan. Counsel runs
 * Reuse Radar + optional Jev fast-screen + a fresh-context read-only reasoning
 * reviewer that opens the actual repo files, challenges concrete flaws/reuse/
 * over-engineering/wrong-goal issues, and negotiates across bounded rounds
 * until AGREED (locking `.git/counsel/<task>/contract.json`) or ESCALATE_HUMAN.
 */
export async function debate({
  repo = '.',
  task = 'default',
  goal = '',
  proposal = '',
  rebuttal = '',
  decisions = [],
  targetFiles = [],
  verifier = 'auto',
  maxRounds = DEFAULT_MAX_DEBATE_ROUNDS,
  forceDebate = true,
  reset = false,
  skipJev = false,
  model = process.env.COUNSEL_MODEL || DEFAULT_JEV_MODEL,
  verifierModel = null,
  verifierEffort = process.env.COUNSEL_VERIFIER_EFFORT || 'medium',
  maxCalls = DEFAULT_MAX_CALLS_PER_TASK,
  evaluate = callJev,
  runDebateReviewer = runPlanDebateReviewer,
}) {
  const root = resolveGitRepoRoot(repo);
  const dir = stateDirForRepo(root, task);
  mkdirSync(dir, { recursive: true, mode: 0o700 });

  const debatePath = join(dir, 'debate.json');
  if (reset) {
    rmSync(join(dir, 'contract.json'), { force: true });
    rmSync(debatePath, { force: true });
    rmSync(join(dir, 'prepr-rounds.json'), { force: true });
  }
  const existing = reset ? null : readOptionalJson(debatePath);
  const priorRounds = existing?.rounds || [];
  const boundedMaxRounds =
    existing?.maxRounds ?? Math.max(1, Math.min(5, Number(maxRounds) || DEFAULT_MAX_DEBATE_ROUNDS));

  // Enforce terminal debate states & round cap unless explicitly reset
  if (existing && (existing.status === 'agreed' || existing.status === 'escalated' || priorRounds.length >= boundedMaxRounds)) {
    const lastRound = priorRounds[priorRounds.length - 1] || {};
    const contractPath = join(dir, 'contract.json');
    if (existing.status === 'agreed') {
      return {
        stage: 'debate',
        task,
        round: priorRounds.length,
        maxRounds: boundedMaxRounds,
        remainingRounds: 0,
        action: 'agreed',
        alreadyFinalized: true,
        verdict: 'AGREED',
        summary: lastRound.summary || 'Debate already agreed and contract locked. Pass reset: true to reopen.',
        objections: [],
        agreedPlan: lastRound.proposal || readOptionalJson(contractPath)?.agreedPlan,
        contractPath: existsSync(contractPath) ? contractPath : undefined,
        reuseCandidates: [],
      };
    }
    return {
      stage: 'debate',
      task,
      round: priorRounds.length,
      maxRounds: boundedMaxRounds,
      remainingRounds: 0,
      action: 'escalate_human',
      alreadyFinalized: true,
      verdict: lastRound.verdict || 'ESCALATE_HUMAN',
      summary: lastRound.summary || '',
      objections: lastRound.objections || [],
      humanQuestion: lastRound.humanQuestion || undefined,
      detail: `Debate already reached terminal state (${existing.status}, ${priorRounds.length}/${boundedMaxRounds} rounds). Escalate to human owner or pass reset: true to start a fresh debate.`,
      reuseCandidates: [],
    };
  }

  const round = priorRounds.length + 1;

  const effectiveGoal = (existing?.goal || goal || '').trim();
  if (!effectiveGoal) {
    throw new Error('debate requires a non-empty verbatim goal on round 1.');
  }

  const lastProposal = priorRounds[priorRounds.length - 1]?.proposal || '';
  const effectiveProposal = (proposal || lastProposal).trim();
  if (!effectiveProposal) {
    throw new Error('debate requires a non-empty concrete proposal.');
  }

  if (round > 1 && !proposal?.trim() && !rebuttal?.trim()) {
    throw new Error('Round 2+ of debate requires a revised proposal and/or an evidence-backed rebuttal.');
  }

  const normDecisions = mergeDecisions(existing?.decisions || [], normalizeDecisions(decisions));
  const mergedTargetFiles = [...new Set([...(existing?.targetFiles || []), ...(targetFiles || [])])];

  const reuseCandidates = findReuseCandidates({
    repoRoot: root,
    query: `${effectiveGoal} ${effectiveProposal}`,
    excludeFiles: mergedTargetFiles,
    maxResults: 8,
  });
  const repoDocs = discoverRepoDocs(root, mergedTargetFiles);

  // Optional Stage 1 Jev fast-screen (enriches the reviewer & can fast-pass trivial plans when !forceDebate)
  let jevSummary = null;
  const canRunJev = !skipJev && (evaluate !== callJev || hasJevApiKey());
  if (canRunJev) {
    const state = {
      stage: 'plan',
      goal: effectiveGoal,
      proposal: effectiveProposal,
      targetFiles: mergedTargetFiles,
      decisions: normDecisions,
      reuseCandidates: reuseCandidates.map((c) => ({ path: c.path, score: c.score, symbols: c.symbols })),
      repoDocs,
    };
    const questions = buildPlanQuestions(normDecisions);
    const fingerprint = sha256({ version: QUESTION_VERSION, stage: 'debate-jev', model, state, questions });
    const slot = reserveCallSlot(dir, fingerprint, maxCalls);
    if (slot) {
      try {
        const jev = await evaluate({ state, questions, model });
        const routing = routePlanAnswers(jev.answers, normDecisions, { interactionMode: 'silent' });
        jevSummary = {
          model: jev.model,
          action: routing.action,
          findings: routing.findings,
          answers: jev.answers,
          inputTokens: jev.inputTokens,
          costUsd: jev.costUsd,
          latencyMs: jev.latencyMs,
        };
      } catch {
        // Non-fatal: fresh-context reasoning reviewer can proceed without Jev
      }
    }
  }

  // Fast-pass trivial clean plans ONLY when forceDebate is explicitly false on round 1
  const jevCleanTrivial =
    !forceDebate &&
    round === 1 &&
    jevSummary &&
    jevSummary.action === 'proceed' &&
    jevSummary.answers?.why_clarity?.choice === 'clear_and_grounded' &&
    jevSummary.answers?.reuse_existing?.choice === 'reuses_or_novel' &&
    (jevSummary.answers?.over_engineering?.score ?? 4) < 1.2 &&
    jevSummary.findings.length === 0;

  if (jevCleanTrivial) {
    const contractPath = saveContract(dir, {
      task,
      goal: effectiveGoal,
      agreedPlan: effectiveProposal,
      decisions: normDecisions,
      targetFiles: mergedTargetFiles,
      status: 'agreed',
      agreedBy: 'jev-fast-pass',
      rounds: 1,
    });
    const session = {
      task,
      goal: effectiveGoal,
      decisions: normDecisions,
      targetFiles: mergedTargetFiles,
      maxRounds: boundedMaxRounds,
      status: 'agreed',
      rounds: [
        {
          round: 1,
          proposal: effectiveProposal,
          rebuttal: rebuttal.trim(),
          jevAction: jevSummary.action,
          verdict: 'AGREED',
          summary: 'Clean, minimal, aligned plan fast-passed by Stage 1 Jev.',
          objections: [],
          backend: 'jev-fast-pass',
          timestamp: new Date().toISOString(),
        },
      ],
    };
    writeAtomic(debatePath, session);
    appendFileSync(
      join(dir, 'ledger.jsonl'),
      `${JSON.stringify({
        stage: 'debate',
        round: 1,
        action: 'agreed',
        verified: false,
        inputTokens: jevSummary.inputTokens,
        costUsd: jevSummary.costUsd,
        latencyMs: jevSummary.latencyMs,
        cached: false,
        timestamp: new Date().toISOString(),
      })}\n`,
    );
    recordOutcome({ hook: 'Plan', task, round: 1, action: 'agreed', backend: 'jev-fast-pass', objections: [] }, root);
    return {
      stage: 'debate',
      task,
      round: 1,
      maxRounds: boundedMaxRounds,
      action: 'agreed',
      fastPassed: true,
      summary: session.rounds[0].summary,
      objections: [],
      agreedPlan: effectiveProposal,
      contractPath,
      reuseCandidates,
      jev: jevSummary,
    };
  }

  // Fresh-context read-only reasoning reviewer
  const review = await runDebateReviewer({
    repoRoot: root,
    goal: effectiveGoal,
    proposal: effectiveProposal,
    rebuttal: rebuttal.trim(),
    decisions: normDecisions,
    targetFiles: mergedTargetFiles,
    reuseCandidates,
    repoDocs,
    jevFindings: jevSummary?.findings || [],
    priorRounds,
    round,
    maxRounds: boundedMaxRounds,
    backend: verifier,
    model: verifierModel,
    effort: verifierEffort,
  });

  if (!review.executed) {
    return {
      stage: 'debate',
      task,
      round,
      maxRounds: boundedMaxRounds,
      action: 'verifier_unavailable',
      backend: review.backend,
      error: review.error || review.reason || 'No plan-debate reviewer backend succeeded.',
      reuseCandidates,
      jev: jevSummary,
    };
  }

  const timestamp = new Date().toISOString();
  const roundEntry = {
    round,
    proposal: effectiveProposal,
    rebuttal: rebuttal.trim(),
    jevAction: jevSummary?.action || null,
    verdict: review.verdict,
    summary: review.summary || '',
    objections: review.objections || [],
    humanQuestion: review.humanQuestion || '',
    backend: review.backend,
    model: review.model,
    latencyMs: review.latencyMs,
    timestamp,
  };
  const updatedRounds = [...priorRounds, roundEntry];

  let action = 'revise';
  let status = 'in_progress';
  let contractPath = null;
  let detail = '';

  if (review.verdict === 'AGREED' || (review.verdict === 'CHALLENGE' && (review.objections || []).length === 0)) {
    action = 'agreed';
    status = 'agreed';
    contractPath = saveContract(dir, {
      task,
      goal: effectiveGoal,
      agreedPlan: effectiveProposal,
      decisions: normDecisions,
      targetFiles: mergedTargetFiles,
      status: 'agreed',
      agreedBy: review.backend,
      rounds: round,
    });
  } else if (review.verdict === 'ESCALATE_HUMAN') {
    action = 'escalate_human';
    status = 'escalated';
    detail = review.humanQuestion || 'Unresolved product/requirements fork requires human input.';
  } else if (round >= boundedMaxRounds) {
    action = 'escalate_human';
    status = 'escalated';
    detail = `Max debate rounds (${boundedMaxRounds}) reached with unresolved objections. Present both positions concisely to the human owner.`;
  } else {
    action = 'revise';
    status = 'in_progress';
    detail = 'Revise your proposal and/or supply evidence-backed rebuttals addressing each objection id, then call counsel_debate again with the same task ID.';
  }

  writeAtomic(debatePath, {
    task,
    goal: effectiveGoal,
    decisions: normDecisions,
    targetFiles: mergedTargetFiles,
    maxRounds: boundedMaxRounds,
    status,
    rounds: updatedRounds,
    updatedAt: timestamp,
  });

  appendFileSync(
    join(dir, 'ledger.jsonl'),
    `${JSON.stringify({
      stage: 'debate',
      round,
      action,
      verified: true,
      backend: review.backend,
      objections: roundEntry.objections.length,
      inputTokens: jevSummary?.inputTokens || 0,
      costUsd: jevSummary?.costUsd || 0,
      latencyMs: review.latencyMs || 0,
      cached: false,
      timestamp,
    })}\n`,
  );

  recordOutcome(
    { hook: 'Plan', task, round, action, backend: review.backend, objections: roundEntry.objections.map(({ severity, title }) => ({ severity, title })) },
    root,
  );

  return {
    stage: 'debate',
    task,
    round,
    maxRounds: boundedMaxRounds,
    remainingRounds: Math.max(0, boundedMaxRounds - round),
    action,
    verdict: review.verdict,
    backend: review.backend,
    model: review.model,
    fallbackFrom: review.fallbackFrom,
    latencyMs: review.latencyMs,
    summary: review.summary,
    objections: roundEntry.objections,
    humanQuestion: review.humanQuestion || undefined,
    detail: detail || undefined,
    agreedPlan: action === 'agreed' ? effectiveProposal : undefined,
    contractPath: contractPath || undefined,
    reuseCandidates,
    jev: jevSummary,
    timestamp,
  };
}

/**
 * Stage 2 + Stage 3: Pre-PR Diff Gate & Fresh-Context Goal-vs-Implementation Audit.
 */
export async function diff({
  repo = '.',
  task = 'default',
  goal = '',
  planText = '',
  decisions = [],
  mode = 'working',
  interactionMode = 'silent',
  base = null,
  range = null,
  includeUntracked = undefined,
  verifier = 'none',
  forceVerify = false,
  prePr = false,
  rebuttal = '',
  verifierWorkdir = null,
  model = process.env.COUNSEL_MODEL || DEFAULT_JEV_MODEL,
  verifierModel = null,
  verifierEffort = process.env.COUNSEL_VERIFIER_EFFORT || 'medium',
  maxCalls = DEFAULT_MAX_CALLS_PER_TASK,
  skipCache = false,
  evaluate = callJev,
  runVerifier = runScopedVerifier,
}) {
  let effectiveBase = base;
  let effectiveRange = range;
  const effectiveIncludeUntracked =
    includeUntracked !== undefined ? Boolean(includeUntracked) : !effectiveBase && !effectiveRange && mode === 'working';

  // Read once, before the diff: a commit made during the review was not reviewed.
  const currentHeadSha = git(repo, ['rev-parse', '--verify', '--quiet', 'HEAD'], { allowFail: true }).trim() || null;
  let collected = collectGitDiff(repo, {
    mode,
    base: effectiveBase,
    range: effectiveRange,
    includeUntracked: effectiveIncludeUntracked,
  });
  const root = collected.repoRoot;
  const reviewedState = workState(root);

  // When running prePr audit on a clean working tree (agent already committed),
  // automatically audit the full branch diff against the default base (or upstream @{u})
  // instead of returning a confusing "empty" result. Never stamp HEAD from an incomplete
  // single-commit HEAD~1..HEAD fallback when earlier unreviewed commits exist.
  let canStampHead = Boolean(effectiveBase) || Boolean(effectiveRange && /\.\.\.?HEAD$/i.test(effectiveRange));

  if (!collected.diffText.trim() && prePr && !effectiveBase && !effectiveRange && mode === 'working') {
    const defaultBase = resolveDefaultBaseRef(root);
    const upstreamRef = git(root, ['rev-parse', '--verify', '--quiet', '@{u}'], { allowFail: true }).trim()
      ? '@{u}'
      : null;

    for (const candidateBase of [defaultBase, upstreamRef].filter(Boolean)) {
      const branchCollected = collectGitDiff(root, { base: candidateBase, includeUntracked: false });
      if (branchCollected.diffText.trim()) {
        collected = branchCollected;
        effectiveBase = candidateBase;
        canStampHead = true;
        break;
      }
    }

    if (!collected.diffText.trim()) {
      const parentSha = git(root, ['rev-parse', '--verify', '--quiet', 'HEAD~1'], { allowFail: true }).trim();
      const grandParentSha = git(root, ['rev-parse', '--verify', '--quiet', 'HEAD~2'], { allowFail: true }).trim();
      if (parentSha && !grandParentSha) {
        // Only safe to stamp HEAD~1..HEAD automatically when the repo has exactly 2 commits total
        const lastCommitCollected = collectGitDiff(root, { range: 'HEAD~1..HEAD', includeUntracked: false });
        if (lastCommitCollected.diffText.trim()) {
          collected = lastCommitCollected;
          effectiveRange = 'HEAD~1..HEAD';
          canStampHead = true;
        }
      }
    }
  }

  const reviewedBaseSha = canStampHead
    ? resolveReviewedBaseSha(root, { base: effectiveBase, range: effectiveRange })
    : null;
  const coverage = canStampHead
    ? baseCoversExpected(root, reviewedBaseSha, { base: effectiveBase })
    : { covered: false, reviewedBaseIsBranch: false };
  const reviewedCommittedHead = Boolean(canStampHead && reviewedBaseSha && coverage.covered);

  if (!collected.diffText.trim()) {
    return {
      stage: 'diff',
      action: 'empty',
      detail: `No changes found for ${collected.label}.`,
      untrackedFiles: collected.untrackedFiles,
      chargedCalls: 0,
    };
  }

  const dir = stateDirForRepo(root, task);
  const rawContract = readOptionalJson(join(dir, 'contract.json'));
  const contract = rawContract?.status === 'agreed' ? rawContract : null;

  const originalGoal = contract?.goal?.trim() || '';
  const effectiveGoal =
    goal?.trim() ||
    originalGoal ||
    git(root, ['log', '-1', '--format=%s', collected.refForContext || 'HEAD'], { allowFail: true }).trim() ||
    `Changes on ${collected.label}`;
  const effectivePlan = planText?.trim() || contract?.agreedPlan?.trim() || '';
  const normDecisions = mergeDecisions(contract?.decisions || [], normalizeDecisions(decisions));

  const contextGraph = buildDiffContextGraph({
    repoRoot: root,
    diffText: collected.diffText,
    ref: collected.refForContext,
  });

  if (!contextGraph.cleanDiff.trim()) {
    if (prePr && reviewedCommittedHead) {
      stampApprovedHead(root, currentHeadSha, {
        task,
        action: 'proceed',
        prePr: true,
        verified: false,
        backend: 'noise-only',
        reviewedBaseSha,
        reviewedBaseIsBranch: coverage.reviewedBaseIsBranch,
        diffLabel: collected.label,
      });
    }
    return {
      stage: 'diff',
      action: 'proceed',
      detail: `Only generated/lockfile noise changed (${contextGraph.noiseFiles.length} file(s)).`,
      noiseFiles: contextGraph.noiseFiles,
      chargedCalls: 0,
    };
  }

  const diffClipped = contextGraph.cleanDiff.length > MAX_DIFF_STATE_CHARS;
  const boundedDiff = diffClipped
    ? `${contextGraph.cleanDiff.slice(0, MAX_DIFF_STATE_CHARS)}\n\n[DIFF EXCEEDS ${MAX_DIFF_STATE_CHARS} CHARS; REMAINING FILES REQUIRE TARGETED VERIFICATION]`
    : contextGraph.cleanDiff;

  const state = {
    stage: 'diff',
    goal: originalGoal || effectiveGoal,
    plan: effectivePlan || undefined,
    decisions: normDecisions,
    sourceFiles: contextGraph.sourceFiles,
    noiseFilesOmitted: contextGraph.noiseFiles,
    diffClipped,
    callers: contextGraph.callers,
    siblingRegistries: contextGraph.siblingRegistries,
    reuseCandidates: contextGraph.reuseCandidates.map((c) => ({
      path: c.path,
      score: c.score,
      symbols: c.symbols,
    })),
    repoDocs: contextGraph.repoDocs,
    diff: boundedDiff,
  };

  const questions = buildDiffQuestions(normDecisions);
  const fingerprint = sha256({ version: QUESTION_VERSION, stage: 'diff', model, state, questions });
  const receiptPath = join(dir, `diff-${fingerprint}.json`);

  let jevResult = null;
  let jevFallbackReason = '';
  let cached = false;
  let chargedCalls = 0;

  const canRunJev = evaluate !== callJev || hasJevApiKey();
  if (canRunJev) {
    if (!skipCache && existsSync(receiptPath)) {
      const prev = readJson(receiptPath);
      if (prev.answers) {
        jevResult = {
          model: prev.model,
          answers: prev.answers,
          inputTokens: prev.inputTokens,
          costUsd: prev.costUsd,
          latencyMs: prev.latencyMs,
        };
        cached = true;
      }
    }
    if (!jevResult) {
      const slot = reserveCallSlot(dir, fingerprint, maxCalls);
      if (!slot) {
        if (!prePr && !forceVerify) {
          return {
            stage: 'diff',
            action: 'human_review',
            detail: `Budget cap reached (${maxCalls} Jev calls for task "${task}"). Escalate to human owner.`,
            chargedCalls: 0,
            cached: false,
          };
        }
        jevFallbackReason = `Jev budget cap (${maxCalls}) reached for task "${task}"; running Stage 3 fresh-context audit directly.`;
      } else {
        try {
          jevResult = await evaluate({ state, questions, model });
          chargedCalls = 1;
        } catch (err) {
          if (!prePr && !forceVerify) throw err;
          jevFallbackReason = `Stage 2 Jev unavailable (${err?.message || String(err)}); running Stage 3 fresh-context audit directly.`;
        }
      }
    }
  } else if (!prePr && !forceVerify) {
    // Preserve clear error when running Jev-only without a TypeSafe key
    jevResult = await evaluate({ state, questions, model });
  }

  const routing = jevResult
    ? routeDiffAnswers(jevResult.answers, normDecisions, contextGraph, { interactionMode })
    : {
        action: 'verify',
        interactionMode,
        shouldVerify: true,
        reasons: [
          jevFallbackReason ||
            'Fresh-context pre-PR audit requested (TypeSafe Jev key not set; running Stage 3 directly).',
        ],
        findings: [],
      };

  if (diffClipped) {
    routing.shouldVerify = true;
    routing.reasons.push(`Diff clipped at ${MAX_DIFF_STATE_CHARS} chars; full-checkout verification required.`);
    if (routing.action === 'proceed') routing.action = 'verify';
  }

  const wantVerify = Boolean(prePr || forceVerify || routing.shouldVerify);
  const prePrRoundsPath = join(dir, 'prepr-rounds.json');
  // A detached checkout has no branch name, only a commit that changes every time.
  const branch = whereIs(root)?.branch.replace(/^[0-9a-f]{40,64}$/, 'detached');
  const savedRounds = prePr || rebuttal?.trim() ? readOptionalJson(prePrRoundsPath) || [] : [];
  const priorPrePrRounds = savedRounds.filter((r) => !r.branch || r.branch === branch);
  const lastPrePrRound = priorPrePrRounds.length > 0 ? priorPrePrRounds[priorPrePrRounds.length - 1] : null;
  const nextPrePrRound = lastPrePrRound ? Number(lastPrePrRound.round || priorPrePrRounds.length) + 1 : 1;

  // Uncommitted edits say nothing about the commits below them, so only reviews of commits build on each other.
  const lastOfCommits = reviewedCommittedHead ? priorPrePrRounds.findLast((r) => r.headSha) : null;

  // On Round 2+ re-verification, compute the incremental fix diff since the previous round's HEAD
  // so the verifier focuses on verifying prior findings + newly introduced regressions instead of
  // re-red-teaming the entire 10k-line branch from scratch forever!
  let prevRoundHeadSha = null;
  let incrementalDiff = '';
  // Only this branch's own files, or a merge from the base would bury the fixes. A file it added and removed again still counts.
  const ownFiles = [...new Set([...(lastOfCommits?.files || []), ...contextGraph.sourceFiles])];
  if (prePr && lastOfCommits && lastOfCommits.headSha !== currentHeadSha) {
    const prevExists = git(root, ['rev-parse', '--verify', '--quiet', `${lastOfCommits.headSha}^{commit}`], {
      allowFail: true,
    }).trim();
    if (prevExists) {
      prevRoundHeadSha = lastOfCommits.headSha;
      incrementalDiff = git(root, ['--literal-pathspecs', 'diff', `${prevRoundHeadSha}..HEAD`, '--', ...ownFiles], { allowFail: true });
    }
  }
  const lastFullAudit = lastOfCommits?.fullAuditSha;
  // One full audit misses about half of what a second fresh look finds, so the first round of fixes gets one too.
  const secondLook = lastOfCommits?.fullAudits === 1 && lastOfCommits.verdict !== 'PASS' && lastOfCommits.headSha !== currentHeadSha;
  const fullAudit = !lastFullAudit || secondLook || changedLines(root, lastFullAudit, ownFiles) > FULL_AUDIT_AFTER_LINES;

  let verification = null;
  let missesCheckedAt;
  let finalAction = routing.action;

  if (wantVerify && verifier !== 'none') {
    // GitHub answers while the reviewer reads and is cut off after that, so it never adds waiting time. The next review sees what is new.
    const reviewed = new AbortController();
    const pastMisses = prePr ? knownMisses(root).slice(-10) : [];
    const collecting = prePr ? collectMisses(root, { signal: reviewed.signal }).catch(() => null) : null;
    verification = await runVerifier({
      repoRoot: verifierWorkdir || root,
      goal: effectiveGoal,
      originalGoal,
      planText: effectivePlan,
      decisions: normDecisions,
      jevReasons: routing.reasons,
      contextGraph,
      diff: contextGraph.cleanDiff,
      incrementalDiff,
      prevRoundHeadSha,
      round: nextPrePrRound,
      prePr: Boolean(prePr),
      rebuttal: rebuttal.trim(),
      priorRounds: priorPrePrRounds,
      fullAudit,
      liveFlags: liveFlags(root),
      pastMisses,
      backend: verifier,
      model: verifierModel,
      effort: verifierEffort,
    });
    reviewed.abort();
    missesCheckedAt = (await collecting)?.checkedAt;

    if (verification.executed) {
      const allFindings = Array.isArray(verification.findings) ? verification.findings : [];
      const hasValidMinorOnlyFindings =
        verification.verdict === 'CHANGES_NEEDED' &&
        allFindings.length > 0 &&
        allFindings.every((f) => f && typeof f === 'object' && f.severity === 'minor');
      if (prePr || rebuttal?.trim()) {
        const thisBranch = [
          ...priorPrePrRounds,
          {
            round: nextPrePrRound,
            headSha: reviewedCommittedHead ? currentHeadSha : null,
            branch,
            files: ownFiles,
            fullAuditSha: fullAudit ? currentHeadSha : lastFullAudit,
            fullAudits: (lastOfCommits?.fullAudits || 0) + (fullAudit ? 1 : 0),
            verdict: verification.verdict,
            summary: verification.summary || '',
            findings: allFindings,
            rebuttal: rebuttal.trim(),
            backend: verification.backend,
            timestamp: new Date().toISOString(),
          },
        ].slice(-5);
        writeAtomic(prePrRoundsPath, [...savedRounds.filter((r) => !priorPrePrRounds.includes(r)), ...thisBranch]);
      }

      if (verification.verdict === 'PASS') {
        if (finalAction === 'verify' || prePr) {
          finalAction = 'proceed';
        }
      } else if (hasValidMinorOnlyFindings) {
        if (finalAction === 'verify' || prePr) {
          finalAction = 'proceed';
          verification = { ...verification, verdict: 'PASS' };
        }
      } else if (verification.verdict === 'CHANGES_NEEDED') {
        finalAction = 'revise';
      } else {
        // Fail closed on unknown, error, or malformed verifier verdicts — never mint an approval stamp.
        finalAction = prePr || forceVerify ? 'verify_failed' : 'revise';
      }
    } else if (prePr || forceVerify) {
      finalAction = 'verify_failed';
    }
  } else if (prePr && verifier === 'none') {
    finalAction = 'verify_failed';
    verification = {
      executed: false,
      backend: 'none',
      error: 'prePr audit requires a Stage 3 verifier backend (pass verifier: "auto", "claude", "codex", "gemini", or "openai").',
    };
  }

  const result = {
    stage: 'diff',
    task,
    prePr: Boolean(prePr),
    diffLabel: collected.label,
    fingerprint,
    model: jevResult?.model || 'none',
    action: finalAction,
    jevAction: routing.action,
    shouldVerify: routing.shouldVerify,
    contractUsed: Boolean(contract),
    contractAgreedBy: contract?.agreedBy || null,
    reasons: routing.reasons,
    findings: routing.findings,
    answers: jevResult?.answers || null,
    contextSummary: {
      sourceFiles: contextGraph.sourceFiles,
      noiseFilesOmitted: contextGraph.noiseFiles,
      untrackedFiles: collected.untrackedFiles,
      callersFound: contextGraph.callers.length,
      siblingRegistriesFound: contextGraph.siblingRegistries.map((r) => `${r.path}:${r.lineRange} (missing ${r.addedIdentifier})`),
      reuseCandidatesFound: contextGraph.reuseCandidates.map((c) => c.path),
      repoDocsLoaded: contextGraph.repoDocs.map((d) => d.path),
    },
    verification,
    inputTokens: jevResult?.inputTokens || 0,
    costUsd: jevResult?.costUsd || 0,
    latencyMs: jevResult?.latencyMs || 0,
    cached,
    chargedCalls,
    timestamp: new Date().toISOString(),
  };

  if (!cached && jevResult) {
    writeAtomic(receiptPath, result);
  }
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  appendFileSync(
    join(dir, 'ledger.jsonl'),
    `${JSON.stringify({
      stage: prePr ? 'pre-pr' : 'diff',
      fingerprint,
      action: finalAction,
      jevAction: routing.action,
      verified: Boolean(verification?.executed),
      verifierFindings: verification?.findings?.length ?? 0,
      inputTokens: cached ? 0 : result.inputTokens,
      costUsd: cached ? 0 : result.costUsd,
      latencyMs: result.latencyMs,
      cached,
      timestamp: result.timestamp,
    })}\n`,
  );

  if (verification?.executed) {
    recordOutcome(
      {
        hook: 'Review',
        task,
        prePr: Boolean(prePr),
        action: finalAction,
        backend: verification.backend,
        commit: reviewedCommittedHead ? currentHeadSha : null,
        missesCheckedAt,
        state: reviewedState,
        findings: (verification.findings || []).map(({ severity, category, file, line, title }) => ({ severity, category, file, line, title })),
      },
      root,
    );
  }

  if (finalAction === 'proceed' && reviewedCommittedHead && prePr && verification?.executed && verification.verdict === 'PASS') {
    stampApprovedHead(root, currentHeadSha, {
      task,
      action: finalAction,
      prePr: true,
      verified: true,
      backend: verification.backend,
      reviewedBaseSha,
      reviewedBaseIsBranch: coverage.reviewedBaseIsBranch,
      fingerprint,
      diffLabel: collected.label,
    });
  }

  result.receiptMarkdown = formatMarkdownReceipt(result);
  return result;
}

export function budget({ repo = '.', task = 'default' }) {
  const root = resolveGitRepoRoot(repo);
  const dir = stateDirForRepo(root, task);
  const rows = readJsonl(join(dir, 'ledger.jsonl'));
  const contract = readOptionalJson(join(dir, 'contract.json'));

  let jevCalls = 0;
  let cacheHits = 0;
  let inputTokens = 0;
  let jevCostUsd = 0;
  let verifierRuns = 0;
  let debateRounds = 0;
  let totalLatencyMs = 0;

  for (const r of rows) {
    if (r.stage === 'debate') {
      debateRounds += 1;
      if (r.verified) verifierRuns += 1;
      if (r.inputTokens > 0) {
        jevCalls += 1;
        inputTokens += Number(r.inputTokens || 0);
        jevCostUsd += Number(r.costUsd || 0);
      }
      continue;
    }
    if (r.cached) {
      cacheHits += 1;
    } else if (r.inputTokens > 0) {
      jevCalls += 1;
      inputTokens += Number(r.inputTokens || 0);
      jevCostUsd += Number(r.costUsd || 0);
      totalLatencyMs += Number(r.latencyMs || 0);
    }
    if (r.verified) verifierRuns += 1;
  }

  return {
    task,
    totalRuns: rows.length,
    debateRounds,
    jevCalls,
    cacheHits,
    verifierRuns,
    inputTokens,
    jevCostUsd: Number(jevCostUsd.toFixed(6)),
    avgJevLatencyMs: jevCalls > 0 ? Math.round(totalLatencyMs / jevCalls) : 0,
    contract: contract
      ? { status: contract.status, agreedBy: contract.agreedBy, rounds: contract.rounds, updatedAt: contract.updatedAt }
      : null,
  };
}

export function formatMarkdownReceipt(res) {
  const a = res.answers || {};
  let verifierStatus = 'not needed';
  if (res.verification?.executed) {
    verifierStatus = `\`${res.verification.verdict}\` via \`${res.verification.backend}\``;
  } else if (res.verification && (res.verification.error || res.verification.reason)) {
    verifierStatus = `**FAILED** (\`${res.verification.backend}\`): ${res.verification.error || res.verification.reason}`;
  }

  const lines = [
    `## Counsel Receipt${res.prePr ? ' (Pre-PR Fresh-Context Audit)' : ''}`,
    '',
    `- **Verdict:** \`${res.action}\` (Stage 1/2 Jev: \`${res.jevAction}\`, Stage 3 Verifier: ${verifierStatus})`,
    `- **Diff:** \`${res.diffLabel}\` (${res.contextSummary.sourceFiles.length} source file(s), fingerprint \`${res.fingerprint.slice(0, 12)}\`)`,
  ];

  if (res.contractUsed) {
    lines.push(`- **Locked Contract:** verified against agreed plan (\`${res.contractAgreedBy}\`)`);
  }

  if (res.answers) {
    lines.push(
      `- **Signals (\`${res.model}\`):** intent=\`${a.intent_alignment?.choice}\`, reuse-dup=\`${a.wheel_reinvention?.noul?.toFixed?.(2)}\`, slop=\`${a.over_engineering?.score?.toFixed?.(2)}/4\`, bug=\`${a.bug_risk?.score?.toFixed?.(2)}/4\`, sec=\`${a.security_risk?.score?.toFixed?.(2)}/4\`, cross-file=\`${a.cross_file_regression_risk?.score?.toFixed?.(2)}/4\``,
    );
  }

  lines.push(
    `- **Context Graph:** ${res.contextSummary.callersFound} modified-symbol caller group(s), ${res.contextSummary.siblingRegistriesFound.length} untouched sibling registr(ies), ${res.contextSummary.reuseCandidatesFound.length} reuse candidate(s)`,
    `- **Jev Usage:** ${res.cached ? '0 tokens (SHA-256 cache hit)' : `${res.inputTokens} input tokens ($${res.costUsd.toFixed(6)}) in ${res.latencyMs}ms`}`,
  );

  if (res.verification?.executed && res.verification.summary) {
    lines.push(`- **Verifier Summary:** ${res.verification.summary}`);
  }

  if (res.verification?.findings?.length > 0) {
    lines.push('', '### Verifier Findings');
    for (const f of res.verification.findings) {
      lines.push(`- **[${f.severity.toUpperCase()} / ${f.category}] ${f.title}** (\`${f.file}:${f.line}\`)`);
      lines.push(`  - Trigger: ${f.trigger}`);
      lines.push(`  - Impact: ${f.wrongOutcome}`);
      lines.push(`  - Fix: ${f.minimalFix}`);
    }
  } else if (res.verification && !res.verification.executed && res.verification.error) {
    lines.push('', '### Stage 3 Verifier Error', `- ${res.verification.error}`);
  } else if (res.findings?.length > 0 && res.action !== 'proceed') {
    lines.push('', '### Jev Signals Requiring Action');
    for (const r of res.reasons || []) {
      lines.push(`- ${r}`);
    }
  }

  return lines.join('\n');
}
