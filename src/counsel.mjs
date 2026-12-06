/**
 * Pre-PR Counsel Core Engine (v1.0.0)
 *
 * Repo-agnostic 3-stage pre-PR workflow:
 *   Stage 1 (`discover` + `plan`): Reuse-First Radar (Ponytail v2) + Why/Decision
 *            & Over-Engineering gate via TypeSafe Jev System One (~80ms, ~$0.0002).
 *   Stage 2 (`diff`): Cross-file Context Graph (Callers + Sibling Registries +
 *            Reuse Radar + Repo Docs) + TypeSafe Jev triage (~80ms, ~$0.0003).
 *   Stage 3 (`verifier`): Selective Scoped Fresh-Context Adversarial Verifier
 *            invoked ONLY when Stage 2 Jev signals risk or uncertainty.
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
} from './discover.mjs';
import { buildDiffQuestions, buildPlanQuestions, QUESTION_VERSION } from './questions.mjs';
import { runScopedVerifier } from './verifier.mjs';

export const DEFAULT_MAX_CALLS_PER_TASK = 12;
const MAX_DIFF_STATE_CHARS = 180_000;

function stateDirForRepo(repoRoot, task) {
  const gitDir = git(repoRoot, ['rev-parse', '--absolute-git-dir']).trim();
  const safeTask = String(task || 'default').replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 64);
  return join(gitDir, 'counsel', safeTask);
}

function readJson(filePath) {
  return JSON.parse(readFileSync(filePath, 'utf8'));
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

/**
 * Deterministic routing for Stage 1 (Plan Challenge).
 *
 * Modes:
 *   - `silent` (DEFAULT): Never hijacks unattended / fire-and-forget workflows.
 *     Routine ambiguities become self-service `investigate` / `proceed` hints
 *     for the agent to resolve from code/history/connectors silently. Only a
 *     high-confidence direct contradiction with an explicit sourced decision
 *     surfaces `escalate_human`.
 *   - `interactive`: Opt-in when the user asks to explore, brainstorm, or be
 *     questioned; surfaces `clarify` on material premise forks.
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

  // Selective Stage 3 Verifier Trigger (empirically calibrated against real PRs):
  // Invokes expensive reasoning ONLY when Jev flags elevated bug/security/cross-file risk,
  // uncertain spread on high risk, or untouched sibling registries!
  const uncertainTechnical =
    (bug.score >= 1.7 && bug.confidence < 0.45) ||
    (sec.score >= 1.4 && sec.confidence < 0.45) ||
    (cross.score >= 1.5 && cross.confidence < 0.45);

  const shouldVerify =
    bug.score >= 1.9 ||
    sec.score >= 1.9 ||
    cross.score >= 1.7 ||
    (deepNeed >= 0.9 && bug.score >= 1.75) ||
    uncertainTechnical ||
    contextGraph.siblingRegistries.length > 0;

  const hasDecisionConflict = findings.some((f) => f.category === 'decision_conflict' && f.verdict === 'conflict');
  const hasDecisionUnclear = findings.some((f) => f.category === 'decision_conflict' && f.uncertain);

  let action = 'proceed';
  if (hasDecisionConflict || intent.choice === 'wrong_goal') {
    action = 'revise';
  } else if (shouldVerify) {
    action = 'verify';
  } else if (hasDecisionUnclear) {
    action = interactionMode === 'interactive' ? 'clarify' : 'proceed';
  } else if (wheel >= 0.65 || overEng.score >= 2.2 || intent.choice === 'scope_creep' || intent.choice === 'partial_or_drift') {
    action = 'revise';
  }

  return { action, interactionMode, shouldVerify, reasons, findings };
}

/**
 * Instant $0.00 Ponytail v2 Reuse-First scan (no Jev call, no API key needed).
 */
export function discover({ repo = '.', query, targetFiles = [], ref = null }) {
  const root = git(repo, ['rev-parse', '--show-toplevel']).trim();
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
 * Stage 1: Challenge a plan BEFORE writing code (Reuse Radar + TypeSafe Jev).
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

  const root = git(repo, ['rev-parse', '--show-toplevel']).trim();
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
  appendFileSync(join(dir, 'ledger.jsonl'), `${JSON.stringify({ stage: 'plan', fingerprint, action: result.action, inputTokens: result.inputTokens, costUsd: result.costUsd, latencyMs: result.latencyMs, cached: false, timestamp: result.timestamp })}\n`);
  return result;
}

/**
 * Stage 2 + Selective Stage 3: Pre-PR Diff Gate.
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
  includeUntracked = false,
  verifier = 'none',
  forceVerify = false,
  verifierWorkdir = null,
  model = process.env.COUNSEL_MODEL || DEFAULT_JEV_MODEL,
  verifierModel = process.env.COUNSEL_VERIFIER_MODEL || null,
  verifierEffort = process.env.COUNSEL_VERIFIER_EFFORT || 'medium',
  maxCalls = DEFAULT_MAX_CALLS_PER_TASK,
  skipCache = false,
  evaluate = callJev,
  runVerifier = runScopedVerifier,
}) {
  const collected = collectGitDiff(repo, { mode, base, range, includeUntracked });
  const root = collected.repoRoot;
  if (!collected.diffText.trim()) {
    return {
      stage: 'diff',
      action: 'empty',
      detail: `No changes found for ${collected.label}.`,
      untrackedFiles: collected.untrackedFiles,
      chargedCalls: 0,
    };
  }

  // Infer goal cleanly from latest commit headline if caller omitted `--goal`
  const effectiveGoal =
    goal?.trim() ||
    git(root, ['log', '-1', '--format=%s', collected.refForContext || 'HEAD'], { allowFail: true }).trim() ||
    `Changes on ${collected.label}`;

  const normDecisions = normalizeDecisions(decisions);
  const contextGraph = buildDiffContextGraph({
    repoRoot: root,
    diffText: collected.diffText,
    ref: collected.refForContext,
  });

  if (!contextGraph.cleanDiff.trim()) {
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
    goal: effectiveGoal,
    plan: planText?.trim() || undefined,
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
  const dir = stateDirForRepo(root, task);
  const receiptPath = join(dir, `diff-${fingerprint}.json`);

  let jevResult;
  let cached = false;
  let chargedCalls = 0;

  if (!skipCache && existsSync(receiptPath)) {
    const prev = readJson(receiptPath);
    jevResult = {
      model: prev.model,
      answers: prev.answers,
      inputTokens: prev.inputTokens,
      costUsd: prev.costUsd,
      latencyMs: prev.latencyMs,
    };
    cached = true;
  } else {
    const slot = reserveCallSlot(dir, fingerprint, maxCalls);
    if (!slot) {
      return {
        stage: 'diff',
        action: 'human_review',
        detail: `Budget cap reached (${maxCalls} Jev calls for task "${task}"). Escalate to human owner.`,
        chargedCalls: 0,
        cached: false,
      };
    }
    jevResult = await evaluate({ state, questions, model });
    chargedCalls = 1;
  }

  const routing = routeDiffAnswers(jevResult.answers, normDecisions, contextGraph, { interactionMode });
  if (diffClipped) {
    routing.shouldVerify = true;
    routing.reasons.push(`Diff clipped at ${MAX_DIFF_STATE_CHARS} chars; full-checkout verification required.`);
    if (routing.action === 'proceed') routing.action = 'verify';
  }

  let verification = null;
  let finalAction = routing.action;
  if ((routing.shouldVerify || forceVerify) && verifier !== 'none') {
    verification = await runVerifier({
      repoRoot: verifierWorkdir || root,
      goal: effectiveGoal,
      decisions: normDecisions,
      jevReasons: routing.reasons,
      contextGraph,
      diff: contextGraph.cleanDiff,
      backend: verifier,
      model: verifierModel,
      effort: verifierEffort,
    });
    if (verification.executed) {
      if (verification.verdict === 'CHANGES_NEEDED' && verification.findings?.length > 0) {
        finalAction = 'revise';
      } else if (verification.verdict === 'PASS' && finalAction === 'verify') {
        finalAction = 'proceed';
      }
    }
  }

  const result = {
    stage: 'diff',
    task,
    diffLabel: collected.label,
    fingerprint,
    model: jevResult.model,
    action: finalAction,
    jevAction: routing.action,
    shouldVerify: routing.shouldVerify,
    reasons: routing.reasons,
    findings: routing.findings,
    answers: jevResult.answers,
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
    inputTokens: jevResult.inputTokens,
    costUsd: jevResult.costUsd,
    latencyMs: jevResult.latencyMs,
    cached,
    chargedCalls,
    timestamp: new Date().toISOString(),
  };

  if (!cached) {
    writeAtomic(receiptPath, result);
  }
  appendFileSync(
    join(dir, 'ledger.jsonl'),
    `${JSON.stringify({
      stage: 'diff',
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

  result.receiptMarkdown = formatMarkdownReceipt(result);
  return result;
}

export function budget({ repo = '.', task = 'default' }) {
  const root = git(repo, ['rev-parse', '--show-toplevel']).trim();
  const dir = stateDirForRepo(root, task);
  const rows = readJsonl(join(dir, 'ledger.jsonl'));

  let jevCalls = 0;
  let cacheHits = 0;
  let inputTokens = 0;
  let jevCostUsd = 0;
  let verifierRuns = 0;
  let totalLatencyMs = 0;

  for (const r of rows) {
    if (r.cached) {
      cacheHits += 1;
    } else {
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
    jevCalls,
    cacheHits,
    verifierRuns,
    inputTokens,
    jevCostUsd: Number(jevCostUsd.toFixed(6)),
    avgJevLatencyMs: jevCalls > 0 ? Math.round(totalLatencyMs / jevCalls) : 0,
  };
}

export function formatMarkdownReceipt(res) {
  const a = res.answers || {};
  const lines = [
    '## Counsel Receipt',
    '',
    `- **Verdict:** \`${res.action}\` (Stage 1/2 Jev: \`${res.jevAction}\`, Stage 3 Verifier: ${res.verification?.executed ? `\`${res.verification.verdict}\` via \`${res.verification.backend}\`` : 'not needed'})`,
    `- **Diff:** \`${res.diffLabel}\` (${res.contextSummary.sourceFiles.length} source file(s), fingerprint \`${res.fingerprint.slice(0, 12)}\`)`,
    `- **Signals (\`${res.model}\`):** intent=\`${a.intent_alignment?.choice}\`, reuse-dup=\`${a.wheel_reinvention?.noul?.toFixed?.(2)}\`, slop=\`${a.over_engineering?.score?.toFixed?.(2)}/4\`, bug=\`${a.bug_risk?.score?.toFixed?.(2)}/4\`, sec=\`${a.security_risk?.score?.toFixed?.(2)}/4\`, cross-file=\`${a.cross_file_regression_risk?.score?.toFixed?.(2)}/4\``,
    `- **Context Graph:** ${res.contextSummary.callersFound} modified-symbol caller group(s), ${res.contextSummary.siblingRegistriesFound.length} untouched sibling registr(ies), ${res.contextSummary.reuseCandidatesFound.length} reuse candidate(s)`,
    `- **Jev Usage:** ${res.cached ? '0 tokens (SHA-256 cache hit)' : `${res.inputTokens} input tokens ($${res.costUsd.toFixed(6)}) in ${res.latencyMs}ms`}`,
  ];

  if (res.verification?.findings?.length > 0) {
    lines.push('', '### Verifier Findings');
    for (const f of res.verification.findings) {
      lines.push(`- **[${f.severity.toUpperCase()} / ${f.category}] ${f.title}** (\`${f.file}:${f.line}\`)`);
      lines.push(`  - Trigger: ${f.trigger}`);
      lines.push(`  - Impact: ${f.wrongOutcome}`);
      lines.push(`  - Fix: ${f.minimalFix}`);
    }
  } else if (res.findings?.length > 0 && res.action !== 'proceed') {
    lines.push('', '### Jev Signals Requiring Action');
    for (const r of res.reasons || []) {
      lines.push(`- ${r}`);
    }
  }

  return lines.join('\n');
}
