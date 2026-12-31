/**
 * Counsel's two reviews: the plan before the code is written, and the code before
 * it is published. What they decide is kept in the repository's own .git/counsel.
 */
import { mkdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { branchDiff, buildDiffContextGraph, discoverRepoDocs, findReuseCandidates, git, resolveDefaultBaseRef } from './discover.mjs';
import { collectMisses, knownMisses } from './misses.mjs';
import { liveFlags, recordOutcome, whereIs, workState } from './record.mjs';
import { readJson, writeJson } from './store.mjs';
import { reviewDiff, reviewPlan } from './verifier.mjs';

const MAX_ROUNDS = 3;
/** More edits than this since the last full review, and a re-check of only the edits is no longer enough. */
const FULL_AUDIT_AFTER_LINES = 200;

const ask = (root, ...args) => git(root, args, { allowFail: true }).trim();
const commitOf = (root, ref) => ask(root, 'rev-parse', '--verify', '--quiet', '--end-of-options', `${ref}^{commit}`);

function rootOf(repo) {
  try {
    return git(repo, ['rev-parse', '--show-toplevel']).trim();
  } catch (err) {
    throw new Error(`Not a Git repository: "${repo}". Pass repo: "<absolute path to your workspace>". (${err.message})`);
  }
}

const counselDir = (root) => join(git(root, ['rev-parse', '--absolute-git-dir']).trim(), 'counsel');
const taskDir = (root, task) => join(counselDir(root), String(task).replace(/[^\w.-]/g, '_').slice(0, 64));
const approvalFile = (root) => join(counselDir(root), 'approved-head.json');

export const readApprovedHead = (root) => readJson(approvalFile(root));

function readDecisions(decisions) {
  return decisions.map((d) => {
    if (typeof d === 'string') {
      const [, source, text] = /^([^:]+):([\s\S]+)$/.exec(d) || [null, 'decision', d];
      return { source: source.trim(), text: text.trim() };
    }
    if (!d?.source?.trim() || !d?.text?.trim()) throw new Error('Every decision needs a "source" and a "text".');
    return { source: d.source.trim(), text: d.text.trim() };
  });
}

function mergeDecisions(...lists) {
  return [...new Map(lists.flat().map((d) => [`${d.source}\0${d.text}`, d])).values()].slice(0, 10);
}

/** Existing code that may already do the job. Local and free. */
export function discover({ repo = '.', query, targetFiles = [] }) {
  const root = rootOf(repo);
  return {
    repoRoot: root,
    query,
    reuseCandidates: findReuseCandidates({ repoRoot: root, query, excludeFiles: targetFiles, maxResults: 8 }),
    repoDocs: discoverRepoDocs(root, targetFiles).map((d) => ({ path: d.path, chars: d.excerpt.length })),
  };
}

/** One round about the plan. Agreement saves the goal and the plan for the review of the code. */
export async function debate({ repo = '.', task = 'default', goal = '', proposal = '', rebuttal = '', decisions = [], targetFiles = [], verifier = 'auto', reset = false, runReviewer = reviewPlan }) {
  const root = rootOf(repo);
  const dir = taskDir(root, task);
  const file = join(dir, 'debate.json');
  const contractPath = join(dir, 'contract.json');
  if (reset) for (const name of ['debate.json', 'contract.json', 'prepr-rounds.json']) rmSync(join(dir, name), { force: true });
  const saved = readJson(file) || {};
  const priorRounds = saved.rounds || [];
  const last = priorRounds.at(-1);
  if (saved.status === 'agreed') {
    return { stage: 'debate', task, round: last.round, action: 'agreed', summary: last.summary, objections: [], agreedPlan: last.proposal, contractPath, detail: 'Already agreed. Pass reset: true to start over.' };
  }
  if (saved.status === 'escalated' || priorRounds.length >= MAX_ROUNDS) {
    return { stage: 'debate', task, round: last.round, action: 'escalate_human', summary: last.summary, objections: last.objections, humanQuestion: last.humanQuestion || undefined, detail: 'This debate is over. Ask the owner, or pass reset: true to start over.' };
  }

  const round = priorRounds.length + 1;
  const about = {
    goal: (saved.goal || goal).trim(),
    proposal: (proposal || last?.proposal || '').trim(),
    decisions: mergeDecisions(saved.decisions || [], readDecisions(decisions)),
    targetFiles: [...new Set([...(saved.targetFiles || []), ...targetFiles])],
  };
  if (!about.goal) throw new Error('The first round needs the goal, in the owner\'s own words.');
  if (!about.proposal) throw new Error('A debate needs a concrete proposal.');
  if (round > 1 && !proposal.trim() && !rebuttal.trim()) throw new Error('The next round needs a changed proposal, or a rebuttal with evidence.');

  const reuseCandidates = findReuseCandidates({ repoRoot: root, query: `${about.goal} ${about.proposal}`, excludeFiles: about.targetFiles, maxResults: 8 });
  const review = await runReviewer({
    repoRoot: root,
    verifier,
    ...about,
    rebuttal: rebuttal.trim(),
    reuseCandidates,
    repoDocs: discoverRepoDocs(root, about.targetFiles),
    priorRounds,
    round,
    maxRounds: MAX_ROUNDS,
  });
  if (!review.executed) return { stage: 'debate', task, round, action: 'verifier_unavailable', backend: review.backend, error: review.error, reuseCandidates };

  const objections = review.objections || [];
  let action = 'revise';
  let detail = 'Change the proposal, or answer each objection id with evidence, then call counsel_debate again with the same task.';
  if (review.verdict === 'AGREED' || (review.verdict === 'CHALLENGE' && objections.length === 0)) {
    action = 'agreed';
    detail = undefined;
  } else if (review.verdict === 'ESCALATE_HUMAN' || round >= MAX_ROUNDS) {
    action = 'escalate_human';
    detail = review.humanQuestion || `No agreement after ${MAX_ROUNDS} rounds. Show the owner both positions, briefly.`;
  }
  const { verdict, summary = '', humanQuestion = '', backend, latencyMs } = review;
  const timestamp = new Date().toISOString();
  const status = { agreed: 'agreed', escalate_human: 'escalated', revise: 'in_progress' }[action];
  if (action === 'agreed') {
    writeJson(contractPath, { task, goal: about.goal, agreedPlan: about.proposal, decisions: about.decisions, targetFiles: about.targetFiles, status: 'agreed', agreedBy: backend, rounds: round, updatedAt: timestamp });
  }
  // Last, so an agreement is never on file without its contract.
  writeJson(file, { task, ...about, status, rounds: [...priorRounds, { round, proposal: about.proposal, rebuttal: rebuttal.trim(), verdict, summary, objections, humanQuestion, backend, timestamp }] });
  recordOutcome({ hook: 'Plan', task, round, action, backend, objections: objections.map(({ severity, title }) => ({ severity, title })) }, root);
  return {
    stage: 'debate', task, round, remainingRounds: MAX_ROUNDS - round, action, backend, fallbackFrom: review.fallbackFrom, latencyMs, summary, objections,
    humanQuestion: humanQuestion || undefined, detail, agreedPlan: action === 'agreed' ? about.proposal : undefined, contractPath: action === 'agreed' ? contractPath : undefined, reuseCandidates,
  };
}

/** What this branch has to be reviewed against. Null when nothing was published yet: then it is all new. */
export function reviewBase(root) {
  const branch = ask(root, 'rev-parse', '--abbrev-ref', 'HEAD');
  const main = resolveDefaultBaseRef(root);
  if (main && branch !== main.replace(/^origin\//, '')) return main;
  if (commitOf(root, '@{u}')) return '@{u}';
  return main?.startsWith('origin/') ? main : null;
}

/** Whether a review that starts at `from` saw everything this branch would publish. */
function coversBranch(root, from, base) {
  const needed = reviewBase(root);
  if (needed) {
    const start = ask(root, 'merge-base', needed, 'HEAD');
    return !start || ask(root, 'rev-list', '--count', `${start}..${from}`) === '0';
  }
  if (!base) return true; // the whole tree
  const full = ask(root, 'rev-parse', '--symbolic-full-name', '--verify', '--quiet', base);
  return /^refs\/(?:heads|remotes)\//.test(full) && full !== ask(root, 'symbolic-ref', '--quiet', 'HEAD');
}

/** Lines changed in these files between two commits. A commit that no longer exists counts as everything changed. */
function changedLines(root, sha, files, until = 'HEAD') {
  try {
    const out = git(root, ['--literal-pathspecs', 'diff', '--numstat', sha, until, '--', ...files]);
    return out.split('\n').reduce((sum, line) => sum + (Number.parseInt(line, 10) || 0) + (Number(line.split('\t')[1]) || 0), 0);
  } catch {
    return Infinity;
  }
}

/** The review before publishing: goal and plan against the committed code. A pass approves exactly this commit. */
export async function diff({ repo = '.', task = 'default', goal = '', planText = '', decisions = [], base = null, range = null, mode = null, rebuttal = '', verifier = 'auto', runReviewer = reviewDiff }) {
  if (range || mode === 'staged') throw new Error('Counsel reviews all committed work of a branch. Commit your changes, then pass base, for example base: "origin/main".');
  const root = rootOf(repo);
  // Read once, before the diff: a commit made during the review was not reviewed.
  const head = commitOf(root, 'HEAD');
  if (!head) throw new Error('There is no commit to review yet.');
  const against = base || reviewBase(root);
  if (base && !commitOf(root, base)) throw new Error(`"${base}" is not a commit in ${root}.`);
  const from = against ? git(root, ['merge-base', against, head]).trim() : ask(root, 'hash-object', '-t', 'tree', '/dev/null');
  const approves = !against || coversBranch(root, from, base);
  const state = workState(root);
  const diffText = branchDiff(root, from, head);
  const about = { stage: 'diff', task, reviewed: `${against || 'everything'}...${head.slice(0, 8)}` };
  const uncommitted = ask(root, 'status', '--porcelain') ? 'Uncommitted changes were not reviewed. Commit them first.' : undefined;
  if (!diffText.trim()) return { ...about, action: 'empty', detail: uncommitted || `Nothing is committed on top of ${against}.` };

  const approve = (backend) => {
    if (approves) writeJson(approvalFile(root), { version: 1, headSha: head, task, action: 'proceed', prePr: true, backend, reviewedBaseSha: from, timestamp: new Date().toISOString() });
    return approves;
  };
  const context = buildDiffContextGraph({ repoRoot: root, diffText, ref: head });
  if (!context.cleanDiff.trim()) return { ...about, action: 'proceed', approved: approve('generated files only'), detail: `Only generated files changed (${context.noiseFiles.length}).`, uncommitted };

  const dir = taskDir(root, task);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const saved = readJson(join(dir, 'contract.json'));
  const contract = saved?.status === 'agreed' ? saved : null;
  const roundsPath = join(dir, 'prepr-rounds.json');
  const savedRounds = readJson(roundsPath) || [];
  // A detached checkout has no branch name, only a commit that changes every time.
  const branch = whereIs(root)?.branch.replace(/^[0-9a-f]{40,64}$/, 'detached');
  const priorRounds = savedRounds.filter((r) => !r.branch || r.branch === branch);
  const last = priorRounds.findLast((r) => r.headSha);
  const round = (priorRounds.at(-1)?.round || 0) + 1;

  // Only this branch's own files, or a merge from the base would bury the fixes. A file it added and removed again still counts.
  const files = [...new Set([...(last?.files || []), ...context.sourceFiles])];
  const moved = last && last.headSha !== head;
  const incrementalDiff = moved && commitOf(root, last.headSha) ? git(root, ['--literal-pathspecs', 'diff', last.headSha, head, '--', ...files], { allowFail: true }) : '';
  // One full review misses about half of what a second fresh look finds, so the first round of fixes gets one too.
  const secondLook = moved && last.fullAudits === 1 && last.verdict !== 'PASS';
  // When the starting point moved under a file of this branch, a re-check could miss that a merge dropped work of others: the file itself did not change.
  const startMoved = last && changedLines(root, last.from, context.sourceFiles, from) > 0;
  const fullAudit = !last?.fullAuditSha || secondLook || startMoved || changedLines(root, last.fullAuditSha, files) > FULL_AUDIT_AFTER_LINES;

  // GitHub answers while the reviewer reads and is cut off after that, so it never adds waiting time. The next review sees what is new.
  const reviewing = new AbortController();
  const pastMisses = knownMisses(root).slice(-10);
  const collecting = collectMisses(root, { signal: reviewing.signal }).catch(() => null);
  const review = await runReviewer({
    repoRoot: root,
    verifier,
    goal: goal.trim() || contract?.goal || ask(root, 'log', '-1', '--format=%s', head),
    originalGoal: contract?.goal || '',
    planText: planText.trim() || contract?.agreedPlan || '',
    decisions: mergeDecisions(contract?.decisions || [], readDecisions(decisions)),
    contextGraph: context,
    diff: context.cleanDiff,
    incrementalDiff,
    prevRoundHeadSha: incrementalDiff ? last.headSha : null,
    round,
    rebuttal: rebuttal.trim(),
    priorRounds,
    fullAudit,
    liveFlags: liveFlags(root),
    pastMisses,
  });
  reviewing.abort();
  const missesCheckedAt = (await collecting)?.checkedAt;
  if (!review.executed) return { ...about, action: 'verify_failed', backend: review.backend, error: review.error, uncommitted };

  const findings = Array.isArray(review.findings) ? review.findings : [];
  // Anything but a clear answer approves nothing.
  const onlyMinor = review.verdict === 'CHANGES_NEEDED' && findings.length > 0 && findings.every((f) => f?.severity === 'minor');
  const verdict = onlyMinor ? 'PASS' : review.verdict;
  const action = { PASS: 'proceed', CHANGES_NEEDED: 'revise' }[verdict] || 'verify_failed';
  const { summary = '', backend, latencyMs, fallbackFrom } = review;
  const thisRound = {
    round, from, headSha: head, branch, files, fullAuditSha: fullAudit ? head : last.fullAuditSha, fullAudits: (last?.fullAudits || 0) + (fullAudit ? 1 : 0),
    verdict: review.verdict, summary, findings, rebuttal: rebuttal.trim(), backend, timestamp: new Date().toISOString(),
  };
  // Before the rejection is saved, or an interruption here would leave the old approval usable.
  if (action === 'revise' && readApprovedHead(root)?.headSha === head) rmSync(approvalFile(root), { force: true });
  // What a later review builds on must have answered, and seen the whole branch.
  if (approves && action !== 'verify_failed') writeJson(roundsPath, [...savedRounds.filter((r) => !priorRounds.includes(r)), ...[...priorRounds, thisRound].slice(-5)]);
  recordOutcome(
    { hook: 'Review', task, prePr: approves, action, backend, commit: head, missesCheckedAt, state, findings: findings.map(({ severity, category, file, line, title }) => ({ severity, category, file, line, title })) },
    root,
  );
  const approved = action === 'proceed' && approve(backend);
  return {
    ...about, round, action, approved,
    detail: action === 'proceed' && !approved ? `Not approved for publishing: start the review at ${reviewBase(root) || 'the first commit (leave base out)'}.` : undefined,
    uncommitted, contractUsed: Boolean(contract), backend, fallbackFrom, latencyMs, summary, findings,
    context: { files: context.sourceFiles, generatedFilesLeftOut: context.noiseFiles, siblingRegistries: context.siblingRegistries.map((r) => `${r.path}:${r.lineRange} (missing ${r.addedIdentifier})`) },
  };
}
