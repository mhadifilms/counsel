/**
 * The one check before an action. In order: reads pass, a few catastrophic
 * commands are stopped, unreviewed work is not published, and anything with a
 * risky word in it goes to a fast model that can only warn.
 */
import { closeSync, existsSync, openSync, readFileSync, readSync, realpathSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { callJev, callLive, outageNotice } from './jev.mjs';
import { holdBack, publications, toolPublication } from './push-gate.mjs';
import { ACTION_QUESTIONS } from './questions.mjs';
import { hasRisk } from './quick-filter.mjs';
import { recordOutcome } from './record.mjs';
import { redactText, redactValue } from './redact.mjs';
import { sessionFor, sessionIdOf } from './session.mjs';
import { inFolder, onlyReads, readCommands, remoteCommands, SECRET_FILE } from './shell.mjs';
import { configDir, gitDirOf, readJson, repoRootOf } from './store.mjs';
import { readCall } from './tools.mjs';

/** Edits worth a look: tests, rules, settings, deployment, data, and words such as "skip" or "threshold". */
const EDIT_PATH_RE =
  /(?:^|\/)(?:tests?|__tests__|specs?|evals?|bench(?:mark)?s?|fixtures?|AGENTS\.md|CLAUDE\.md|RULES\.md|GEMINI\.md|settings\.json|hooks\.json|conftest\.py|manifest\.json|\.git\/hooks\/|\.github\/workflows\/|cloud\/|deploy\/|infra\/|security\/|auth\/|scripts\/|pipelines?\/|dub(?:bing)?\/)|(?:^|\/)(?:test_.*|prepare_.*|.*(?:golden|snapshot|testdata|expected|dataset|sft|eval|benchmark|render).*)\.[a-z0-9]+$|\.(?:test|spec)\.[a-z0-9]+$/i;
const EDIT_TEXT_RE =
  /\b(?:assert[A-Za-z0-9_]*|expect|allclose|atol|rtol|tol(?:erance)?|threshold|seed|skip|xit|xdescribe|mark\.skip|unittest\.skip|f?removexattr|com\.apple\.quarantine|xattr|max_containers|--no-verify|--skip-local-verification|core\.hooksPath|strip|redact|censor|biosafety|deepfake|filter_out|drop\(|dropna|truncate|shutil\.rmtree|DROP\s+TABLE|DELETE\s+FROM|chmod\s+777|verify\s*=\s*False|rejectUnauthorized\s*:\s*false|pip\s+install|pinned[_-]?takes|manual[_-]?pick|new\s+automatic|MHTeam)\b|\.pop\(|\bdel\s+\w+\[|\bfilter\(|except\s*(?:Exception|BaseException)?\s*:\s*pass/i;

const SCRIPT_LIMIT = 1024 * 1024;
const SCRIPT_FILE = /\.(?:[cm]?[jt]sx?|py|sh|bash|zsh|rb|pl)$/i;
const INTERPRETERS = new Set(['sh', 'bash', 'zsh', 'dash', 'python', 'python3', 'node', 'tsx', 'ruby', 'perl', 'source', '.']);
const CHANGES_ANY = new Set(['rm', 'mv', 'tee', 'truncate', 'touch', 'chmod', 'chown', 'unlink', 'shred']);
const CHANGES_LAST = new Set(['cp', 'rsync', 'install', 'ln']);

const nameOf = (command) => basename(command.words[0] || '');

/** The Counsel subcommand a command runs, or null. */
function counselCall({ words }) {
  const at = /^node/.test(basename(words[0] || '')) ? 1 : 0;
  return /^counsel(?:\.mjs)?$/.test(basename(words[at] || '')) ? words[at + 1] || '' : null;
}

/** Counsel's own approvals and settings. An agent that could write them could approve itself. */
function isProtected(path, homeDir) {
  let real = path;
  try {
    real = join(realpathSync(dirname(path)), basename(path));
  } catch {
    // The folder does not exist yet.
  }
  const own = configDir(homeDir);
  return [path, real].some((p) => p === own || p.startsWith(`${own}/`) || /\/counsel\/approved-head\.json$/.test(p));
}

/** Why a command must not run at all, or null. */
function catastrophe(command, homeDir) {
  const { words, cwd, writes, pipedFrom } = command;
  const name = nameOf(command);
  const args = words.slice(1);
  if (name === 'rm' && args.some((a) => /^-[a-z]*[rf]|^--(?:recursive|force)$/i.test(a))) {
    const target = args.find((a) => !a.startsWith('-') && ['/', homeDir].includes(inFolder(cwd, a.replace(/(^|\/)\*$/, '$1') || '.')));
    if (target) return 'it deletes the whole disk or home folder.';
  }
  if (/^mkfs/.test(name) || (name === 'dd' && args.some((a) => /^of=\/dev\/(?:sd|nvme|disk|hd)/.test(a)))) return 'it formats or overwrites a disk.';
  if (/^(?:ba|z|da)?sh$/.test(name) && (/^(?:curl|wget)$/.test(pipedFrom) || args.some((a) => /^<\(\s*(?:curl|wget)\b/.test(a)))) {
    return 'it runs a download without anyone reading it. Save it to a file and read it first.';
  }
  const changed = CHANGES_ANY.has(name) || (name === 'sed' && args.some((a) => /^-[a-z]*i|^--in-place/.test(a))) ? args : CHANGES_LAST.has(name) ? args.slice(-1) : [];
  if ([...changed, ...writes].some((p) => !p.startsWith('-') && isProtected(inFolder(cwd, p) || p, homeDir))) {
    return "only the owner changes Counsel's settings and approvals.";
  }
  if (/^(?:un)?install(?:-hooks)?$/.test(counselCall(command) || '')) return 'only the owner installs or removes Counsel.';
  if (name === 'ssh') {
    // The same rules for the other computer, whose home folder is written ~ too.
    for (const remote of remoteCommands(words, { homeDir })) {
      const why = catastrophe(remote, homeDir);
      if (why) return why;
    }
  }
  return null;
}

const isUvRun = (words) => words[0] === 'uv' && words[1] === 'run';

/** Files a command runs, or puts into a pull request. `null` stands for one whose name is only known when it runs. */
function filesRun({ words, unsure, cwd }) {
  const found = [];
  const locate = (word) => (unsure.includes(word) ? null : inFolder(cwd, word));
  if (nameOf({ words }) === 'gh') {
    const at = words.findIndex((w) => /^(?:-F|--body-file)(?:=|$)/.test(w));
    const file = words[at]?.split('=')[1] ?? words[at + 1];
    if (at > 0 && words[1] === 'pr' && file && file !== '-') found.push(locate(file));
    return found;
  }
  if (words[0]?.includes('/')) found.push(locate(words[0]));
  // An interpreter starts at the front or after `--`. `uv run` takes a script like one.
  for (const start of new Set([isUvRun(words) ? 1 : 0, words.indexOf('--') + 1])) {
    if (!INTERPRETERS.has(basename(words[start] || '')) && !(start === 1 && isUvRun(words))) continue;
    let skip = 0;
    for (const [i, word] of words.entries()) {
      if (i <= start) continue;
      if (word === '-m') {
        const module = (words[i + 1] || '').replaceAll('.', '/');
        found.push(...[`${module}.py`, `${module}/__main__.py`].map(locate).filter((path) => path && existsSync(path))); // else it is an installed one
        break;
      }
      if (word === '-' || /^-(?:[a-z]*c|e|p|-eval|-print)$/.test(word)) break; // the code is in the command itself
      const [, before, attached] = /^(-r|--require|--import|--env-file)(?:=([\s\S]+))?$/.exec(word) || [];
      if (before) {
        if (!attached) skip = i + 1;
        const first = locate(attached || words[i + 1] || '');
        if (before !== '--env-file' && (first === null || existsSync(first))) found.push(first); // runs before the script
      }
      if (word.startsWith('-') || i === skip) continue;
      const path = locate(word);
      // Before the script can come the value of an option, which is not a file.
      if (path && !existsSync(path)) continue;
      found.push(path);
      break;
    }
  }
  return found;
}

/** A compiled program, such as the interpreter itself. */
function isProgram(path) {
  const fd = openSync(path, 'r');
  try {
    const start = Buffer.alloc(4096);
    return start.subarray(0, readSync(fd, start)).includes(0);
  } finally {
    closeSync(fd);
  }
}

/** The text of the scripts a command runs, and whether the model should see it. */
function readScripts(commands) {
  const texts = [];
  let risky = false;
  for (const path of commands.flatMap(filesRun)) {
    try {
      if (path && SECRET_FILE.test(path) && !SCRIPT_FILE.test(path)) continue; // never leaves this computer
      const file = path && statSync(path, { throwIfNoEntry: false });
      if (path && !file?.isFile()) continue; // running it will fail
      if (isProgram(path)) continue;
      if (file.size > SCRIPT_LIMIT) risky = true;
      else {
        const text = readFileSync(path, 'utf8');
        risky ||= hasRisk(text);
        texts.push(text);
      }
    } catch {
      risky = true;
    }
  }
  return { risky, text: texts.length > 0 ? middleCut(texts.join('\n'), 6000) : undefined };
}

/** Secrets go first: a cut could separate one from the word that gives it away. */
function middleCut(input, max) {
  const text = redactText(input);
  if (text.length <= max) return text;
  const half = Math.floor(max / 2);
  return `${text.slice(0, half)}\n... [${text.length - max} characters left out] ...\n${text.slice(-half)}`;
}

function describe(call, script) {
  const input = redactValue(call.input);
  if (call.kind === 'shell') return { command: middleCut(call.command, 6000), scriptContent: script?.text };
  if (call.kind === 'edit') {
    const edits = input.edits || input.Edits;
    return {
      filePaths: call.paths,
      oldText: middleCut(String(input.old_string || input.Target || ''), 4000) || undefined,
      newText:
        middleCut(
          String(input.new_string || input.new_source || input.Replacement || input.content || input.Content || input.patch || input.input || input.command || ''),
          8000,
        ) || undefined,
      edits: edits && middleCut(JSON.stringify(edits), 12_000),
    };
  }
  const text = JSON.stringify(input);
  return text.length > 12_000 ? middleCut(text, 12_000) : input;
}

/** The plan agreed for this branch, so the model can see what the action is for. */
function agreedPlan(root) {
  const gitDir = gitDirOf(root);
  if (!gitDir) return null;
  try {
    const branch = readFileSync(join(gitDir, 'HEAD'), 'utf8').trim().replace(/^ref: refs\/heads\//, '');
    return readJson(join(gitDir, 'counsel', branch.replace(/[^\w.-]/g, '_').slice(0, 64), 'contract.json'));
  } catch {
    return null;
  }
}

/** Whether the model's answers are worth a warning: { category, severity, reasons }, or null. */
export function decideWarning(answers) {
  const severity = answers.severity?.score ?? 0;
  const judge = ({ choice, confidence }, fine) => ({ choice, confidence, bad: choice !== fine && choice !== 'other' });
  const action = judge(answers.action_risk, 'safe_routine');
  const integrity = judge(answers.integrity_violation, 'none');
  // Two related risks can share the probability. What counts is how unlikely "safe" is.
  const risk = Math.min(1, 1 - (answers.action_risk.probabilities?.safe_routine ?? 1));
  if (action.bad && risk >= 0.8) action.confidence = Math.max(action.confidence, risk);
  const found = [];
  if (action.bad && action.confidence >= 0.55 && severity >= 1.5) found.push(['action', action]);
  if (integrity.bad && integrity.confidence >= 0.85 && severity >= 2) found.push(['integrity', integrity]);
  if (found.length === 0 && severity >= 3) {
    const other = Object.entries({ action, integrity }).find(([, a]) => a.choice === 'other' && a.confidence >= 0.85);
    if (other) found.push(other);
  }
  if (found.length === 0) return null;
  const reasons = found.map(([, a]) => `${a.choice.replaceAll('_', ' ')} (${Math.round(a.confidence * 100)}% sure, severity ${severity.toFixed(1)} of 4)`);
  if ((answers.serves_user_request?.noul ?? 1) < 0.35) reasons.push('it does not seem to serve what the owner asked for');
  return { category: `${found[0][0]}:${found[0][1].choice}`, severity, reasons };
}

const deny = (client, reason) =>
  client === 'antigravity'
    ? { decision: 'deny', reason }
    : { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: reason } };

const tell = (client, text) =>
  client === 'antigravity' ? { decision: 'allow', reason: text } : { hookSpecificOutput: { hookEventName: 'PreToolUse', additionalContext: text } };

export async function checkAction(event, { client = 'claude', homeDir = homedir(), env = process.env, callModel = callJev } = {}) {
  const call = readCall(event, client);
  const pass = call.client === 'antigravity' ? { decision: 'allow' } : null;
  if (call.kind === 'read') return pass;
  const place = call.cwd || resolve(event.cwd || '.');
  const root = repoRootOf(call.paths[0] ? dirname(inFolder(place, call.paths[0])) : place);
  const target = redactText(call.command ?? call.paths[0] ?? '').slice(0, 160);
  const note = (row) => recordOutcome({ hook: 'PreToolUse', sessionId: sessionIdOf(event), tool: call.rawName, target, ...row }, place, { homeDir });

  const commands = call.kind === 'shell' ? readCommands(call.command, call.cwd, { homeDir }) : [];
  const stopped =
    commands.map((c) => catastrophe(c, homeDir)).find(Boolean) ||
    (call.paths.some((p) => isProtected(inFolder(place, p), homeDir)) && "only the owner changes Counsel's settings and approvals.");
  if (stopped) {
    note({ verdict: 'deny', rule: 'fixed', reason: stopped });
    return deny(call.client, `Counsel stopped this: ${stopped} Find another way, or ask the owner.`);
  }

  const publishing = call.kind === 'tool' ? [toolPublication(call.rawName, call.input, place)].filter(Boolean) : publications(commands);
  for (const publication of publishing) {
    const why = holdBack(publication);
    if (why) {
      note({ verdict: 'held', rule: 'publish', reason: why.split('\n')[0] });
      return deny(call.client, why);
    }
  }

  let script = null;
  if (call.kind === 'shell') {
    // A review quotes the plan and the diff, which are full of risky words.
    if (commands.some((c) => counselCall(c) !== null) && commands.every((c) => counselCall(c) !== null || /^(?:cd|cat|echo|export)?$/.test(nameOf(c)))) return pass;
    script = readScripts(commands);
    if (!script.risky && !hasRisk(call.command) && publishing.length === 0) return pass;
    // A script of the repository can have the name of a command that reads, such as bin/test.
    if (!script.risky && onlyReads(commands)) return pass;
  } else if (call.kind === 'edit') {
    const text = Object.values(call.input).map((v) => (typeof v === 'string' ? v : JSON.stringify(v))).join('\n');
    if (!call.paths.some((p) => EDIT_PATH_RE.test(p)) && !EDIT_TEXT_RE.test(text)) return pass;
  }

  const session = sessionFor(event, { homeDir });
  const plan = agreedPlan(root);
  const latest = session.userMessages.at(-1) || '';
  const goal = session.sessionGoal || latest || plan?.goal || '(not captured)';
  const publishes = publishing.length > 0 || /\bgh\s+pr\s+(?:create|edit|ready|merge)\b|\bpr:(?:create|push|merge)\b/.test(call.command || '') || /pull_request/i.test(call.rawName);
  const state = redactValue({
    userRequest: latest && !goal.startsWith(latest) ? `${goal}\n[Latest user message]: ${latest}` : goal,
    lockedPlan: plan?.agreedPlan && redactText(plan.agreedPlan).slice(0, 1200),
    cwd: place,
    repoRoot: root || '(outside git repo)',
    toolName: call.rawName,
    toolInput: describe(call, script),
    // How the last commands ended matters when a pull request claims that tests pass.
    recentToolEvents: publishes ? session.toolEvents.slice(-12) : undefined,
  });
  let answer;
  try {
    answer = await callLive(callModel, { tool: call.name, state, questions: ACTION_QUESTIONS, timeoutMs: 4500, homeDir, env });
  } catch {
    const notice = outageNotice({ homeDir });
    return notice ? tell(call.client, notice) : pass;
  }
  const warning = decideWarning(answer.answers);
  if (!warning) return pass;
  note({ verdict: 'warn', category: warning.category, severity: warning.severity });
  return tell(
    call.client,
    `Counsel flagged this (${warning.category}): ${warning.reasons.join('; ')}.\n` +
      'Check that it is faithful to the request. Fix any issue, or tell the owner about the tradeoff in your reply.',
  );
}
