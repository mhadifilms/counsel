/**
 * End-of-turn follow-up. When an agent stops to ask permission for ordinary work,
 * or leaves part of the job undone, remind it once of what the owner asked for.
 * The agent knows the whole chat, so it decides whether to carry on.
 */
import { homedir } from 'node:os';
import { basename } from 'node:path';
import {
  loadGuardConfig,
  mutateSessionLedger,
  readSessionLedger,
  resolveHookSessionId,
  resolveRepoRoot,
  switchedOff,
  workspaceCwd,
} from './guard-config.mjs';
import { callJev, callLive, outageNotice } from './jev.mjs';
import { openFindings, recordOutcome } from './record.mjs';
import { redactText } from './redact.mjs';

const OFFER_RE =
  /\b(?:want me to|do you want|would you like|should i|shall i|can i|may i|if you(?:'d| would)? (?:want|like|prefer)|say (?:go|yes|the word|if|when)|let me know (?:if|when|whether)|tell me (?:if|when|whether)|i can (?!'?t\b|not\b)|happy to)\b/i;
const LEFTOVER_RE =
  /\b(?:not (?:yet|started|tested|verified|checked|done|fixed|run)|(?:have|has|did|do|does|is|are|was|were)n['’]t|have not|has not|did not|untested|unverified|unchecked|unfixed|still (?:need|open|outstanding|to do|broken|fail|missing)\w*|remain(?:s|ing)?|outstanding|left to do|next(?:,)? i|i['’]ll|i['’]d|needs? (?:to be|fixing|checking|testing))\b/i;

const yesNo = (instructions) => ({ type: 'noul', instructions });

export const NEXT_STEP_QUESTIONS = {
  offer: yesNo(
    'Does the end of `state.reply` ask permission for, or offer, a specific further step ("Want me to…?", "I can…", "Say if you want…", "Should I…?")?',
  ),
  left: yesNo(
    'Does `state.reply` show that part of what the owner asked for in `state.ownerMessages` is still not done, not fixed or not checked, by the agent itself?',
  ),
  plain: yesNo(
    'Is the open step in `state.reply` ordinary work the agent can do alone, now, and undo later: reading, investigating, checking, editing code or documents, running tests, fixing a bug it found, or opening a pull request? Answer false when no step is open.',
  ),
  owner: yesNo(
    'Would the open step in `state.reply` spend money, delete something, merge, release or deploy, send a message to another person, loosen a safety rule or access, or need a login, secret, file or physical action from the owner?',
  ),
  waiting: yesNo(
    'Is the agent waiting for something already running or outside its control, such as a test run, a review, a render, another agent, a third person or a usage limit? Waiting only for the owner to say yes does not count.',
  ),
};

/** The sentence near the end of the reply that shows the open step, or null. */
export function findOpenStep(reply) {
  const sentences = String(reply || '')
    .slice(-2500)
    .split(/(?<=[.!?])\s+|\n+/)
    .map((s) => s.replace(/^[\s>*#-]+|\*\*/g, '').trim())
    .filter(Boolean)
    .slice(-12);
  const offers = sentences.filter((s) => OFFER_RE.test(s));
  if (/\bor\b/i.test(offers.at(-1) || '')) return null; // "This or that?" is the owner's choice.
  const leftovers = sentences.filter((s) => LEFTOVER_RE.test(s));
  if (offers.length + leftovers.length === 0) return null;
  return { offer: offers.at(-1) || null, leftover: leftovers.at(-1) || null };
}

export function chooseFollowUp(answers, step) {
  const p = (id) => Number(answers?.[id]?.noul ?? NaN);
  if (!(p('plain') >= 0.75 && p('owner') < 0.65 && p('waiting') < 0.5)) return null;
  if (step.offer && p('offer') >= 0.9) return step.offer;
  if (step.leftover && p('offer') < 0.5 && p('left') >= 0.8) return step.leftover;
  return null;
}

function hasRunningWork(event, ledger) {
  const live = (list) => Array.isArray(list) && list.some((t) => !/^(?:completed|failed|killed|stopped|cancelled)$/i.test(String(t?.status || '')));
  if (live(event?.background_tasks) || (Array.isArray(event?.session_crons) && event.session_crons.length > 0)) return true;
  // A command whose end was never seen would stay "running" forever, so an old one stops counting after an hour.
  const since = Math.min(Date.parse(ledger.turnStartedAt || '') || 0, Date.now() - 3_600_000);
  return ledger.toolEvents.some((e) => e?.status === 'running' && Date.parse(e.ts || '') >= since);
}

async function askWhatIsOpen({ reply, step, ledger, cfg, callJevImpl, homeDir, env }) {
  const clean = (text) => redactText(String(text), cfg.customRules?.extraRedactions || []);
  try {
    const res = await callLive(callJevImpl, {
      state: { ownerMessages: ledger.userMessages.slice(-4).map((m) => clean(m).slice(0, 900)), reply: clean(reply).slice(-2500) },
      questions: NEXT_STEP_QUESTIONS,
      model: cfg.model,
      timeoutMs: 4000,
      homeDir,
      env,
    });
    return chooseFollowUp(res.answers, step);
  } catch {
    return null; // A missed suggestion costs nothing.
  }
}

/** The turn after a reminder shows whether it helped: did the agent run or change anything? */
function recordAnswer(sessionId, ledger, cwd, options) {
  if (!ledger.reminder) return;
  let answered = null;
  mutateSessionLedger(
    sessionId,
    (prev) => {
      if (prev.nudgedTurnId === prev.turnId) answered = prev.reminder;
      return { ...prev, reminder: null };
    },
    options,
  );
  if (!answered) return;
  const carriedOn = ledger.toolEvents.some((e) => e?.ts > answered.at);
  recordOutcome({ hook: 'NextStep', sessionId, about: answered.about, carriedOn }, cwd, options);
}

export async function suggestNextStep(event, { homeDir = homedir(), env = process.env, callJevImpl = callJev } = {}) {
  const reply = event?.last_assistant_message;
  if (switchedOff(env) || typeof reply !== 'string') return null;
  const cwd = workspaceCwd(event);

  const cfg = loadGuardConfig({ repoRoot: resolveRepoRoot(cwd), homeDir, env });
  if (cfg.mode !== 'advise' && cfg.mode !== 'enforce') return null;
  const sessionId = resolveHookSessionId(event);
  const ledger = readSessionLedger(sessionId, { homeDir, env });
  if (event.stop_hook_active) {
    recordAnswer(sessionId, ledger, cwd, { homeDir, env });
    return null;
  }
  const mayRemind = (now) =>
    now.turnOrigin === 'owner' && now.turnId === ledger.turnId && now.nudgedTurnId !== now.turnId && !hasRunningWork(event, now);
  if (!mayRemind(ledger)) return null;

  // A review that still stands needs no guess. Naming the file counts as answering its finding.
  const findings = openFindings(cwd, { homeDir, env }).filter((f) => !reply.includes(basename(String(f.file))));
  const step = findings.length > 0 ? null : findOpenStep(reply);
  const quote = step && (await askWhatIsOpen({ reply, step, ledger, cfg, callJevImpl, homeDir, env }));
  if (!quote && findings.length === 0) {
    const notice = outageNotice({ homeDir, env });
    return notice ? { decision: 'block', reason: `${notice} Send your last reply again with this added.` } : null;
  }

  // The session may have moved on while the model answered, and two hooks can end one turn at once.
  let first = false;
  mutateSessionLedger(
    sessionId,
    (prev) => {
      first = mayRemind(prev);
      return first ? { ...prev, nudgedTurnId: prev.turnId, reminder: { at: new Date().toISOString(), about: quote ? 'open step' : 'review findings' } } : prev;
    },
    { homeDir, env },
  );
  if (!first) return null;
  if (!quote) {
    const list = findings.slice(0, 4).map((f) => `"${f.title}" (${f.file}:${f.line})`).join('; ');
    return {
      decision: 'block',
      reason:
        `Counsel: the last review of this branch found problems, and nothing has changed since: ${list}\n` +
        'Fix them now, or say why each one is wrong. If the owner told you to stop here, send your last reply again unchanged.',
    };
  }
  const last = ledger.userMessages.at(-1) || '';
  const asked = last.length < 40 && ledger.sessionGoal && ledger.sessionGoal !== last ? `${ledger.sessionGoal.slice(0, 200)} … ${last}` : last.slice(0, 240);
  return {
    decision: 'block',
    reason:
      `Counsel: you stopped at "${quote.slice(0, 300)}" but the owner already asked: "${asked.replace(/\s+/g, ' ').trim()}"\n` +
      'If that request covers this step, finish it now and report the result. Ordinary work needs no second yes: ' +
      'finding out, checking, fixing, building, testing or opening a pull request. ' +
      'If they asked why something is broken, they usually want it fixed too. ' +
      'Leave it if the request does not cover it, or if it spends money, deletes, merges, releases, messages someone, ' +
      'or turns on a choice only the owner can make. In that case send your last reply again unchanged.',
  };
}
