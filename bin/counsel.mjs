#!/usr/bin/env node
/** The counsel command, and the same three reviews as an MCP server on stdio. */
import { existsSync, readFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { debate, diff, discover } from '../src/counsel.mjs';
import { install, uninstall } from '../src/install.mjs';
import { collectMisses, knownMisses } from '../src/misses.mjs';
import { logPath, parseRows, recordPath } from '../src/store.mjs';

const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

const USAGE = `counsel ${version}

  counsel install                 Turn Counsel on for Claude Code, Codex and Antigravity
  counsel uninstall               Turn it off again
  counsel discover "<idea>"       Existing code that may already do this
  counsel debate --goal "..." --proposal "..."   Have the plan challenged before the code is written
  counsel diff                    Have what this branch commits reviewed. Nothing waits for it
  counsel stats [--days 7]        What Counsel did, and what it cost
  counsel misses                  What other review bots found on commits Counsel had passed
  counsel mcp                     The same reviews as an MCP server

Debate and diff start no model. They print a question for one sub-agent of yours that has
not seen your chat. Pass its reply to the same command:
  --answer <json or file>

Options for discover, debate and diff:
  --repo <path>       The checkout (default: this folder)
  --task <name>       Links a plan to its review. Use the branch name
  --files a,b         Files the plan touches (discover, debate)
  --decision "who: what they decided"   Can be repeated (debate, diff)
  --rebuttal "..."    Answer to earlier objections or findings
  --base <branch>     Where the branch starts (diff, default: found by itself)
  --goal, --plan      Only needed for diff when no plan was agreed
  --reset             Start the debate over

Exit code: 0 go ahead, 2 something to do first, 1 error.`;

const text = (description) => ({ type: 'string', description });
const REPO = text('Absolute path of the checkout.');
const TASK = text('Branch name. Use the same one for the debate and the review of the code.');
const ANSWER = text('Only in the second call: the reply of your sub-agent, unchanged. Leave everything else out except repo and task.');
const FILES = { type: 'array', items: { type: 'string' }, description: 'Files you expect to change.' };
const DECISIONS = {
  type: 'array',
  description: 'Decisions that limit the solution, with who made them or where they are written.',
  items: { type: 'object', required: ['source', 'text'], properties: { source: { type: 'string' }, text: { type: 'string' } } },
};

const TOOLS = [
  {
    name: 'counsel_discover',
    description: 'Finds existing code in the repository that may already do what you are about to build. Local, free and fast. Call it before you design a solution.',
    inputSchema: { type: 'object', required: ['query'], properties: { query: text('What you plan to build, in a few words.'), targetFiles: FILES, repo: REPO } },
    run: discover,
  },
  {
    name: 'counsel_debate',
    description:
      'Has your plan challenged before you write code, by one sub-agent of yours that has not seen this chat. The first call returns action "ask_reviewer" with the prompt for it. Pass its reply back as `answer`. Then change the proposal or answer each objection with evidence, with the same task, until action is "agreed" (3 rounds at most). The agreed goal and plan are then used to review the code.',
    inputSchema: {
      type: 'object',
      properties: {
        goal: text("The owner's request in their own words. Needed in the first round."),
        proposal: text('Your concrete plan: files, approach, edge cases.'),
        rebuttal: text('From round 2: your answer to each objection id, with evidence.'),
        answer: ANSWER, decisions: DECISIONS, targetFiles: FILES,
        reset: { type: 'boolean', description: 'Start over at round 1.' },
        task: TASK, repo: REPO,
      },
    },
    run: debate,
  },
  {
    name: 'counsel_diff',
    description:
      'Has everything this branch commits reviewed against the goal and the agreed plan, by one sub-agent of yours that has not seen this chat. Commit first, and call it before you open the pull request. The first call returns action "ask_reviewer" with the prompt for it. Pass its reply back as `answer`. When action is "revise", fix the findings. No push or pull request is held back for it.',
    inputSchema: {
      type: 'object',
      properties: {
        goal: text("The owner's request in their own words. Leave it out when a plan was agreed."),
        plan: text('The plan. Leave it out when one was agreed.'),
        rebuttal: text('Why an earlier finding is wrong, with evidence.'),
        decisions: DECISIONS,
        base: text('Where the branch starts, for example origin/main. Leave it out to have it found.'),
        answer: ANSWER, task: TASK, repo: REPO,
      },
    },
    run: ({ plan, ...args }) => diff({ ...args, planText: plan }),
  },
];

/** Drops empty values, so that the defaults of the called function apply. */
const given = (args) => Object.fromEntries(Object.entries(args).filter(([, value]) => value !== undefined && value !== null));

async function answer({ method, params }, defaults) {
  if (method === 'initialize') return { protocolVersion: params?.protocolVersion || '2025-03-26', capabilities: { tools: {} }, serverInfo: { name: 'counsel', version } };
  if (method === 'ping') return {};
  if (method === 'tools/list') return { tools: TOOLS.map(({ run, ...tool }) => tool) };
  if (method !== 'tools/call') return null;
  try {
    const tool = TOOLS.find(({ name }) => name === params?.name);
    if (!tool) throw new Error(`Unknown tool: ${params?.name}`);
    return { content: [{ type: 'text', text: JSON.stringify(await tool.run({ ...defaults, ...given(params.arguments || {}) }), null, 2) }] };
  } catch (err) {
    return { isError: true, content: [{ type: 'text', text: err?.message || String(err) }] };
  }
}

async function serve(defaults) {
  process.stdout.on('error', (err) => err?.code === 'EPIPE' && process.exit(0));
  const send = (message) => process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', ...message })}\n`);
  for await (const line of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
    if (!line.trim()) continue;
    let request;
    try {
      request = JSON.parse(line);
    } catch {
      send({ id: null, error: { code: -32700, message: 'Parse error' } });
      continue;
    }
    if (request?.id === undefined) continue;
    const result = await answer(request, defaults);
    send(result ? { id: request.id, result } : { id: request.id, error: { code: -32601, message: `Method not found: ${request.method}` } });
  }
}

function stats(days) {
  const since = new Date(Date.now() - days * 86_400_000).toISOString();
  const rowsOf = (file) => (existsSync(file) ? parseRows(readFileSync(file, 'utf8')).filter((row) => row.ts >= since) : []);
  const record = rowsOf(recordPath());
  const calls = [...rowsOf(`${logPath()}.old`), ...rowsOf(logPath())];
  const answered = calls.filter((c) => !c.error);
  const tokens = answered.reduce((sum, c) => sum + (c.tokens || 0), 0);
  const count = (hook, test = () => true) => record.filter((r) => r.hook === hook && test(r)).length;
  return {
    days,
    stopped: count('PreToolUse', (r) => r.verdict === 'deny'),
    warned: count('PreToolUse', (r) => r.verdict === 'warn'),
    reminded: count('NextStep'),
    carriedOnAfterReminder: count('NextStep', (r) => r.carriedOn),
    plansSentBack: count('Plan', (r) => r.action !== 'agreed'),
    reviewsSentBack: count('Review', (r) => r.action === 'revise'),
    reviewsPassed: count('Review', (r) => r.action === 'proceed' && r.prePr),
    missed: new Set(record.filter((r) => r.hook === 'Miss').map((r) => r.url)).size,
    liveChecks: answered.length,
    liveChecksFailed: calls.length - answered.length,
    averageMs: answered.length > 0 ? Math.round(answered.reduce((sum, c) => sum + (c.ms || 0), 0) / answered.length) : 0,
    costUsd: Number(((tokens * 0.042) / 1e6).toFixed(4)),
    lastWarnings: record.filter((r) => r.hook === 'PreToolUse').slice(-10).map(({ ts, verdict, category, rule, target }) => ({ ts, verdict, what: category || rule, target })),
  };
}

const show = (result) => console.log(JSON.stringify(result, null, 2));

function readFlags(args) {
  const string = { type: 'string' };
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      repo: string, task: string, files: string, goal: string, proposal: string, plan: string, rebuttal: string, answer: string,
      base: string, mode: string, range: string, days: string, decision: { type: 'string', multiple: true }, reset: { type: 'boolean' },
      'pre-pr': { type: 'boolean' }, // every review is one now
    },
  });
  const { files, decision, plan, days, 'pre-pr': _, ...rest } = values;
  if (rest.answer && !rest.answer.includes('{')) rest.answer = readFileSync(rest.answer, 'utf8');
  return { positionals, days: Number(days || 7), options: given({ ...rest, planText: plan, decisions: decision, targetFiles: files?.split(',').map((f) => f.trim()).filter(Boolean) }) };
}

async function main([command, ...args]) {
  if (!command || /^(?:-h|--help|help)$/.test(command)) return console.log(USAGE);
  const { positionals, days, options } = readFlags(args);
  if (/^(?:un)?install(?:-hooks)?$/.test(command)) {
    const result = command.startsWith('un') ? uninstall() : install();
    if (result.problems?.length > 0) process.exitCode = 1;
    return show(result);
  }
  if (command === 'mcp') return serve({ ...options, repo: resolve(options.repo || '.') });
  if (command === 'stats') return show(stats(days));
  if (command === 'discover') {
    if (positionals.length === 0) throw new Error('Say what you plan to build: counsel discover "<idea>"');
    return show(discover({ ...options, query: positionals.join(' ') }));
  }
  if (command === 'misses') {
    const repo = resolve(options.repo || '.');
    const { passed, error } = await collectMisses(repo, { fromStart: true });
    const misses = knownMisses(repo);
    if (error) process.exitCode = 1;
    return show({ error, passedCommits: passed, commitsWithMisses: new Set(misses.map((m) => m.commit)).size, misses: misses.map(({ title, file, line, url }) => ({ title, file, line, url })) });
  }
  if (command !== 'debate' && command !== 'diff') throw new Error(`Unknown command "${command}". See counsel --help.`);
  const result = await (command === 'debate' ? debate : diff)(options);
  if (!['agreed', 'proceed', 'empty'].includes(result.action)) process.exitCode = 2;
  show(result);
}

main(process.argv.slice(2)).catch((err) => {
  console.error(err?.message || String(err));
  process.exitCode = 1;
});
