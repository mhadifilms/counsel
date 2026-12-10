#!/usr/bin/env node
/**
 * counsel CLI & stdio MCP Server (zero dependencies).
 *
 * Commands:
 *   counsel init                              Print setup snippets for Claude Code / Codex / Cursor / T3
 *   counsel discover "<idea>" [--repo .]      Instant $0.00 Ponytail v2 reuse-first scan
 *   counsel plan --goal "..." --proposal "..." [--decision "src: text"] [--interactive] [--task id]
 *   counsel debate --goal "..." --proposal "..." [--rebuttal "..."] [--max-rounds 3] [--verifier auto] [--task id]
 *   counsel diff [--pre-pr] [--base origin/main] [--range A..B] [--goal "..."] [--rebuttal "..."]
 *                [--verifier auto|claude|codex|gemini|openai|none] [--receipt]
 *   counsel budget [--task id]                Report exact token usage, debate rounds, & locked contract
 *   counsel mcp [--repo .] [--verifier auto]  Run stdio JSON-RPC 2.0 MCP server
 */

import { readFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { budget, debate, diff, discover, plan } from '../src/counsel.mjs';
import { evaluatePreToolUse, installHooks } from '../src/hook.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = resolve(__dirname, '..');

function usage() {
  console.log(`counsel v1.2.0 — Model-agnostic Idea-Phase Plan Debate, Enforced Pre-Push Hook & Pre-PR Fresh-Context Counsel

Usage:
  counsel init
  counsel install-hooks                     Install PreToolUse push/PR gate + global rules for Codex, Claude & Antigravity
  counsel hook [--client codex|claude|antigravity]  PreToolUse hook handler (reads JSON on stdin)
  counsel discover "<idea or capability>" [--repo .] [--files a,b]
  counsel plan --goal "..." --proposal "..." [--decision "src: text"] [--brief path.json] [--files a,b] [--interactive] [--task id]
  counsel debate --goal "..." --proposal "..." [--rebuttal "..."] [--decision "src: text"] [--brief path.json]
                 [--files a,b] [--verifier auto|claude|codex|gemini|openai|none] [--max-rounds 3] [--fast-pass] [--reset] [--task id] [--repo .]
  counsel diff [--pre-pr] [--mode working|staged] [--base origin/main] [--range A..B] [--goal "..."] [--plan "..."]
               [--rebuttal "..."] [--decision "src: text"] [--brief path.json] [--verifier auto|claude|codex|gemini|openai|none]
               [--interactive] [--deep] [--include-untracked] [--no-untracked] [--receipt] [--task id] [--repo .]
  counsel budget [--task id] [--repo .]
  counsel mcp [--repo .] [--verifier auto|claude|codex|gemini|openai|none]

Exit codes:
  0  proceed / agreed / clean
  2  action required (revise, simplify, reuse_existing, clarify, verify, escalate_human, human_review, verify_failed)
  1  invalid usage, git error, or provider error
`);
}

function loadOptionalBrief(briefPath) {
  if (!briefPath) return {};
  return JSON.parse(readFileSync(resolve(briefPath), 'utf8'));
}

const MCP_TOOLS = [
  {
    name: 'counsel_discover',
    description:
      'Ponytail v2 Reuse-First Radar ($0.00, local). Run BEFORE designing a solution to discover existing functions, services, jobs, or utilities in the repository that already cover or overlap the requested capability. Always pass `repo` (absolute workspace path) when running via a global MCP server.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['query'],
      properties: {
        query: { type: 'string', description: 'Short description or keywords for the capability you plan to build.' },
        targetFiles: { type: 'array', items: { type: 'string' }, description: 'Optional files you expect to touch.' },
        repo: { type: 'string', description: 'Absolute path to the target Git repository root.' },
      },
    },
  },
  {
    name: 'counsel_plan',
    description:
      'Fast Stage 1 plan self-check BEFORE writing code (~80ms, ~$0.0002). Uses Reuse Radar + TypeSafe Jev to catch wheel-reinvention, over-engineering, and decision conflicts. For non-trivial changes where you want a fresh-context senior engineer to read repo files and debate your exact plan until agreement, use `counsel_debate`.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['goal', 'proposal'],
      properties: {
        goal: { type: 'string', description: 'Verbatim user request / problem being solved.' },
        proposal: { type: 'string', description: 'Concrete minimal plan before editing code.' },
        decisions: {
          type: 'array',
          description: 'Sourced constraints/decisions from Slack, Linear, emails, or repo owners.',
          items: {
            type: 'object',
            required: ['source', 'text'],
            properties: { source: { type: 'string' }, text: { type: 'string' } },
          },
        },
        interactionMode: {
          type: 'string',
          enum: ['silent', 'interactive'],
          description: 'Default "silent". Use "interactive" only when user invited questions.',
        },
        targetFiles: { type: 'array', items: { type: 'string' } },
        task: { type: 'string', description: 'Stable task/branch ID for caching, contract locking, & budgets.' },
        repo: { type: 'string', description: 'Absolute path to the target Git repository root.' },
      },
    },
  },
  {
    name: 'counsel_debate',
    description:
      'Idea-Phase Plan Debate BEFORE writing code. Hands your verbatim goal + exact concrete plan + Reuse Radar hits to a fresh-context read-only reviewer that actually reads repository files and challenges concrete flaws, wheel-reinvention, over-engineering, or goal mismatch. Argue back-and-forth (passing revised `proposal` and/or evidence-backed `rebuttal` on the same `task` ID, max 3 rounds) until `action: "agreed"` locks `.git/counsel/<task>/contract.json` for later Pre-PR verification.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        goal: { type: 'string', description: 'Verbatim user request / acceptance criteria (required on round 1; locked thereafter).' },
        proposal: { type: 'string', description: 'Exact concrete implementation plan (files, approach, data flow, edge cases).' },
        rebuttal: { type: 'string', description: 'Round 2+: evidence-backed response addressing each prior objection id (e.g. "obj-1: ...").' },
        decisions: {
          type: 'array',
          description: 'Sourced constraints/decisions from user, issue tracker, or repo docs.',
          items: {
            type: 'object',
            required: ['source', 'text'],
            properties: { source: { type: 'string' }, text: { type: 'string' } },
          },
        },
        targetFiles: { type: 'array', items: { type: 'string' }, description: 'Files the plan expects to edit or create.' },
        verifier: { type: 'string', enum: ['auto', 'claude', 'codex', 'gemini', 'openai', 'none'] },
        maxRounds: { type: 'integer', minimum: 1, maximum: 5, description: 'Max debate rounds before escalating to human (default 3).' },
        forceDebate: { type: 'boolean', description: 'Default true (always run fresh-context reviewer). Set false to let Jev fast-pass trivial plans.' },
        reset: { type: 'boolean', description: 'Reset prior debate history for this task ID and start at round 1.' },
        task: { type: 'string', description: 'Stable task/branch ID shared between counsel_debate and counsel_diff.' },
        repo: { type: 'string', description: 'Absolute path to the target Git repository root.' },
      },
    },
  },
  {
    name: 'counsel_diff',
    description:
      'Pre-PR Fresh-Context Audit & Diff Gate. Set `prePr: true` right before opening/updating a PR to disregard all builder chat context, auto-load the locked goal + agreed plan from `.git/counsel/<task>/contract.json`, and run a fresh-context read-only reviewer judging: (1) Goal vs. Actual Implementation ("was it done the right way?") and (2) concrete bugs/security/untouched sibling registries. Pass `rebuttal` if arguing back on a previous finding.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        goal: { type: 'string', description: 'Verbatim goal (auto-loaded from locked contract if omitted).' },
        plan: { type: 'string', description: 'Agreed plan (auto-loaded from locked contract if omitted).' },
        rebuttal: { type: 'string', description: 'Optional evidence-backed rebuttal to prior pre-PR findings.' },
        decisions: {
          type: 'array',
          items: {
            type: 'object',
            required: ['source', 'text'],
            properties: { source: { type: 'string' }, text: { type: 'string' } },
          },
        },
        mode: { type: 'string', enum: ['working', 'staged'] },
        interactionMode: { type: 'string', enum: ['silent', 'interactive'] },
        base: { type: 'string', description: 'Branch base ref (e.g. origin/main) to review committed branch changes.' },
        range: { type: 'string', description: 'Explicit git commit range (e.g. HEAD~1..HEAD).' },
        includeUntracked: { type: 'boolean', description: 'Defaults to true in working mode so new files are audited.' },
        verifier: { type: 'string', enum: ['auto', 'claude', 'codex', 'gemini', 'openai', 'none'] },
        prePr: { type: 'boolean', description: 'Always run fresh-context Goal-vs-Implementation + correctness audit before opening a PR.' },
        deep: { type: 'boolean', description: 'Force Stage 3 scoped adversarial verification even if Jev signals low risk.' },
        task: { type: 'string', description: 'Stable task/branch ID matching counsel_debate / counsel_plan.' },
        repo: { type: 'string', description: 'Absolute path to the target Git repository root.' },
      },
    },
  },
  {
    name: 'counsel_status',
    description: 'Report TypeSafe Jev token usage, cache hits, debate rounds, verifier runs, and locked contract status for a task.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        task: { type: 'string' },
        repo: { type: 'string', description: 'Absolute path to the target Git repository root.' },
      },
    },
  },
];

async function runMcpServer({ defaultRepo, defaultVerifier }) {
  process.stdout.on('error', (err) => {
    if (err?.code === 'EPIPE') process.exit(0);
  });
  const send = (obj) => process.stdout.write(`${JSON.stringify(obj)}\n`);
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });

  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
      continue;
    }
    if (!msg || typeof msg !== 'object' || msg.id === undefined) continue;

    const reply = { jsonrpc: '2.0', id: msg.id };
    try {
      if (msg.method === 'initialize') {
        reply.result = {
          protocolVersion: msg.params?.protocolVersion || '2025-03-26',
          capabilities: { tools: {} },
          serverInfo: { name: 'counsel', version: '1.2.0' },
        };
      } else if (msg.method === 'ping') {
        reply.result = {};
      } else if (msg.method === 'tools/list') {
        reply.result = { tools: MCP_TOOLS };
      } else if (msg.method === 'tools/call') {
        const name = msg.params?.name;
        const a = msg.params?.arguments || {};
        const repo = a.repo ? resolve(a.repo) : defaultRepo;
        let out;
        if (name === 'counsel_discover') {
          out = discover({ repo, query: a.query, targetFiles: a.targetFiles || [] });
        } else if (name === 'counsel_plan') {
          out = await plan({
            repo,
            task: a.task || 'mcp',
            goal: a.goal,
            proposal: a.proposal,
            decisions: a.decisions || [],
            interactionMode: a.interactionMode || 'silent',
            targetFiles: a.targetFiles || [],
          });
        } else if (name === 'counsel_debate') {
          out = await debate({
            repo,
            task: a.task || 'mcp',
            goal: a.goal || '',
            proposal: a.proposal || '',
            rebuttal: a.rebuttal || '',
            decisions: a.decisions || [],
            targetFiles: a.targetFiles || [],
            verifier: a.verifier || defaultVerifier,
            maxRounds: a.maxRounds || 3,
            forceDebate: a.forceDebate !== undefined ? Boolean(a.forceDebate) : true,
            reset: Boolean(a.reset),
          });
        } else if (name === 'counsel_diff') {
          out = await diff({
            repo,
            task: a.task || 'mcp',
            goal: a.goal || '',
            planText: a.plan || '',
            rebuttal: a.rebuttal || '',
            decisions: a.decisions || [],
            mode: a.mode || 'working',
            interactionMode: a.interactionMode || 'silent',
            base: a.base || null,
            range: a.range || null,
            includeUntracked: a.includeUntracked,
            verifier: a.verifier || defaultVerifier,
            prePr: Boolean(a.prePr),
            forceVerify: Boolean(a.deep || a.prePr),
          });
        } else if (name === 'counsel_status') {
          out = budget({ repo, task: a.task || 'mcp' });
        } else {
          throw new Error(`Unknown tool: ${name}`);
        }
        reply.result = { content: [{ type: 'text', text: JSON.stringify(out, null, 2) }] };
      } else {
        reply.error = { code: -32601, message: `Method not found: ${msg.method}` };
      }
    } catch (err) {
      reply.result = { isError: true, content: [{ type: 'text', text: err?.message || String(err) }] };
    }
    send(reply);
  }
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  if (!cmd || cmd === '-h' || cmd === '--help') {
    usage();
    return;
  }

  if (cmd === 'init') {
    const binPath = resolve(PKG_ROOT, 'bin', 'counsel.mjs');
    const skillPath = resolve(PKG_ROOT, 'skills', 'counsel', 'SKILL.md');
    const keyName = process.env.TYPESAFE_API_KEY && !process.env.TYPESAFE_AI_API_KEY
      ? 'TYPESAFE_API_KEY'
      : 'TYPESAFE_AI_API_KEY';
    console.log(`# 1. Add MCP server to your coding agent (T3 Code / Claude Code / Codex / Cursor):
{
  "mcpServers": {
    "counsel": {
      "command": "node",
      "args": ["${binPath}", "mcp", "--verifier", "auto"],
      "env": {
        "${keyName}": "\${${keyName}}"
      }
    }
  }
}

# 2. Install the skill across agents:
mkdir -p ~/.agents/skills/counsel
ln -sf "${skillPath}" ~/.agents/skills/counsel/SKILL.md
ln -sfn ../../.agents/skills/counsel ~/.claude/skills/counsel
ln -sfn ../../.agents/skills/counsel ~/.codex/skills/counsel
ln -sfn ../../../.agents/skills/counsel ~/.gemini/config/skills/counsel
# 3. Install PreToolUse enforcement hooks + global agent rules (Codex, Claude, Antigravity):
counsel install-hooks
`);
    return;
  }

  if (cmd === 'install-hooks') {
    const binPath = resolve(PKG_ROOT, 'bin', 'counsel.mjs');
    const res = installHooks({ binPath });
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === 'hook') {
    const { values } = parseArgs({
      args: rest,
      options: { client: { type: 'string' } },
    });
    const chunks = [];
    for await (const chunk of process.stdin) chunks.push(chunk);
    const raw = Buffer.concat(chunks).toString('utf8').trim();
    if (!raw) return;
    let event;
    try {
      event = JSON.parse(raw);
    } catch {
      return;
    }
    const response = evaluatePreToolUse(event, { client: values.client || null });
    if (response) {
      process.stdout.write(`${JSON.stringify(response)}\n`);
    }
    return;
  }

  if (cmd === 'discover') {
    const { values, positionals } = parseArgs({
      args: rest,
      allowPositionals: true,
      options: {
        repo: { type: 'string' },
        files: { type: 'string' },
      },
    });
    const query = positionals.join(' ').trim();
    if (!query) throw new Error('discover requires a query string.');
    const res = discover({
      repo: values.repo || '.',
      query,
      targetFiles: values.files ? values.files.split(',').map((s) => s.trim()).filter(Boolean) : [],
    });
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === 'plan') {
    const { values } = parseArgs({
      args: rest,
      options: {
        repo: { type: 'string' },
        task: { type: 'string' },
        goal: { type: 'string' },
        proposal: { type: 'string' },
        decision: { type: 'string', multiple: true },
        brief: { type: 'string' },
        files: { type: 'string' },
        interactive: { type: 'boolean' },
        'skip-cache': { type: 'boolean' },
      },
    });
    const b = loadOptionalBrief(values.brief);
    const res = await plan({
      repo: values.repo || '.',
      task: values.task || b.task || 'cli',
      goal: values.goal || b.goal || '',
      proposal: values.proposal || '',
      decisions: [...(b.decisions || []), ...(values.decision || [])],
      interactionMode: values.interactive ? 'interactive' : 'silent',
      targetFiles: values.files ? values.files.split(',').map((s) => s.trim()).filter(Boolean) : [],
      skipCache: Boolean(values['skip-cache']),
    });
    console.log(JSON.stringify(res, null, 2));
    if (res.action !== 'proceed') process.exitCode = 2;
    return;
  }

  if (cmd === 'debate') {
    const { values } = parseArgs({
      args: rest,
      options: {
        repo: { type: 'string' },
        task: { type: 'string' },
        goal: { type: 'string' },
        proposal: { type: 'string' },
        rebuttal: { type: 'string' },
        decision: { type: 'string', multiple: true },
        brief: { type: 'string' },
        files: { type: 'string' },
        verifier: { type: 'string' },
        'max-rounds': { type: 'string' },
        'fast-pass': { type: 'boolean' },
        reset: { type: 'boolean' },
      },
    });
    const b = loadOptionalBrief(values.brief);
    const res = await debate({
      repo: values.repo || '.',
      task: values.task || b.task || 'cli',
      goal: values.goal || b.goal || '',
      proposal: values.proposal || '',
      rebuttal: values.rebuttal || '',
      decisions: [...(b.decisions || []), ...(values.decision || [])],
      targetFiles: values.files ? values.files.split(',').map((s) => s.trim()).filter(Boolean) : [],
      verifier: values.verifier || 'auto',
      maxRounds: values['max-rounds'] ? Number(values['max-rounds']) : 3,
      forceDebate: !values['fast-pass'],
      reset: Boolean(values.reset),
    });
    console.log(JSON.stringify(res, null, 2));
    if (res.action !== 'agreed') process.exitCode = 2;
    return;
  }

  if (cmd === 'diff') {
    const { values } = parseArgs({
      args: rest,
      options: {
        repo: { type: 'string' },
        task: { type: 'string' },
        goal: { type: 'string' },
        plan: { type: 'string' },
        rebuttal: { type: 'string' },
        decision: { type: 'string', multiple: true },
        brief: { type: 'string' },
        mode: { type: 'string' },
        interactive: { type: 'boolean' },
        base: { type: 'string' },
        range: { type: 'string' },
        verifier: { type: 'string' },
        'pre-pr': { type: 'boolean' },
        deep: { type: 'boolean' },
        'include-untracked': { type: 'boolean' },
        'no-untracked': { type: 'boolean' },
        receipt: { type: 'boolean' },
        'skip-cache': { type: 'boolean' },
      },
    });
    const b = loadOptionalBrief(values.brief);
    const prePr = Boolean(values['pre-pr']);
    let includeUntracked;
    if (values['include-untracked']) includeUntracked = true;
    else if (values['no-untracked']) includeUntracked = false;

    const res = await diff({
      repo: values.repo || '.',
      task: values.task || b.task || 'cli',
      goal: values.goal || b.goal || '',
      planText: values.plan || '',
      rebuttal: values.rebuttal || '',
      decisions: [...(b.decisions || []), ...(values.decision || [])],
      mode: values.mode || 'working',
      interactionMode: values.interactive ? 'interactive' : 'silent',
      base: values.base || null,
      range: values.range || null,
      includeUntracked,
      verifier: values.verifier || (prePr ? 'auto' : 'none'),
      prePr,
      forceVerify: Boolean(values.deep || prePr),
      skipCache: Boolean(values['skip-cache']),
    });
    if (values.receipt && res.receiptMarkdown) {
      console.log(res.receiptMarkdown);
    } else {
      console.log(JSON.stringify(res, null, 2));
    }
    if (res.action !== 'proceed' && res.action !== 'empty') process.exitCode = 2;
    return;
  }

  if (cmd === 'budget') {
    const { values } = parseArgs({
      args: rest,
      options: { repo: { type: 'string' }, task: { type: 'string' } },
    });
    console.log(JSON.stringify(budget({ repo: values.repo || '.', task: values.task || 'cli' }), null, 2));
    return;
  }

  if (cmd === 'mcp') {
    const { values } = parseArgs({
      args: rest,
      options: { repo: { type: 'string' }, verifier: { type: 'string' } },
    });
    await runMcpServer({
      defaultRepo: resolve(values.repo || '.'),
      defaultVerifier: values.verifier || 'auto',
    });
    return;
  }

  throw new Error(`Unknown command "${cmd}". Run with --help.`);
}

main().catch((err) => {
  console.error(err?.message || String(err));
  process.exitCode = 1;
});
