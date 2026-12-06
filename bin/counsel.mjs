#!/usr/bin/env node
/**
 * counsel CLI & stdio MCP Server (zero dependencies).
 *
 * Commands:
 *   counsel init                              Print setup snippets for Claude Code / Codex / Cursor
 *   counsel discover "<idea>" [--repo .]      Instant $0.00 Ponytail v2 reuse-first scan
 *   counsel plan --goal "..." --proposal "..." [--decision "src: text"] [--interactive] [--task id]
 *   counsel diff [--base origin/main] [--range A..B] [--goal "..."] [--verifier auto|claude|codex|gemini|openai|none] [--receipt]
 *   counsel budget [--task id]                Report exact token usage & call counts
 *   counsel mcp [--repo .] [--verifier auto]  Run stdio JSON-RPC 2.0 MCP server
 */

import { readFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { budget, diff, discover, plan } from '../src/counsel.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = resolve(__dirname, '..');

function usage() {
  console.log(`counsel v1.0.0 — Silent, model-agnostic pre-PR counsel loop (Ponytail v2 + TypeSafe Jev + Scoped Verifier)

Usage:
  counsel init
  counsel discover "<idea or capability>" [--repo .] [--files a,b]
  counsel plan --goal "..." --proposal "..." [--decision "src: text"] [--brief path.json] [--files a,b] [--interactive] [--task id]
  counsel diff [--mode working|staged] [--base origin/main] [--range A..B] [--goal "..."] [--plan "..."]
               [--decision "src: text"] [--brief path.json] [--verifier auto|claude|codex|gemini|openai|none]
               [--interactive] [--deep] [--include-untracked] [--receipt] [--task id]
  counsel budget [--task id] [--repo .]
  counsel mcp [--repo .] [--verifier auto|claude|codex|gemini|openai|none]

Exit codes:
  0  proceed / clean
  2  action required (revise, simplify, reuse_existing, clarify, verify, human_review)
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
      'Ponytail v2 Reuse-First Radar ($0.00, local). Run BEFORE designing a solution to discover existing functions, services, jobs, or utilities in the repository that already cover or overlap the requested capability.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['query'],
      properties: {
        query: { type: 'string', description: 'Short description or keywords for the capability you plan to build.' },
        targetFiles: { type: 'array', items: { type: 'string' }, description: 'Optional files you expect to touch.' },
        repo: { type: 'string', description: 'Optional repository path override.' },
      },
    },
  },
  {
    name: 'counsel_plan',
    description:
      'Silent internal plan self-check BEFORE writing code (~80ms, ~$0.0002). Uses Reuse Radar + TypeSafe Jev to catch wheel-reinvention, over-engineering, and decision conflicts so the agent self-corrects silently without interrupting the user. Set interactionMode="interactive" ONLY when the user explicitly asked to explore or be questioned.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['goal', 'proposal'],
      properties: {
        goal: { type: 'string', description: 'What problem is being solved and for whom.' },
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
          description: 'Default "silent" (never blocks unattended runs on routine ambiguity). Use "interactive" only when user invited questions.',
        },
        targetFiles: { type: 'array', items: { type: 'string' } },
        task: { type: 'string', description: 'Stable task/branch ID for caching & call budgets.' },
        repo: { type: 'string' },
      },
    },
  },
  {
    name: 'counsel_diff',
    description:
      'Silent internal pre-PR diff audit BEFORE opening a PR. Builds a repo-agnostic cross-file context graph (callers + untouched sibling registries + reuse candidates), triages via TypeSafe Jev (~80ms), and selectively invokes a fresh-context read-only verifier only when concrete risk is detected. Model-agnostic.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        goal: { type: 'string', description: 'Goal of the change (inferred from commit if omitted).' },
        plan: { type: 'string', description: 'Accepted plan to verify the diff against.' },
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
        includeUntracked: { type: 'boolean' },
        verifier: { type: 'string', enum: ['auto', 'claude', 'codex', 'gemini', 'openai', 'none'] },
        deep: { type: 'boolean', description: 'Force Stage 3 scoped adversarial verification even if Jev signals low risk.' },
        task: { type: 'string' },
        repo: { type: 'string' },
      },
    },
  },
  {
    name: 'counsel_status',
    description: 'Report exact TypeSafe Jev token usage, cache hits, and Stage 3 verifier runs for a task.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        task: { type: 'string' },
        repo: { type: 'string' },
      },
    },
  },
];

async function runMcpServer({ defaultRepo, defaultVerifier }) {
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
          serverInfo: { name: 'counsel', version: '1.0.0' },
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
        } else if (name === 'counsel_diff') {
          out = await diff({
            repo,
            task: a.task || 'mcp',
            goal: a.goal || '',
            planText: a.plan || '',
            decisions: a.decisions || [],
            mode: a.mode || 'working',
            interactionMode: a.interactionMode || 'silent',
            base: a.base || null,
            range: a.range || null,
            includeUntracked: Boolean(a.includeUntracked),
            verifier: a.verifier || defaultVerifier,
            forceVerify: Boolean(a.deep),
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
    console.log(`# 1. Add MCP server to your coding agent (.mcp.json / Claude Code / Codex / Cursor):
{
  "mcpServers": {
    "counsel": {
      "command": "node",
      "args": ["${binPath}", "mcp", "--verifier", "auto"],
      "env": {
        "TYPESAFE_AI_API_KEY": "\${TYPESAFE_AI_API_KEY}"
      }
    }
  }
}

# 2. Install the skill (symlinks into ~/.agents/skills / ~/.claude/skills):
mkdir -p ~/.agents/skills/counsel
ln -sf "${skillPath}" ~/.agents/skills/counsel/SKILL.md
`);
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

  if (cmd === 'diff') {
    const { values } = parseArgs({
      args: rest,
      options: {
        repo: { type: 'string' },
        task: { type: 'string' },
        goal: { type: 'string' },
        plan: { type: 'string' },
        decision: { type: 'string', multiple: true },
        brief: { type: 'string' },
        mode: { type: 'string' },
        interactive: { type: 'boolean' },
        base: { type: 'string' },
        range: { type: 'string' },
        verifier: { type: 'string' },
        deep: { type: 'boolean' },
        'include-untracked': { type: 'boolean' },
        receipt: { type: 'boolean' },
        'skip-cache': { type: 'boolean' },
      },
    });
    const b = loadOptionalBrief(values.brief);
    const res = await diff({
      repo: values.repo || '.',
      task: values.task || b.task || 'cli',
      goal: values.goal || b.goal || '',
      planText: values.plan || '',
      decisions: [...(b.decisions || []), ...(values.decision || [])],
      mode: values.mode || 'working',
      interactionMode: values.interactive ? 'interactive' : 'silent',
      base: values.base || null,
      range: values.range || null,
      includeUntracked: Boolean(values['include-untracked']),
      verifier: values.verifier || 'none',
      forceVerify: Boolean(values.deep),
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
