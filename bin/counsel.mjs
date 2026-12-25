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
import { evaluateHookEvent, installHooks } from '../src/hook.mjs';
import { replayGuardFixtures, summarizeGuardStats } from '../src/guard.mjs';
import {
  getGlobalGuardConfigPath,
  loadGuardConfig,
  saveGlobalGuardConfig,
  VALID_MODES,
  VALID_SCOPES,
} from '../src/guard-config.mjs';
import { resolveApiKey } from '../src/jev.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = resolve(__dirname, '..');

function usage() {
  console.log(`counsel v2.0.0 — Owner-Controlled Jev AI Guardrail, Idea-Phase Debate & Pre-PR Fresh-Context Counsel

Usage:
  counsel init
  counsel install-hooks [--guard-mode shadow|advise|enforce|off] [--scope smart|all] [--push-gate-only]
  counsel hook [--event PreToolUse|PostToolUse|Stop|UserPromptSubmit] [--client codex|claude|antigravity]
  counsel guard status [--repo .]
  counsel guard mode <shadow|advise|enforce|off>
  counsel guard scope <smart|all>
  counsel guard stats [--since 24h|7d]
  counsel guard policy <list|add "<rule>"|remove <index>>
  counsel guard replay [fixtures.json] [--mode enforce|advise|shadow]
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
  {
    name: 'counsel_guard_status',
    description: 'Report Counsel v2 runtime Jev guardrail configuration (mode, scope, policy notes) and recent allow/warn/block telemetry.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        repo: { type: 'string', description: 'Optional repository root for repo-level guard config.' },
        sinceHours: { type: 'number', description: 'Lookback window in hours (default 168).' },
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
          serverInfo: { name: 'counsel', version: '2.0.0' },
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
        } else if (name === 'counsel_guard_status') {
          out = {
            config: loadGuardConfig({ repoRoot: repo }),
            stats: summarizeGuardStats({ sinceHours: a.sinceHours ?? 168 }),
          };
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
    const { values } = parseArgs({
      args: rest,
      options: {
        'guard-mode': { type: 'string' },
        scope: { type: 'string' },
        'push-gate-only': { type: 'boolean' },
      },
    });
    const binPath = resolve(PKG_ROOT, 'bin', 'counsel.mjs');
    const res = installHooks({
      binPath,
      guardMode: values['guard-mode'] || null,
      guardScope: values.scope || null,
      includeRuntimeGuard: !values['push-gate-only'],
    });
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === 'hook') {
    const { values } = parseArgs({
      args: rest,
      options: {
        client: { type: 'string' },
        event: { type: 'string' },
      },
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
    const response = await evaluateHookEvent(event, {
      eventName: values.event || null,
      client: values.client || null,
    });
    if (response) {
      process.stdout.write(`${JSON.stringify(response)}\n`);
    }
    return;
  }

  if (cmd === 'guard') {
    const [sub, ...subRest] = rest;
    if (!sub || sub === 'status') {
      const { values } = parseArgs({ args: subRest, options: { repo: { type: 'string' } } });
      const repoRoot = values.repo ? resolve(values.repo) : null;
      let hasApiKey = false;
      try {
        resolveApiKey();
        hasApiKey = true;
      } catch {
        hasApiKey = false;
      }
      console.log(
        JSON.stringify(
          {
            configPath: getGlobalGuardConfigPath(),
            hasTypeSafeApiKey: hasApiKey,
            config: loadGuardConfig({ repoRoot }),
            stats7d: summarizeGuardStats({ sinceHours: 168 }),
          },
          null,
          2,
        ),
      );
      return;
    }

    if (sub === 'mode') {
      const target = subRest[0];
      if (!target || !VALID_MODES.has(target)) {
        throw new Error(`Invalid guard mode "${target || ''}". Expected one of: shadow, advise, enforce, off.`);
      }
      const saved = saveGlobalGuardConfig({ mode: target });
      console.log(JSON.stringify({ saved: saved.path, mode: saved.config.mode }, null, 2));
      return;
    }

    if (sub === 'scope') {
      const target = subRest[0];
      if (!target || !VALID_SCOPES.has(target)) {
        throw new Error(`Invalid guard scope "${target || ''}". Expected one of: smart, all.`);
      }
      const saved = saveGlobalGuardConfig({ scope: target });
      console.log(JSON.stringify({ saved: saved.path, scope: saved.config.scope }, null, 2));
      return;
    }

    if (sub === 'stats') {
      const { values } = parseArgs({ args: subRest, options: { since: { type: 'string' } } });
      let sinceHours = 168;
      if (values.since) {
        const m = /^(\d+(?:\.\d+)?)([hd])$/i.exec(values.since.trim());
        if (!m) throw new Error('Invalid --since value. Use e.g. 24h or 7d.');
        sinceHours = m[2].toLowerCase() === 'd' ? Number(m[1]) * 24 : Number(m[1]);
      }
      console.log(JSON.stringify(summarizeGuardStats({ sinceHours }), null, 2));
      return;
    }

    if (sub === 'policy') {
      const [action, ...pArgs] = subRest;
      const cfg = loadGuardConfig();
      const notes = [...(cfg.customRules?.policyNotes || [])];
      if (!action || action === 'list') {
        console.log(JSON.stringify({ policyNotes: notes }, null, 2));
        return;
      }
      if (action === 'add') {
        const rule = pArgs.join(' ').trim();
        if (!rule) throw new Error('Usage: counsel guard policy add "<rule>"');
        const saved = saveGlobalGuardConfig({ customRules: { policyNotes: [rule] } });
        console.log(JSON.stringify({ saved: saved.path, policyNotes: saved.config.customRules.policyNotes }, null, 2));
        return;
      }
      if (action === 'remove') {
        const idx = Number(pArgs[0]);
        if (!Number.isInteger(idx) || idx < 0 || idx >= notes.length) {
          throw new Error(`Invalid policy index "${pArgs[0]}". Valid range: 0..${Math.max(0, notes.length - 1)}.`);
        }
        notes.splice(idx, 1);
        const path = getGlobalGuardConfigPath();
        const { writeFileSync, mkdirSync } = await import('node:fs');
        const { dirname: dn } = await import('node:path');
        const next = { ...cfg, customRules: { ...cfg.customRules, policyNotes: notes } };
        mkdirSync(dn(path), { recursive: true });
        writeFileSync(path, `${JSON.stringify(next, null, 2)}\n`, 'utf8');
        console.log(JSON.stringify({ saved: path, policyNotes: notes }, null, 2));
        return;
      }
      throw new Error(`Unknown policy subcommand "${action}". Use list, add, or remove.`);
    }

    if (sub === 'replay') {
      const { values, positionals } = parseArgs({
        args: subRest,
        allowPositionals: true,
        options: { mode: { type: 'string' } },
      });
      const fixturePath = positionals[0]
        ? resolve(positionals[0])
        : resolve(PKG_ROOT, 'test', 'guard.fixtures.json');
      const fixtures = JSON.parse(readFileSync(fixturePath, 'utf8'));
      const res = await replayGuardFixtures(fixtures, { mode: values.mode || 'enforce' });
      console.log(JSON.stringify(res, null, 2));
      if (res.passed < res.total) process.exitCode = 2;
      return;
    }

    throw new Error(`Unknown guard subcommand "${sub}". Use status, mode, scope, stats, policy, or replay.`);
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
