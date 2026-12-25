/**
 * Universal PreToolUse Enforcement Hook & Installer for Counsel.
 *
 * Works identically across Claude Code, Codex, and Antigravity:
 *   - Intercepts `git push`, `gh pr create`, and `pull_request_create`
 *     (including T3 Code `tool_call` wrappers).
 *   - Verifies `<gitDir>/counsel/approved-head.json` matches the exact current
 *     `HEAD` SHA (and blocks chained `git commit && git push` so new commits
 *     cannot bypass review).
 *   - Fast path (<15ms): non-push/PR commands and already-approved HEADs pass
 *     immediately with zero network calls.
 *   - Escape hatches: `COUNSEL_SKIP=1`, `COUNSEL_HOOK_DISABLED=1`,
 *     `.counselignore`, or `git config counsel.disabled true`.
 */

import { randomUUID } from 'node:crypto';
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { git, isNoisePath, resolveDefaultBaseRef } from './discover.mjs';
import { readApprovedHead } from './counsel.mjs';
import {
  evaluatePostToolUse,
  evaluatePreToolGuard,
  evaluateStopGuard,
  evaluateUserPromptSubmit,
} from './guard.mjs';
import { saveGlobalGuardConfig, VALID_MODES, VALID_SCOPES } from './guard-config.mjs';

const SHELL_TOOL_NAMES = new Set([
  'bash',
  'exec',
  'exec_command',
  'shell',
  'shell_command',
  'run_command',
]);

const COUNSEL_MARKER_START = '<!-- counsel:start -->';
const COUNSEL_MARKER_END = '<!-- counsel:end -->';

export const GLOBAL_COUNSEL_RULE = `${COUNSEL_MARKER_START}
## Counsel (Idea-Phase Debate & Enforced Pre-PR Gate)

- **Before non-trivial coding:** Call \`counsel_discover\` and \`counsel_debate\` (pass \`repo\` = absolute workspace root, \`task\` = branch/ticket ID, verbatim \`goal\`, and concrete \`proposal\`). Resolve objections until \`action: "agreed"\` (locks the goal + plan contract). Skip debate for trivial 1-file fixes.
- **Before \`git push\` or creating a PR (enforced by PreToolUse hook):** Commit first, then call \`counsel_diff(repo="<abs path>", prePr=true, base="<default-base>", task="<branch>")\` (never chain \`git commit && git push\` before review). Fix verified defects until \`action: "proceed"\` stamps \`HEAD\`, then push or open the PR.
${COUNSEL_MARKER_END}`;

function isPullRequestCreateTool(name) {
  return /(^|[_.])pull_request_create$/i.test(String(name || '').trim());
}

function isToolCallWrapper(name) {
  return /(^|[_.])tool_call$/i.test(String(name || '').trim());
}

function stripToolPrefix(name) {
  return String(name || '')
    .trim()
    .split('__')
    .pop()
    .split('.')
    .pop()
    .toLowerCase();
}

/**
 * Strips quoted string contents (preserving outer tokens/paths when needed)
 * and splits a shell command line into top-level segments on &&, ||, ;, |, \n.
 */
export function splitShellSegments(command) {
  const segments = [];
  let cur = '';
  let quote = null;
  let escaped = false;

  for (let i = 0; i < command.length; i += 1) {
    const ch = command[i];
    if (escaped) {
      cur += ch;
      escaped = false;
      continue;
    }
    if (ch === '\\' && quote !== "'") {
      cur += ch;
      escaped = true;
      continue;
    }
    if (quote) {
      cur += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === '#') {
      // Skip shell comment until newline
      while (i < command.length && command[i] !== '\n') i += 1;
      if (cur.trim()) segments.push(cur.trim());
      cur = '';
      continue;
    }
    if (ch === '\n' || ch === ';' || ch === '(' || ch === ')' || ch === '{' || ch === '}') {
      if (cur.trim()) segments.push(cur.trim());
      cur = '';
      continue;
    }
    if ((ch === '&' && command[i + 1] === '&') || (ch === '|' && command[i + 1] === '|')) {
      if (cur.trim()) segments.push(cur.trim());
      cur = '';
      i += 1;
      continue;
    }
    if (ch === '|') {
      if (cur.trim()) segments.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) segments.push(cur.trim());
  return segments;
}

/**
 * Tokenizes a single shell segment respecting quotes and backslash escapes.
 */
export function tokenizeSegment(segment) {
  const tokens = [];
  let cur = '';
  let quote = null;
  let escaped = false;

  for (let i = 0; i < segment.length; i += 1) {
    const ch = segment[i];
    if (escaped) {
      cur += ch;
      escaped = false;
      continue;
    }
    if (ch === '\\' && quote !== "'") {
      escaped = true;
      continue;
    }
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (cur) {
        tokens.push(cur);
        cur = '';
      }
      continue;
    }
    cur += ch;
  }
  if (cur) tokens.push(cur);
  return tokens;
}

function expandTilde(p) {
  if (!p) return p;
  if (p === '~') return homedir();
  if (p.startsWith('~/')) return join(homedir(), p.slice(2));
  return p;
}

function unwrapPrefixes(tokens, startIdx) {
  let idx = startIdx;
  while (idx < tokens.length) {
    // Strip VAR=VAL env assignments (honoring COUNSEL_SKIP=1)
    while (idx < tokens.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[idx])) {
      if (tokens[idx] === 'COUNSEL_SKIP=1' || tokens[idx] === 'COUNSEL_HOOK_DISABLED=1') {
        return { bypassed: true, idx };
      }
      idx += 1;
    }
    const base = (tokens[idx] || '').split('/').pop();
    if (base === 'env' || base === 'command' || base === 'nohup' || base === 'sudo') {
      idx += 1;
      // Skip wrapper flags like `env -i`, `env -u VAR`, `sudo -E`, `command -p`
      while (idx < tokens.length && tokens[idx].startsWith('-')) {
        if ((tokens[idx] === '-u' || tokens[idx] === '-C' || tokens[idx] === '-S') && tokens[idx + 1]) {
          idx += 2;
        } else {
          idx += 1;
        }
      }
      continue;
    }
    break;
  }
  return { bypassed: false, idx };
}

function isHarmlessGitPush(restArgs) {
  if (
    restArgs.includes('--dry-run') ||
    restArgs.includes('-n') ||
    restArgs.includes('--delete') ||
    restArgs.includes('-d')
  ) {
    return true;
  }

  // Collect positional args (remote + refspecs), skipping flags and flag values
  const positionals = [];
  const takesValue = new Set(['-o', '--push-option', '--receive-pack', '--exec', '--repo']);
  for (let i = 0; i < restArgs.length; i += 1) {
    const a = restArgs[i];
    if (a === '--') {
      positionals.push(...restArgs.slice(i + 1));
      break;
    }
    if (a.startsWith('-')) {
      if (takesValue.has(a) && restArgs[i + 1]) i += 1;
      continue;
    }
    positionals.push(a);
  }

  // Deleting refspecs like `git push origin :old-branch` (all refspecs are deletions)
  const refspecs = positionals.slice(1);
  if (refspecs.length > 0 && refspecs.every((r) => r.startsWith(':') && r.length > 1)) {
    return true;
  }

  // `--tags` is only harmless when no branch refspecs are also being pushed
  if (restArgs.includes('--tags') && refspecs.length === 0) {
    return true;
  }

  return false;
}

/**
 * Inspects a shell command string to determine whether it performs a gated
 * `git push` or `gh pr create` action, tracking `cd` and `git -C` target paths,
 * unwrapping subshells/`env`/`command`/`bash -c`, and detecting chained `git commit && git push`.
 */
export function analyzeShellCommand(command, initialCwd = process.cwd(), depth = 0) {
  if (!command || typeof command !== 'string' || depth > 3) return null;

  const segments = splitShellSegments(command);
  let cwd = initialCwd || process.cwd();
  let sawCommitInChain = false;

  for (const seg of segments) {
    const tokens = tokenizeSegment(seg);
    if (tokens.length === 0) continue;

    const unwrapped = unwrapPrefixes(tokens, 0);
    if (unwrapped.bypassed) return { bypassed: true };
    const idx = unwrapped.idx;

    // Also honor `export COUNSEL_SKIP=1`
    if (tokens[idx] === 'export' && tokens.slice(idx + 1).some((t) => t === 'COUNSEL_SKIP=1')) {
      return { bypassed: true };
    }

    const bin = tokens[idx];
    if (!bin) continue;

    if (bin === 'cd' && tokens[idx + 1]) {
      const target = expandTilde(tokens[idx + 1]);
      if (target !== '-') {
        cwd = resolve(cwd, target);
      }
      continue;
    }

    const baseBin = bin.split('/').pop();

    // Unwrap nested shell invocations like `bash -lc 'git push origin feat'`
    if (baseBin === 'sh' || baseBin === 'bash' || baseBin === 'zsh') {
      for (let i = idx + 1; i < tokens.length - 1; i += 1) {
        const flag = tokens[i];
        if (/^-[a-zA-Z]*c$/.test(flag)) {
          const inner = analyzeShellCommand(tokens[i + 1], cwd, depth + 1);
          if (inner?.bypassed) return inner;
          if (inner) {
            return { ...inner, chainedWithCommit: inner.chainedWithCommit || sawCommitInChain };
          }
          break;
        }
      }
      continue;
    }

    if (baseBin === 'git') {
      let gitCwd = cwd;
      let subcmd = null;
      let subIdx = -1;

      for (let i = idx + 1; i < tokens.length; i += 1) {
        const t = tokens[i];
        if (t === '-C' && tokens[i + 1]) {
          gitCwd = resolve(gitCwd, expandTilde(tokens[i + 1]));
          i += 1;
          continue;
        }
        if (t.startsWith('-C') && t.length > 2) {
          gitCwd = resolve(gitCwd, expandTilde(t.slice(2)));
          continue;
        }
        if ((t === '-c' || t === '--git-dir' || t === '--work-tree') && tokens[i + 1]) {
          i += 1;
          continue;
        }
        if (t.startsWith('-')) continue;
        subcmd = t;
        subIdx = i;
        break;
      }

      if (subcmd === 'commit') {
        sawCommitInChain = true;
        continue;
      }

      if (subcmd === 'push') {
        const rest = tokens.slice(subIdx + 1);
        if (isHarmlessGitPush(rest)) continue;

        return {
          action: 'git push',
          kind: 'push',
          targetDir: gitCwd,
          chainedWithCommit: sawCommitInChain,
        };
      }
    }

    if (baseBin === 'gh' && tokens[idx + 1] === 'pr' && tokens[idx + 2] === 'create') {
      return {
        action: 'gh pr create',
        kind: 'pr_create',
        targetDir: cwd,
        chainedWithCommit: sawCommitInChain,
      };
    }
  }

  return null;
}

function formatHookResponse(client, decision, reason = '') {
  if (client === 'antigravity') {
    return decision === 'deny' ? { decision: 'deny', reason } : { decision: 'allow' };
  }
  if (decision === 'deny') {
    return {
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: reason,
      },
    };
  }
  return null; // Claude Code & Codex allow on empty stdout + exit 0
}

function hasSourceChangesSince(repoRoot, baseRef) {
  if (!baseRef) return true;
  const baseSha = git(repoRoot, ['rev-parse', '--verify', '--quiet', '--end-of-options', `${baseRef}^{commit}`], {
    allowFail: true,
  }).trim();
  if (!baseSha) return true;
  const mergeBase = git(repoRoot, ['merge-base', baseSha, 'HEAD'], { allowFail: true }).trim();
  if (!mergeBase) return true;
  const files = git(repoRoot, ['diff', '--name-only', mergeBase, 'HEAD', '--'], { allowFail: true })
    .split('\n')
    .map((s) => s.trim())
    .filter(Boolean);
  if (files.length === 0) return false;
  return files.some((f) => !isNoisePath(f));
}

/**
 * Evaluates a PreToolUse hook event from Claude Code, Codex, or Antigravity.
 * Returns null (allow for Claude/Codex) or a protocol-appropriate JSON object.
 */
export function evaluatePreToolUse(event, { client: explicitClient = null, env = process.env } = {}) {
  const isAntigravity = explicitClient === 'antigravity' || Boolean(event?.toolCall);
  const client = isAntigravity ? 'antigravity' : explicitClient || 'claude-codex';

  if (env.COUNSEL_SKIP === '1' || env.COUNSEL_HOOK_DISABLED === '1') {
    return formatHookResponse(client, 'allow');
  }

  const rawToolName = isAntigravity ? event?.toolCall?.name : event?.tool_name;
  const toolInput = (isAntigravity ? event?.toolCall?.args : event?.tool_input) || {};
  const toolBase = stripToolPrefix(rawToolName);
  const fallbackCwd =
    toolInput.workdir ||
    toolInput.cwd ||
    event?.cwd ||
    (Array.isArray(event?.workspacePaths) ? event.workspacePaths[0] : null) ||
    process.cwd();

  let gated = null;

  if (SHELL_TOOL_NAMES.has(toolBase)) {
    const cmd = toolInput.command || toolInput.cmd || toolInput.CommandLine || '';
    const analyzed = analyzeShellCommand(cmd, fallbackCwd);
    if (analyzed?.bypassed) return formatHookResponse(client, 'allow');
    gated = analyzed;
  } else if (
    isPullRequestCreateTool(rawToolName) ||
    (isToolCallWrapper(rawToolName) && isPullRequestCreateTool(toolInput.name))
  ) {
    const innerArgs = isToolCallWrapper(rawToolName) ? toolInput.arguments || {} : toolInput;
    gated = {
      action: 'pull_request_create',
      kind: 'pr_create',
      targetDir: innerArgs.repo || innerArgs.cwd || fallbackCwd,
      chainedWithCommit: false,
    };
  }

  if (!gated) {
    return formatHookResponse(client, 'allow');
  }

  // Resolve target git repository
  const targetDir = gated.targetDir || fallbackCwd;
  const repoRoot = git(targetDir, ['rev-parse', '--show-toplevel'], { allowFail: true }).trim();
  if (!repoRoot) {
    return formatHookResponse(client, 'allow');
  }

  // Respect repo-level opt-out
  if (existsSync(join(repoRoot, '.counselignore'))) {
    return formatHookResponse(client, 'allow');
  }
  const disabledFlag = git(repoRoot, ['config', '--bool', '--get', 'counsel.disabled'], { allowFail: true }).trim();
  if (disabledFlag === 'true') {
    return formatHookResponse(client, 'allow');
  }

  const headSha = git(repoRoot, ['rev-parse', '--verify', '--quiet', 'HEAD'], { allowFail: true }).trim();
  if (!headSha) {
    return formatHookResponse(client, 'allow');
  }

  const shortSha = headSha.slice(0, 8);
  const branch = git(repoRoot, ['rev-parse', '--abbrev-ref', 'HEAD'], { allowFail: true }).trim() || 'HEAD';
  const defaultBase = resolveDefaultBaseRef(repoRoot);
  const upstreamSha = git(repoRoot, ['rev-parse', '--verify', '--quiet', '@{u}'], { allowFail: true }).trim();
  const suggestedBase =
    defaultBase && branch !== defaultBase.replace(/^origin\//, '')
      ? defaultBase
      : upstreamSha
        ? '@{u}'
        : defaultBase || '<base-branch>';

  // Block chained `git commit && git push` so the new commit is actually reviewed first
  if (gated.chainedWithCommit) {
    return formatHookResponse(
      client,
      'deny',
      `Counsel Pre-Push Gate blocked chained commit + \`${gated.action}\` in "${repoRoot}".\n` +
        `Commit first, then run:\n` +
        `  counsel_diff(repo="${repoRoot}", prePr=true, base="${suggestedBase}", task="${branch}")\n` +
        `(or CLI: counsel diff --pre-pr --base ${suggestedBase} --verifier auto --task "${branch}" --repo "${repoRoot}")\n` +
        `Wait for action="proceed" before running \`${gated.action}\`. (Emergency bypass: COUNSEL_SKIP=1)`,
    );
  }

  // For `git push`, allow cleanly when nothing new is being pushed (HEAD === upstream)
  if (gated.kind === 'push' && upstreamSha && upstreamSha === headSha) {
    return formatHookResponse(client, 'allow');
  }

  // Allow cleanly when there are zero non-noise source changes vs base
  const compareRef = gated.kind === 'push' && branch === defaultBase?.replace(/^origin\//, '') && upstreamSha
    ? upstreamSha
    : defaultBase;
  if (compareRef && !hasSourceChangesSince(repoRoot, compareRef)) {
    return formatHookResponse(client, 'allow');
  }

  // Check canonical head approval stamp written by `counsel diff` on `action: "proceed"`
  let approved = null;
  try {
    approved = readApprovedHead(repoRoot);
  } catch {
    approved = null;
  }

  let stampCoversBranch = Boolean(
    approved &&
      approved.headSha === headSha &&
      approved.action === 'proceed' &&
      approved.prePr === true &&
      (approved.verified === true || approved.backend === 'noise-only'),
  );
  if (stampCoversBranch && compareRef) {
    const expectedBaseSha = git(repoRoot, ['merge-base', compareRef, 'HEAD'], { allowFail: true }).trim();
    if (expectedBaseSha) {
      if (!approved.reviewedBaseSha) {
        stampCoversBranch = false;
      } else if (approved.reviewedBaseSha !== expectedBaseSha) {
        const ahead = git(
          repoRoot,
          ['rev-list', '--count', `${expectedBaseSha}..${approved.reviewedBaseSha}`],
          { allowFail: true },
        ).trim();
        stampCoversBranch = ahead === '0';
      }
    }
  } else if (stampCoversBranch && !compareRef) {
    // When no default base or upstream exists, require either an actual branch ref
    // (recorded at review time via reviewedBaseIsBranch) or a reviewedBaseSha reaching the repo root commit.
    if (approved.reviewedBaseIsBranch !== true) {
      const parent = approved.reviewedBaseSha
        ? git(repoRoot, ['rev-parse', '--verify', '--quiet', `${approved.reviewedBaseSha}~1`], {
            allowFail: true,
          }).trim()
        : 'missing';
      if (parent) stampCoversBranch = false;
    }
  }

  if (stampCoversBranch) {
    return formatHookResponse(client, 'allow');
  }

  const baseArg = `base="${suggestedBase}"`;
  const cliBaseArg = `--base ${suggestedBase}`;

  return formatHookResponse(
    client,
    'deny',
    `Counsel Pre-Push Gate blocked \`${gated.action}\` for "${repoRoot}" (HEAD ${shortSha} on \`${branch}\` has not passed Counsel review yet).\n\n` +
      `Run Counsel's fresh-context Pre-PR audit on this commit first:\n` +
      `  counsel_diff(repo="${repoRoot}", prePr=true, ${baseArg}, task="${branch}")\n` +
      `(or CLI: counsel diff --pre-pr ${cliBaseArg} --verifier auto --task "${branch}" --repo "${repoRoot}")\n\n` +
      `Fix any verified findings (commit fixes) and re-run until action="proceed" stamps HEAD, then retry \`${gated.action}\`.\n` +
      `(Emergency bypass only if explicitly authorized: prefix command with COUNSEL_SKIP=1)`,
  );
}

function writeJsonAtomic(filePath, obj) {
  mkdirSync(dirname(filePath), { recursive: true });
  const tmp = `${filePath}.${randomUUID()}`;
  writeFileSync(tmp, `${JSON.stringify(obj, null, 2)}\n`, 'utf8');
  renameSync(tmp, filePath);
}

function upsertRuleBlock(filePath) {
  mkdirSync(dirname(filePath), { recursive: true });
  const existing = existsSync(filePath) ? readFileSync(filePath, 'utf8') : '';
  const startIdx = existing.indexOf(COUNSEL_MARKER_START);
  const endIdx = existing.indexOf(COUNSEL_MARKER_END);
  let next;
  if (startIdx !== -1 && endIdx !== -1 && endIdx > startIdx) {
    next = `${existing.slice(0, startIdx)}${GLOBAL_COUNSEL_RULE}${existing.slice(endIdx + COUNSEL_MARKER_END.length)}`;
  } else if (existing.trim()) {
    next = `${existing.trimEnd()}\n\n${GLOBAL_COUNSEL_RULE}\n`;
  } else {
    next = `${GLOBAL_COUNSEL_RULE}\n`;
  }
  writeFileSync(filePath, next, 'utf8');
  return filePath;
}

function isCounselHookEntry(entry) {
  return (entry?.hooks || []).some(
    (h) =>
      typeof h?.command === 'string' &&
      (h.command.includes('counsel-hook.mjs') || (h.command.includes('counsel.mjs') && h.command.includes(' hook'))),
  );
}

function resolveFastHookBin(binPath) {
  const resolvedBin = resolve(binPath);
  const fastCandidate = join(dirname(resolvedBin), 'counsel-hook.mjs');
  return existsSync(fastCandidate) ? fastCandidate : resolvedBin;
}

function buildHookCommand(binPath, eventName, client) {
  const fastBin = resolveFastHookBin(binPath);
  if (fastBin.endsWith('counsel-hook.mjs')) {
    return `node "${fastBin}" --event ${eventName} --client ${client}`;
  }
  return `node "${fastBin}" hook --event ${eventName} --client ${client}`;
}

function upsertEventHook(filePath, eventName, entry) {
  const config = existsSync(filePath) ? JSON.parse(readFileSync(filePath, 'utf8')) : {};
  if (!config.hooks || typeof config.hooks !== 'object') config.hooks = {};
  if (!Array.isArray(config.hooks[eventName])) config.hooks[eventName] = [];

  const idx = config.hooks[eventName].findIndex(isCounselHookEntry);
  if (idx >= 0) config.hooks[eventName][idx] = entry;
  else config.hooks[eventName].push(entry);

  writeJsonAtomic(filePath, config);
  return filePath;
}

function upsertAntigravityHooks(filePath, binPath, { includeRuntimeGuard = true } = {}) {
  const config = existsSync(filePath) ? JSON.parse(readFileSync(filePath, 'utf8')) : {};
  config['counsel-pre-push'] = {
    enabled: true,
    PreToolUse: [
      {
        matcher: includeRuntimeGuard
          ? 'run_command|edit_file|write_file|mcp_t3-code_tool_call|.*pull_request_create'
          : 'run_command|mcp_t3-code_tool_call|.*pull_request_create',
        hooks: [
          {
            type: 'command',
            command: buildHookCommand(binPath, 'PreToolUse', 'antigravity'),
            timeout: 15,
          },
        ],
      },
    ],
  };
  writeJsonAtomic(filePath, config);
  return filePath;
}

/**
 * Universal async hook dispatcher for Counsel v2:
 * routes UserPromptSubmit, PreToolUse (Pre-Push Gate + Jev Runtime Guardrail),
 * PostToolUse (outcome/test ledger), and Stop (thinking-vs-reply & claim-vs-evidence gate).
 */
export async function evaluateHookEvent(
  event,
  {
    eventName = null,
    client = null,
    homeDir = homedir(),
    env = process.env,
    callJevImpl,
    cfgOverride = null,
  } = {},
) {
  const resolvedEvent =
    eventName ||
    event?.hook_event_name ||
    event?.hookEventName ||
    event?.event ||
    'PreToolUse';

  if (resolvedEvent === 'UserPromptSubmit') {
    return evaluateUserPromptSubmit(event, { homeDir, env });
  }

  if (resolvedEvent === 'PostToolUse' || resolvedEvent === 'PostToolUseFailure') {
    return evaluatePostToolUse(event, {
      client,
      homeDir,
      env,
      forceError: resolvedEvent === 'PostToolUseFailure',
    });
  }

  if (resolvedEvent === 'Stop') {
    return evaluateStopGuard(event, { client, homeDir, env, callJevImpl, cfgOverride });
  }

  // Default: PreToolUse — enforce Pre-Push/PR Gate first, then run Jev Runtime Guardrail
  const pushDecision = evaluatePreToolUse(event, { client, env });
  const pushDenied =
    pushDecision?.decision === 'deny' ||
    pushDecision?.hookSpecificOutput?.permissionDecision === 'deny';
  if (pushDenied) {
    return pushDecision;
  }

  return evaluatePreToolGuard(event, { client, homeDir, env, callJevImpl, cfgOverride });
}

/**
 * Idempotently installs Counsel's v2 hooks (UserPromptSubmit, PreToolUse,
 * PostToolUse, Stop) and concise global instructions across Codex, Claude Code
 * (including T3 extra accounts), and Antigravity/Gemini.
 */
export function installHooks({
  binPath,
  homeDir = homedir(),
  guardMode = null,
  guardScope = null,
  includeRuntimeGuard = true,
} = {}) {
  const resolvedBin = resolve(binPath);
  const installed = { hooks: [], rules: [], symlinks: [], guardConfig: null };

  if (guardMode || guardScope) {
    const patch = {};
    if (guardMode && VALID_MODES.has(guardMode)) patch.mode = guardMode;
    if (guardScope && VALID_SCOPES.has(guardScope)) patch.scope = guardScope;
    if (Object.keys(patch).length > 0) {
      installed.guardConfig = saveGlobalGuardConfig(patch, { homeDir });
    }
  }

  // 1. Codex (~/.codex/hooks.json + ~/.codex/AGENTS.md + ~/.codex-accounts/* symlinks)
  const codexDir = join(homeDir, '.codex');
  if (existsSync(codexDir)) {
    const hooksPath = join(codexDir, 'hooks.json');
    const codexPreEntry = {
      matcher: includeRuntimeGuard
        ? '(^|.*[_.])(Bash|bash|exec|exec_command|shell|shell_command|Edit|Write|MultiEdit|apply_patch|ApplyPatch)$|^mcp__.*|(^|.*(__|\\.))pull_request_create$|(^|.*(__|\\.))tool_call$'
        : '(^|.*[_.])(Bash|bash|exec|exec_command|shell|shell_command)$|(^|.*(__|\\.))pull_request_create$|(^|.*(__|\\.))tool_call$',
      hooks: [
        {
          type: 'command',
          command: buildHookCommand(resolvedBin, 'PreToolUse', 'codex'),
          timeout: 15,
          statusMessage: 'Checking Counsel pre-push & Jev guardrails',
        },
      ],
    };
    installed.hooks.push(upsertEventHook(hooksPath, 'PreToolUse', codexPreEntry));

    if (includeRuntimeGuard) {
      upsertEventHook(hooksPath, 'UserPromptSubmit', {
        hooks: [
          {
            type: 'command',
            command: buildHookCommand(resolvedBin, 'UserPromptSubmit', 'codex'),
            timeout: 5,
          },
        ],
      });
      upsertEventHook(hooksPath, 'PostToolUse', {
        matcher: '(^|.*[_.])(Bash|bash|exec|exec_command|shell|shell_command|Edit|Write|MultiEdit|apply_patch|ApplyPatch)$|^mcp__.*',
        hooks: [
          {
            type: 'command',
            command: buildHookCommand(resolvedBin, 'PostToolUse', 'codex'),
            timeout: 5,
          },
        ],
      });
      upsertEventHook(hooksPath, 'Stop', {
        hooks: [
          {
            type: 'command',
            command: buildHookCommand(resolvedBin, 'Stop', 'codex'),
            timeout: 15,
          },
        ],
      });
    }

    installed.rules.push(upsertRuleBlock(join(codexDir, 'AGENTS.md')));

    // Ensure every multi-account profile under ~/.codex-accounts/* shares ~/.codex/hooks.json
    const codexAccountsDir = join(homeDir, '.codex-accounts');
    if (existsSync(codexAccountsDir)) {
      for (const entry of readdirSync(codexAccountsDir)) {
        if (entry.startsWith('.')) continue;
        const acctDir = join(codexAccountsDir, entry);
        try {
          if (!lstatSync(acctDir).isDirectory()) continue;
        } catch {
          continue;
        }
        const acctHooks = join(acctDir, 'hooks.json');
        let isRegular = false;
        try {
          const st = lstatSync(acctHooks);
          if (st.isSymbolicLink()) {
            unlinkSync(acctHooks);
          } else {
            isRegular = true;
          }
        } catch {
          // missing
        }
        if (isRegular) {
          installed.hooks.push(upsertEventHook(acctHooks, 'PreToolUse', codexPreEntry));
          if (includeRuntimeGuard) {
            upsertEventHook(acctHooks, 'UserPromptSubmit', {
              hooks: [{ type: 'command', command: buildHookCommand(resolvedBin, 'UserPromptSubmit', 'codex'), timeout: 5 }],
            });
            upsertEventHook(acctHooks, 'PostToolUse', {
              matcher: '(^|.*[_.])(Bash|bash|exec|exec_command|shell|shell_command|Edit|Write|MultiEdit|apply_patch|ApplyPatch)$|^mcp__.*',
              hooks: [{ type: 'command', command: buildHookCommand(resolvedBin, 'PostToolUse', 'codex'), timeout: 5 }],
            });
            upsertEventHook(acctHooks, 'Stop', {
              hooks: [{ type: 'command', command: buildHookCommand(resolvedBin, 'Stop', 'codex'), timeout: 15 }],
            });
          }
        } else {
          symlinkSync(hooksPath, acctHooks);
          installed.symlinks.push(`${acctHooks} -> ${hooksPath}`);
        }
      }
    }
  }

  // 2. Claude Code (~/.claude + any ~/.claude-t3/* provider account dirs)
  const claudeDirs = [];
  if (existsSync(join(homeDir, '.claude'))) claudeDirs.push(join(homeDir, '.claude'));
  const claudeT3Dir = join(homeDir, '.claude-t3');
  if (existsSync(claudeT3Dir)) {
    for (const entry of readdirSync(claudeT3Dir)) {
      if (entry.startsWith('.')) continue;
      const full = join(claudeT3Dir, entry);
      try {
        if (lstatSync(full).isDirectory()) claudeDirs.push(full);
      } catch {
        // skip
      }
    }
  }
  const claudePreEntry = {
    matcher: includeRuntimeGuard
      ? 'Bash|Edit|Write|MultiEdit|NotebookEdit|mcp__.*'
      : 'Bash|mcp__.*pull_request_create|mcp__t3-code__tool_call',
    hooks: [
      {
        type: 'command',
        command: buildHookCommand(resolvedBin, 'PreToolUse', 'claude'),
        timeout: 15,
      },
    ],
  };
  const approveSkillSrc = resolve(dirname(resolvedBin), '..', 'skills', 'approve', 'SKILL.md');
  const approveCmdBody = existsSync(approveSkillSrc) ? readFileSync(approveSkillSrc, 'utf8') : null;
  for (const dir of claudeDirs) {
    const settingsPath = join(dir, 'settings.json');
    installed.hooks.push(upsertEventHook(settingsPath, 'PreToolUse', claudePreEntry));
    if (includeRuntimeGuard) {
      upsertEventHook(settingsPath, 'UserPromptSubmit', {
        hooks: [
          {
            type: 'command',
            command: buildHookCommand(resolvedBin, 'UserPromptSubmit', 'claude'),
            timeout: 5,
          },
        ],
      });
      upsertEventHook(settingsPath, 'PostToolUse', {
        matcher: 'Bash|Edit|Write|MultiEdit|NotebookEdit',
        hooks: [
          {
            type: 'command',
            command: buildHookCommand(resolvedBin, 'PostToolUse', 'claude'),
            timeout: 5,
          },
        ],
      });
      upsertEventHook(settingsPath, 'PostToolUseFailure', {
        matcher: 'Bash|Edit|Write|MultiEdit|NotebookEdit',
        hooks: [
          {
            type: 'command',
            command: buildHookCommand(resolvedBin, 'PostToolUseFailure', 'claude'),
            timeout: 5,
          },
        ],
      });
      upsertEventHook(settingsPath, 'Stop', {
        hooks: [
          {
            type: 'command',
            command: buildHookCommand(resolvedBin, 'Stop', 'claude'),
            timeout: 15,
          },
        ],
      });
      if (approveCmdBody) {
        const cmdDir = join(dir, 'commands');
        mkdirSync(cmdDir, { recursive: true });
        writeFileSync(join(cmdDir, 'approve.md'), approveCmdBody, 'utf8');
      }
    }
    installed.rules.push(upsertRuleBlock(join(dir, 'CLAUDE.md')));
  }

  // 3. Antigravity / Gemini (~/.gemini/config/hooks.json + ~/.gemini/GEMINI.md + T3 antigravity config symlinks)
  const geminiConfigDir = join(homeDir, '.gemini', 'config');
  if (existsSync(geminiConfigDir)) {
    const hooksPath = upsertAntigravityHooks(join(geminiConfigDir, 'hooks.json'), resolvedBin, {
      includeRuntimeGuard,
    });
    installed.hooks.push(hooksPath);
    installed.rules.push(upsertRuleBlock(join(homeDir, '.gemini', 'GEMINI.md')));
    installed.rules.push(upsertRuleBlock(join(geminiConfigDir, 'GEMINI.md')));

    const t3AgyRoots = [
      join(homeDir, '.t3', 'userdata', 'providers', 'antigravity'),
      join(homeDir, '.local', 'share', 't3', 'data', 'userdata', 'providers', 'antigravity'),
      join(homeDir, '.local', 'share', 't3-nightly', 'data', 'userdata', 'providers', 'antigravity'),
    ];
    for (const t3AgyRoot of t3AgyRoots) {
      if (!existsSync(t3AgyRoot)) continue;
      for (const entry of readdirSync(t3AgyRoot)) {
        const cfgDir = join(t3AgyRoot, entry, 'config');
        if (!existsSync(cfgDir)) continue;
        for (const filename of ['hooks.json', 'GEMINI.md']) {
          const target = join(geminiConfigDir, filename);
          const linkPath = join(cfgDir, filename);
          let isExistingRegularFile = false;
          try {
            const st = lstatSync(linkPath);
            if (st.isSymbolicLink()) {
              unlinkSync(linkPath);
            } else {
              isExistingRegularFile = true;
            }
          } catch {
            // not present
          }
          if (isExistingRegularFile) {
            if (filename === 'hooks.json') {
              installed.hooks.push(
                upsertAntigravityHooks(linkPath, resolvedBin, { includeRuntimeGuard }),
              );
            } else {
              installed.rules.push(upsertRuleBlock(linkPath));
            }
          } else {
            symlinkSync(target, linkPath);
            installed.symlinks.push(`${linkPath} -> ${target}`);
          }
        }
      }
    }
  }

  return installed;
}
