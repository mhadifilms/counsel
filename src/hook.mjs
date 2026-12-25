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
  realpathSync,
  renameSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { git, isNoisePath, resolveDefaultBaseRef } from './discover.mjs';
import { readApprovedHead } from './counsel.mjs';
import {
  applyChdirsToCwd,
  evaluatePostToolUse,
  evaluatePreToolGuard,
  evaluateStopGuard,
  evaluateUserPromptSubmit,
  expandShellDirToken,
  getShellCommand,
  parseShellSegmentsWithSubshells,
  splitShellSegments,
  tokenizeSegment,
  unwrapExecutableFromTokens,
} from './guard.mjs';
import {
  mutateSessionLedger,
  readSessionLedger,
  saveGlobalGuardConfig,
  VALID_MODES,
  VALID_SCOPES,
} from './guard-config.mjs';

export { splitShellSegments, tokenizeSegment };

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
  const base = String(name || '')
    .trim()
    .split('__')
    .pop()
    .split('.')
    .pop()
    .toLowerCase();
  return base === 'applypatch' ? 'apply_patch' : base;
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
 * Collects EVERY gated `git push` or `gh pr create` action in a shell command, preserving
 * subshell `(...)` boundaries when tracking `cd` and `explicitAbsoluteDir`, unwrapping
 * `env -C` / `--chdir` / `bash -c`, and detecting chained `git commit && git push`.
 */
export function analyzeShellPublications(
  command,
  initialCwd = process.cwd(),
  depth = 0,
  { initialUncertain = false } = {},
) {
  if (!command || typeof command !== 'string' || depth > 3) return { bypassed: false, actions: [] };

  const events = parseShellSegmentsWithSubshells(command);
  let cwd = initialCwd || process.cwd();
  let hasExplicitAbsoluteCwd = false;
  let cwdUncertain = Boolean(initialUncertain);
  let dirStack = [];
  let sawCommitInChain = false;
  const cwdStack = [];
  const actions = [];

  for (const ev of events) {
    if (ev.type === 'push') {
      cwdStack.push({
        cwd,
        hasExplicitAbsoluteCwd,
        cwdUncertain,
        dirStack: dirStack.map((d) => ({ ...d })),
      });
      continue;
    }
    if (ev.type === 'pop') {
      if (cwdStack.length > 0) {
        const prev = cwdStack.pop();
        cwd = prev.cwd;
        hasExplicitAbsoluteCwd = prev.hasExplicitAbsoluteCwd;
        cwdUncertain = prev.cwdUncertain;
        dirStack = prev.dirStack;
      }
      continue;
    }

    const seg = ev.text;
    const tokens = tokenizeSegment(seg);
    if (tokens.length === 0) continue;

    // Honor `COUNSEL_SKIP=1` / `COUNSEL_HOOK_DISABLED=1` prefix env vars and `export COUNSEL_SKIP=1`
    for (const t of tokens) {
      if (t === 'COUNSEL_SKIP=1' || t === 'COUNSEL_HOOK_DISABLED=1') return { bypassed: true, actions: [] };
      if (!/^[A-Za-z_][A-Za-z0-9_]*=/.test(t) && t !== 'env' && !t.endsWith('/env') && !t.startsWith('-')) break;
    }

    // Reuse guard.mjs's unified wrapper parser so `env --chdir /path/to/repo git push`,
    // `env -C /repo git push`, `sudo`, `command`, etc. all consume flags & dir operands identically!
    const { bin, args: restArgs, chdirs, chdirUncertain } = unwrapExecutableFromTokens(tokens);
    if (!bin) continue;

    if (bin === 'export' && restArgs.some((t) => t === 'COUNSEL_SKIP=1')) {
      return { bypassed: true, actions: [] };
    }

    let segCwd = cwd;
    let segExplicitAbs = hasExplicitAbsoluteCwd;
    let segUncertain = cwdUncertain;
    if (chdirUncertain) {
      segExplicitAbs = false;
      segUncertain = true;
    } else if (chdirs && chdirs.length > 0) {
      for (const d of chdirs) {
        const expanded = expandShellDirToken(d);
        if (/[$`]/.test(expanded)) {
          segExplicitAbs = false;
          segUncertain = true;
        } else if (isAbsolute(expanded)) {
          segCwd = resolve(expanded);
          segExplicitAbs = true;
          segUncertain = false;
        } else {
          segCwd = resolve(segCwd, expanded);
        }
      }
    }

    if (bin === 'cd') {
      // Directory changes inside a pipeline component (`cd /repo-a | cat`) run in a subshell
      // and MUST NOT mutate the enclosing shell's working directory or explicitAbsoluteDir!
      if (!ev.inPipeline) {
        let dirArg = '';
        for (let i = 0; i < restArgs.length; i += 1) {
          const a = restArgs[i];
          if (a === '--') {
            dirArg = restArgs[i + 1] || '';
            break;
          }
          if (a.startsWith('-') && a.length > 1) continue;
          dirArg = a;
          break;
        }
        if (!dirArg) {
          cwd = homedir();
          hasExplicitAbsoluteCwd = true;
          cwdUncertain = false;
        } else if (dirArg === '-' || /[$`]/.test(expandShellDirToken(dirArg))) {
          hasExplicitAbsoluteCwd = false;
          cwdUncertain = true;
        } else {
          const expanded = expandShellDirToken(dirArg);
          if (isAbsolute(expanded)) {
            cwd = resolve(expanded);
            hasExplicitAbsoluteCwd = true;
            cwdUncertain = false;
          } else {
            cwd = resolve(cwd, expanded);
          }
        }
      }
      continue;
    }

    if (bin === 'pushd') {
      if (!ev.inPipeline) {
        const noSwitch = restArgs.includes('-n');
        let dirArg = '';
        for (let i = 0; i < restArgs.length; i += 1) {
          const a = restArgs[i];
          if (a === '--') {
            dirArg = restArgs[i + 1] || '';
            break;
          }
          if (a === '-n') continue;
          dirArg = a;
          break;
        }
        if (!dirArg) {
          if (dirStack.length === 0) {
            hasExplicitAbsoluteCwd = false;
            cwdUncertain = true;
          } else {
            const top = dirStack.pop();
            dirStack.push({ cwd, hasExplicitAbsoluteCwd, cwdUncertain });
            cwd = top.cwd;
            hasExplicitAbsoluteCwd = top.hasExplicitAbsoluteCwd;
            cwdUncertain = top.cwdUncertain;
          }
        } else if (/^[+-]\d+$/.test(dirArg)) {
          hasExplicitAbsoluteCwd = false;
          cwdUncertain = true;
        } else {
          const expanded = expandShellDirToken(dirArg);
          const nextState = /[$`]/.test(expanded)
            ? { cwd, hasExplicitAbsoluteCwd: false, cwdUncertain: true }
            : isAbsolute(expanded)
              ? { cwd: resolve(expanded), hasExplicitAbsoluteCwd: true, cwdUncertain: false }
              : { cwd: resolve(cwd, expanded), hasExplicitAbsoluteCwd, cwdUncertain };
          if (noSwitch) {
            dirStack.push(nextState);
          } else {
            dirStack.push({ cwd, hasExplicitAbsoluteCwd, cwdUncertain });
            cwd = nextState.cwd;
            hasExplicitAbsoluteCwd = nextState.hasExplicitAbsoluteCwd;
            cwdUncertain = nextState.cwdUncertain;
          }
        }
      }
      continue;
    }

    if (bin === 'popd') {
      if (!ev.inPipeline) {
        const hasRotation = restArgs.some((a) => /^[+-]\d+$/.test(a));
        if (hasRotation || dirStack.length === 0) {
          hasExplicitAbsoluteCwd = false;
          cwdUncertain = true;
        } else if (restArgs.includes('-n')) {
          dirStack.pop();
        } else {
          const prev = dirStack.pop();
          cwd = prev.cwd;
          hasExplicitAbsoluteCwd = prev.hasExplicitAbsoluteCwd;
          cwdUncertain = prev.cwdUncertain;
        }
      }
      continue;
    }

    const baseBin = bin;

    if (baseBin === 'sh' || baseBin === 'bash' || baseBin === 'zsh') {
      for (let i = 0; i < restArgs.length - 1; i += 1) {
        const flag = restArgs[i];
        if (/^-[a-zA-Z]*c$/.test(flag)) {
          const inner = analyzeShellPublications(restArgs[i + 1], segCwd, depth + 1, {
            initialUncertain: segUncertain,
          });
          if (inner.bypassed) return { bypassed: true, actions: [] };
          for (const act of inner.actions) {
            actions.push({
              ...act,
              chainedWithCommit: act.chainedWithCommit || sawCommitInChain,
              explicitAbsoluteDir: Boolean(act.explicitAbsoluteDir || (segExplicitAbs && !act.cwdUncertain)),
              cwdUncertain: Boolean(act.cwdUncertain),
            });
          }
          break;
        }
      }
      continue;
    }

    if (baseBin === 'git') {
      let gitCwd = segCwd;
      let gitHasExplicitAbs = segExplicitAbs;
      let gitCwdUncertain = segUncertain;
      let subcmd = null;
      let subIdx = -1;

      for (let i = 0; i < restArgs.length; i += 1) {
        const t = restArgs[i];
        if (t === '-C' && restArgs[i + 1]) {
          const expanded = expandShellDirToken(restArgs[i + 1]);
          if (/[$`]/.test(expanded)) {
            gitHasExplicitAbs = false;
            gitCwdUncertain = true;
          } else if (isAbsolute(expanded)) {
            gitHasExplicitAbs = true;
            gitCwdUncertain = false;
            gitCwd = resolve(expanded);
          } else {
            gitCwd = resolve(gitCwd, expanded);
          }
          i += 1;
          continue;
        }
        if (t.startsWith('-C') && t.length > 2) {
          const expanded = expandShellDirToken(t.slice(2));
          if (/[$`]/.test(expanded)) {
            gitHasExplicitAbs = false;
            gitCwdUncertain = true;
          } else if (isAbsolute(expanded)) {
            gitHasExplicitAbs = true;
            gitCwdUncertain = false;
            gitCwd = resolve(expanded);
          } else {
            gitCwd = resolve(gitCwd, expanded);
          }
          continue;
        }
        if ((t === '-c' || t === '--git-dir' || t === '--work-tree') && restArgs[i + 1]) {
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
        const rest = restArgs.slice(subIdx + 1);
        if (isHarmlessGitPush(rest)) continue;

        actions.push({
          action: 'git push',
          kind: 'push',
          targetDir: gitCwd,
          chainedWithCommit: sawCommitInChain,
          explicitAbsoluteDir: gitHasExplicitAbs,
          cwdUncertain: gitCwdUncertain,
        });
      }
    }

    if (baseBin === 'gh' && restArgs[0] === 'pr' && restArgs[1] === 'create') {
      actions.push({
        action: 'gh pr create',
        kind: 'pr_create',
        targetDir: segCwd,
        chainedWithCommit: sawCommitInChain,
        explicitAbsoluteDir: segExplicitAbs,
        cwdUncertain: segUncertain,
      });
    }
  }

  return { bypassed: false, actions };
}

export function analyzeShellCommand(command, initialCwd = process.cwd(), depth = 0) {
  const res = analyzeShellPublications(command, initialCwd, depth);
  if (res.bypassed) return { bypassed: true };
  return res.actions[0] || null;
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
export function evaluatePreToolUse(event, { client: explicitClient = null, homeDir = homedir(), env = process.env } = {}) {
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

  let gatedActions = [];
  let pendingStdinUpdate = null;

  const commitPendingStdin = () => {
    if (!pendingStdinUpdate) return;
    const { hookSessionId, execKey, trailingPending } = pendingStdinUpdate;
    mutateSessionLedger(
      hookSessionId,
      (cur) => {
        cur.pendingStdinByExecSession = cur.pendingStdinByExecSession || {};
        if (trailingPending) cur.pendingStdinByExecSession[execKey] = trailingPending.slice(-4096);
        else delete cur.pendingStdinByExecSession[execKey];
        return cur;
      },
      { homeDir, env },
    );
  };

  if (SHELL_TOOL_NAMES.has(toolBase)) {
    const cmd = getShellCommand(toolInput);
    const analyzed = analyzeShellPublications(cmd, fallbackCwd);
    if (analyzed.bypassed) return formatHookResponse(client, 'allow');
    gatedActions = analyzed.actions;
  } else if (toolBase === 'write_stdin') {
    const stdinChars =
      typeof toolInput?.chars === 'string'
        ? toolInput.chars
        : typeof toolInput?.input === 'string'
          ? toolInput.input
          : '';
    if (stdinChars !== '') {
      // Assemble split interactive `write_stdin` chunks per `execSessionId` so commands split
      // across calls (e.g. `git pu` + `sh origin feature\n`) cannot bypass the Pre-Push Gate!
      const hookSessionId =
        event?.session_id || event?.sessionId || event?.conversation_id || event?.conversationId || 'default';
      const rawExecId = toolInput?.session_id ?? toolInput?.sessionId ?? toolInput?.process_id ?? toolInput?.processId;
      const execKey =
        rawExecId !== undefined && rawExecId !== null && String(rawExecId).trim()
          ? String(rawExecId).trim()
          : '_default';
      const ledger = readSessionLedger(hookSessionId, { homeDir, env });
      const prevPending = String(ledger.pendingStdinByExecSession?.[execKey] || '');

      // Block terminal line-editing control bytes (`ESC`, BS, DEL) when they could rewrite a pending
      // partial shell line into a publication command across chunks.
      if (/[\x1b\x08\x7f]/.test(stdinChars)) {
        if (prevPending.length > 0 || /\b(?:git|gh|push|pr|create|cd|pushd|popd)\b/i.test(prevPending + stdinChars)) {
          return formatHookResponse(
            client,
            'deny',
            `Counsel Pre-Push Gate blocked interactive \`write_stdin\` containing terminal line-editing control bytes: partial command edits cannot be verified safely across chunks. Run git/PR commands directly via \`exec_command\` instead.`,
          );
        }
      }

      const normalizedChars = stdinChars.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
      let combinedForAnalysis = '';
      let trailingPending = prevPending;
      for (const ch of normalizedChars) {
        if (ch === '\x03' || ch === '\x15') {
          trailingPending = '';
          combinedForAnalysis += '\n';
        } else if (ch === '\n') {
          combinedForAnalysis += `${trailingPending}\n`;
          trailingPending = '';
        } else {
          trailingPending += ch;
        }
      }
      if (trailingPending) {
        combinedForAnalysis += trailingPending;
      }

      // An interactive shell may have changed working directories via earlier `write_stdin`
      // calls (e.g. `cd /other-repo`), so EVERY publication in `write_stdin` MUST carry an
      // explicit absolute target directory (`git -C /abs/repo push` or `cd /abs/repo && git push`).
      const analyzed = analyzeShellPublications(combinedForAnalysis, fallbackCwd);
      pendingStdinUpdate = { hookSessionId, execKey, trailingPending };
      if (analyzed.bypassed) {
        commitPendingStdin();
        return formatHookResponse(client, 'allow');
      }
      for (const act of analyzed.actions) {
        if (!act.explicitAbsoluteDir || act.cwdUncertain) {
          return formatHookResponse(
            client,
            'deny',
            `Counsel Pre-Push Gate blocked \`${act.action}\` via interactive \`write_stdin\`: an interactive shell's current working directory cannot be verified reliably across turns. Pass an explicit absolute path (\`git -C /path/to/repo push\`) or run \`${act.action}\` directly via \`exec_command\` after stamping HEAD with \`counsel_diff(prePr=true)\`.`,
          );
        }
      }
      gatedActions = analyzed.actions;
    }
  } else if (
    isPullRequestCreateTool(rawToolName) ||
    (isToolCallWrapper(rawToolName) && isPullRequestCreateTool(toolInput.name))
  ) {
    const innerArgs = isToolCallWrapper(rawToolName) ? toolInput.arguments || {} : toolInput;
    gatedActions = [
      {
        action: 'pull_request_create',
        kind: 'pr_create',
        targetDir: innerArgs.repo || innerArgs.cwd || fallbackCwd,
        chainedWithCommit: false,
      },
    ];
  }

  if (gatedActions.length === 0) {
    commitPendingStdin();
    return formatHookResponse(client, 'allow');
  }

  for (const gated of gatedActions) {
    if (gated.cwdUncertain) {
      return formatHookResponse(
        client,
        'deny',
        `Counsel Pre-Push Gate blocked \`${gated.action}\` because the target repository directory could not be determined statically (dynamic \`cd\`/\`pushd\`/\`popd\` or \`-C\`). Pass an explicit repository path (\`git -C /abs/path/to/repo push\`) or run \`${gated.action}\` directly from the repo directory after stamping HEAD with \`counsel_diff(prePr=true)\`.`,
      );
    }
    // Resolve target git repository
    const targetDir = gated.targetDir || fallbackCwd;
    const repoRoot = git(targetDir, ['rev-parse', '--show-toplevel'], { allowFail: true }).trim();
    if (!repoRoot) {
      continue;
    }

    // Respect repo-level opt-out
    if (existsSync(join(repoRoot, '.counselignore'))) {
      continue;
    }
    const disabledFlag = git(repoRoot, ['config', '--bool', '--get', 'counsel.disabled'], { allowFail: true }).trim();
    if (disabledFlag === 'true') {
      continue;
    }

    const headSha = git(repoRoot, ['rev-parse', '--verify', '--quiet', 'HEAD'], { allowFail: true }).trim();
    if (!headSha) {
      continue;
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
      continue;
    }

    // Allow cleanly when there are zero non-noise source changes vs base
    const compareRef = gated.kind === 'push' && branch === defaultBase?.replace(/^origin\//, '') && upstreamSha
      ? upstreamSha
      : defaultBase;
    if (compareRef && !hasSourceChangesSince(repoRoot, compareRef)) {
      continue;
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
      continue;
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

  commitPendingStdin();
  return formatHookResponse(client, 'allow');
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

function isCounselHookCommand(h) {
  return (
    typeof h?.command === 'string' &&
    (h.command.includes('counsel-hook.mjs') || (h.command.includes('counsel.mjs') && h.command.includes(' hook')))
  );
}

function resolveFastHookBin(binPath) {
  const resolvedBin = resolve(binPath);
  const fastCandidate = join(dirname(resolvedBin), 'counsel-hook.mjs');
  return existsSync(fastCandidate) ? fastCandidate : resolvedBin;
}

function buildHookCommand(binPath, eventName, client, { pushGateOnly = false } = {}) {
  const fastBin = resolveFastHookBin(binPath);
  const extra = pushGateOnly ? ' --push-gate-only' : '';
  if (fastBin.endsWith('counsel-hook.mjs')) {
    return `node "${fastBin}" --event ${eventName} --client ${client}${extra}`;
  }
  return `node "${fastBin}" hook --event ${eventName} --client ${client}${extra}`;
}

function removeCounselEventHook(filePath, eventName) {
  const writeTarget = resolveExistingSymlinkTarget(filePath);
  if (!existsSync(writeTarget)) return false;
  const config = JSON.parse(readFileSync(writeTarget, 'utf8'));
  if (!config.hooks || typeof config.hooks !== 'object' || !Array.isArray(config.hooks[eventName])) {
    return false;
  }
  let changed = false;
  const nextList = [];
  for (const existing of config.hooks[eventName]) {
    if (!existing || !Array.isArray(existing.hooks)) {
      nextList.push(existing);
      continue;
    }
    const nonCounsel = existing.hooks.filter((h) => !isCounselHookCommand(h));
    if (nonCounsel.length !== existing.hooks.length) changed = true;
    if (nonCounsel.length > 0) {
      nextList.push({ ...existing, hooks: nonCounsel });
    }
  }
  if (!changed) return false;
  if (nextList.length > 0) config.hooks[eventName] = nextList;
  else delete config.hooks[eventName];
  writeJsonAtomic(writeTarget, config);
  return true;
}

function resolveExistingSymlinkTarget(filePath) {
  try {
    if (lstatSync(filePath).isSymbolicLink() && existsSync(filePath)) {
      return realpathSync(filePath);
    }
  } catch {
    // missing or broken
  }
  return filePath;
}

function upsertEventHook(filePath, eventName, entry) {
  const writeTarget = resolveExistingSymlinkTarget(filePath);
  const config = existsSync(writeTarget) ? JSON.parse(readFileSync(writeTarget, 'utf8')) : {};
  if (!config.hooks || typeof config.hooks !== 'object') config.hooks = {};
  if (!Array.isArray(config.hooks[eventName])) config.hooks[eventName] = [];

  // Preserve unrelated user commands even if they shared a matcher entry with an older Counsel command
  const nextList = [];
  for (const existing of config.hooks[eventName]) {
    if (!existing || !Array.isArray(existing.hooks)) {
      nextList.push(existing);
      continue;
    }
    const nonCounsel = existing.hooks.filter((h) => !isCounselHookCommand(h));
    if (nonCounsel.length > 0) {
      nextList.push({ ...existing, hooks: nonCounsel });
    }
  }
  nextList.push(entry);
  config.hooks[eventName] = nextList;

  writeJsonAtomic(writeTarget, config);
  return writeTarget;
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
            command: buildHookCommand(binPath, 'PreToolUse', 'antigravity', {
              pushGateOnly: !includeRuntimeGuard,
            }),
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
    pushGateOnly = false,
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

  if (pushGateOnly) {
    if (resolvedEvent !== 'PreToolUse') return null;
    return evaluatePreToolUse(event, { client, homeDir, env });
  }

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
  const pushDecision = evaluatePreToolUse(event, { client, homeDir, env });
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
  // Discover ~/.codex-accounts/* independently even when ~/.codex does not exist yet.
  const codexDir = join(homeDir, '.codex');
  const codexAccountsDir = join(homeDir, '.codex-accounts');
  if (existsSync(codexDir) || existsSync(codexAccountsDir)) {
    mkdirSync(codexDir, { recursive: true });
    const hooksPath = join(codexDir, 'hooks.json');
    const resolvedHooksTarget = resolveExistingSymlinkTarget(hooksPath);
    const codexPreEntry = {
      matcher: includeRuntimeGuard
        ? '(^|.*[_.])(Bash|bash|exec|exec_command|write_stdin|shell|shell_command|Edit|Write|MultiEdit|apply_patch|ApplyPatch)$|^mcp__.*|(^|.*(__|\\.))pull_request_create$|(^|.*(__|\\.))tool_call$'
        : '(^|.*[_.])(Bash|bash|exec|exec_command|write_stdin|shell|shell_command)$|(^|.*(__|\\.))pull_request_create$|(^|.*(__|\\.))tool_call$',
      hooks: [
        {
          type: 'command',
          command: buildHookCommand(resolvedBin, 'PreToolUse', 'codex', {
            pushGateOnly: !includeRuntimeGuard,
          }),
          timeout: 15,
          statusMessage: includeRuntimeGuard
            ? 'Checking Counsel pre-push & Jev guardrails'
            : 'Checking Counsel pre-push gate',
        },
      ],
    };
    installed.hooks.push(upsertEventHook(resolvedHooksTarget, 'PreToolUse', codexPreEntry));

    if (includeRuntimeGuard) {
      upsertEventHook(resolvedHooksTarget, 'UserPromptSubmit', {
        hooks: [
          {
            type: 'command',
            command: buildHookCommand(resolvedBin, 'UserPromptSubmit', 'codex'),
            timeout: 5,
          },
        ],
      });
      upsertEventHook(resolvedHooksTarget, 'PostToolUse', {
        matcher: '(^|.*[_.])(Bash|bash|exec|exec_command|write_stdin|shell|shell_command|Edit|Write|MultiEdit|apply_patch|ApplyPatch)$|^mcp__.*',
        hooks: [
          {
            type: 'command',
            command: buildHookCommand(resolvedBin, 'PostToolUse', 'codex'),
            timeout: 5,
          },
        ],
      });
      upsertEventHook(resolvedHooksTarget, 'Stop', {
        hooks: [
          {
            type: 'command',
            command: buildHookCommand(resolvedBin, 'Stop', 'codex'),
            timeout: 15,
          },
        ],
      });
    } else {
      for (const ev of ['UserPromptSubmit', 'PostToolUse', 'PostToolUseFailure', 'Stop']) {
        removeCounselEventHook(resolvedHooksTarget, ev);
      }
    }

    installed.rules.push(upsertRuleBlock(join(codexDir, 'AGENTS.md')));

    // Ensure every multi-account profile under ~/.codex-accounts/* gets Counsel hooks
    // without disconnecting existing valid custom symlinks.
    if (existsSync(codexAccountsDir)) {
      const canonicalHooksPath = (() => {
        try {
          return realpathSync(resolvedHooksTarget);
        } catch {
          return resolve(resolvedHooksTarget);
        }
      })();
      for (const entry of readdirSync(codexAccountsDir)) {
        if (entry.startsWith('.')) continue;
        const acctDir = join(codexAccountsDir, entry);
        try {
          if (!lstatSync(acctDir).isDirectory()) continue;
        } catch {
          continue;
        }
        const acctHooks = join(acctDir, 'hooks.json');
        let action = 'symlink'; // 'symlink' | 'upsert' | 'skip'
        let upsertTarget = acctHooks;
        try {
          const st = lstatSync(acctHooks);
          if (st.isSymbolicLink()) {
            if (!existsSync(acctHooks)) {
              // Broken symlink -> replace with symlink to global hooks.json
              unlinkSync(acctHooks);
              action = 'symlink';
            } else {
              const targetReal = realpathSync(acctHooks);
              if (targetReal === canonicalHooksPath) {
                // Already points to ~/.codex/hooks.json
                action = 'skip';
                installed.symlinks.push(`${acctHooks} -> ${hooksPath}`);
              } else {
                // Valid custom symlink to another shared config -> preserve symlink and upsert into its target
                action = 'upsert';
                upsertTarget = targetReal;
              }
            }
          } else {
            action = 'upsert';
          }
        } catch {
          action = 'symlink';
        }
        if (action === 'upsert') {
          installed.hooks.push(upsertEventHook(upsertTarget, 'PreToolUse', codexPreEntry));
          if (includeRuntimeGuard) {
            upsertEventHook(upsertTarget, 'UserPromptSubmit', {
              hooks: [{ type: 'command', command: buildHookCommand(resolvedBin, 'UserPromptSubmit', 'codex'), timeout: 5 }],
            });
            upsertEventHook(upsertTarget, 'PostToolUse', {
              matcher: '(^|.*[_.])(Bash|bash|exec|exec_command|write_stdin|shell|shell_command|Edit|Write|MultiEdit|apply_patch|ApplyPatch)$|^mcp__.*',
              hooks: [{ type: 'command', command: buildHookCommand(resolvedBin, 'PostToolUse', 'codex'), timeout: 5 }],
            });
            upsertEventHook(upsertTarget, 'Stop', {
              hooks: [{ type: 'command', command: buildHookCommand(resolvedBin, 'Stop', 'codex'), timeout: 15 }],
            });
          } else {
            for (const ev of ['UserPromptSubmit', 'PostToolUse', 'PostToolUseFailure', 'Stop']) {
              removeCounselEventHook(upsertTarget, ev);
            }
          }
        } else if (action === 'symlink') {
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
        command: buildHookCommand(resolvedBin, 'PreToolUse', 'claude', {
          pushGateOnly: !includeRuntimeGuard,
        }),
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
        matcher: 'Bash|Edit|Write|MultiEdit|NotebookEdit|mcp__.*',
        hooks: [
          {
            type: 'command',
            command: buildHookCommand(resolvedBin, 'PostToolUse', 'claude'),
            timeout: 5,
          },
        ],
      });
      upsertEventHook(settingsPath, 'PostToolUseFailure', {
        matcher: 'Bash|Edit|Write|MultiEdit|NotebookEdit|mcp__.*',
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
    } else {
      for (const ev of ['UserPromptSubmit', 'PostToolUse', 'PostToolUseFailure', 'Stop']) {
        removeCounselEventHook(settingsPath, ev);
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
