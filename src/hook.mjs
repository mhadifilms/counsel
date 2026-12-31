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

import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
import { git, isNoisePath, resolveDefaultBaseRef } from './discover.mjs';
import { readApprovedHead } from './counsel.mjs';
import {
  analyzeShellPublications,
  evaluatePostToolUse,
  evaluatePreToolGuard,
  evaluateUserPromptSubmit,
  getShellCommand,
  prepareInteractiveStdin,
  splitShellSegments,
  tokenizeSegment,
  toolWorkingDirectory,
} from './guard.mjs';
import { suggestNextStep } from './next-step.mjs';
import { saveGlobalGuardConfig, VALID_MODES, VALID_SCOPES } from './guard-config.mjs';

export { analyzeShellPublications, splitShellSegments, tokenizeSegment };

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
  return /(^|[_.])(?:pull_request_create|create_pull_request)$/i.test(String(name || '').trim());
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

function extractRemoteHostAndSlug(url) {
  if (!url || typeof url !== 'string') return null;
  const cleaned = url.trim().replace(/\.git$/i, '');
  // SSH scp-style: git@github.com:owner/repo
  const sshColon = /^[^@/\s]+@([^:/\s]+):([^/\s]+\/[^/\s]+)$/.exec(cleaned);
  if (sshColon?.[1] && sshColon?.[2]) {
    return { host: sshColon[1].toLowerCase(), slug: sshColon[2].toLowerCase() };
  }
  // HTTPS/SSH URL: https://github.com/owner/repo  or  ssh://git@github.com:22/owner/repo
  const httpUrl = /^(?:https?|ssh):\/\/(?:[^@/\s]+@)?([^:/\s]+)(?::\d+)?\/([^/\s]+\/[^/\s]+)(?:\/.*)?$/i.exec(cleaned);
  if (httpUrl?.[1] && httpUrl?.[2]) {
    return { host: httpUrl[1].toLowerCase(), slug: httpUrl[2].toLowerCase() };
  }
  return null;
}

function normalizeRequestedRepoIdentity(raw, defaultHost = 'github.com') {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim().replace(/\.git$/i, '');
  const fromUrl = extractRemoteHostAndSlug(trimmed);
  if (fromUrl) return fromUrl;
  // HOST/OWNER/REPO form supported by `gh --repo host/owner/repo`
  const hostSlug = /^([A-Za-z0-9.-]+\.[A-Za-z]{2,})\/([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)$/.exec(trimmed);
  if (hostSlug) {
    return { host: hostSlug[1].toLowerCase(), slug: hostSlug[2].toLowerCase() };
  }
  const m = /^([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)$/.exec(trimmed);
  return m ? { host: (defaultHost || 'github.com').toLowerCase(), slug: m[1].toLowerCase() } : null;
}

function getRepoRemotesWithSlugs(repoRoot) {
  const remotes = [];
  const seen = new Set();
  const addUrl = (name, url) => {
    const parsed = extractRemoteHostAndSlug(url);
    if (name && parsed && url && !seen.has(`${name}\0${parsed.host}\0${parsed.slug}\0${url}`)) {
      seen.add(`${name}\0${parsed.host}\0${parsed.slug}\0${url}`);
      remotes.push({ name, host: parsed.host, slug: parsed.slug, url });
    }
  };
  // Read raw configured `remote.<name>.url` AND `remote.<name>.pushurl` (preserving the exact host+URL
  // bound to each slug so GitLab vs GitHub or fetch/push split-URL remotes never verify the wrong repo!).
  const cfgOut = git(repoRoot, ['config', '--get-regexp', '^remote\\.[^.]+\\.(url|pushurl)$'], { allowFail: true });
  for (const line of cfgOut.split('\n')) {
    const m = /^remote\.([^.\s]+)\.(?:url|pushurl)\s+(.+)$/.exec(line.trim());
    if (m) addUrl(m[1], m[2].trim());
  }
  const out = git(repoRoot, ['remote', '-v'], { allowFail: true });
  for (const line of out.split('\n')) {
    const parts = line.trim().split(/\s+/);
    if (parts.length >= 2) addUrl(parts[0], parts[1]);
  }
  return remotes;
}

function queryLiveRemoteBranchSha(
  repoRoot,
  remoteUrl,
  branchName,
  remoteSlug = null,
  budgetMs = 4000,
  remoteHost = 'github.com',
) {
  if (!remoteUrl || !branchName || budgetMs < 250) return { ok: false, sha: '' };
  const targetRef = `refs/heads/${branchName}`;
  const startMs = Date.now();
  const gitTimeout = Math.min(2500, Math.max(250, budgetMs));
  const out = git(repoRoot, ['ls-remote', '--heads', remoteUrl, targetRef], {
    allowFail: true,
    timeoutMs: gitTimeout,
    env: {
      ...process.env,
      GIT_TERMINAL_PROMPT: '0',
      GIT_ASKPASS: 'true',
      GIT_SSH_COMMAND: process.env.GIT_SSH_COMMAND || 'ssh -o BatchMode=yes -o ConnectTimeout=2',
    },
  }).trim();
  if (out) {
    for (const line of out.split('\n')) {
      const parts = line.trim().split(/\s+/);
      if (parts.length >= 2 && parts[1] === targetRef && /^[0-9a-f]{40}$/i.test(parts[0])) {
        return { ok: true, sha: parts[0].toLowerCase() };
      }
    }
  }
  // Fallback: authoritative GitHub API lookup via `gh api` (bound to the exact host!) when Git transport auth is unavailable
  const remainingMs = budgetMs - (Date.now() - startMs);
  if (remainingMs >= 300 && remoteSlug && /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(remoteSlug)) {
    try {
      const ghArgs = ['api'];
      if (remoteHost && remoteHost !== 'github.com') {
        ghArgs.push('--hostname', remoteHost);
      }
      ghArgs.push(`repos/${remoteSlug}/git/ref/heads/${encodeURIComponent(branchName)}`, '--jq', '.object.sha');
      const apiOut = execFileSync('gh', ghArgs, {
        cwd: repoRoot,
        encoding: 'utf8',
        timeout: Math.min(2000, remainingMs),
        stdio: ['ignore', 'pipe', 'ignore'],
      }).trim();
      if (/^[0-9a-f]{40}$/i.test(apiOut)) {
        return { ok: true, sha: apiOut.toLowerCase() };
      }
    } catch {
      // gh unavailable, unauthenticated, or offline
    }
  }
  return { ok: false, sha: '' };
}

function hasSourceChangesSince(repoRoot, baseRef) {
  if (!baseRef) return true;
  const baseSha = git(repoRoot, ['rev-parse', '--verify', '--quiet', '--end-of-options', `${baseRef}^{commit}`], {
    allowFail: true,
  }).trim();
  if (!baseSha) return true;
  const mergeBase = git(repoRoot, ['merge-base', baseSha, 'HEAD'], { allowFail: true }).trim();
  if (!mergeBase) return true;
  let diffOut = '';
  try {
    diffOut = execFileSync('git', ['diff', '--name-only', mergeBase, 'HEAD', '--'], {
      cwd: repoRoot,
      encoding: 'utf8',
      maxBuffer: 32 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
  } catch {
    // Fail closed on any diff inspection error (e.g. ENOBUFS, missing object, corrupt tree)
    return true;
  }
  const files = diffOut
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
export function evaluatePreToolUse(
  event,
  {
    client: explicitClient = null,
    homeDir = homedir(),
    env = process.env,
    deferStdinCommit = false,
  } = {},
) {
  const isAntigravity = explicitClient === 'antigravity' || Boolean(event?.toolCall);
  const client = isAntigravity ? 'antigravity' : explicitClient || 'claude-codex';

  let stagedStdin = null;
  const finish = (decision, reason = '') => {
    const response = formatHookResponse(client, decision, reason);
    if (deferStdinCommit) {
      return {
        response,
        assembledStdin: stagedStdin,
        commitPendingStdin: () => {
          return stagedStdin ? stagedStdin.commit() : { ok: true, conflict: false };
        },
      };
    }
    if (decision !== 'deny' && stagedStdin) {
      const cr = stagedStdin.commit();
      if (cr?.conflict) {
        return formatHookResponse(
          client,
          'deny',
          `Counsel Pre-Push Gate blocked concurrent interactive \`write_stdin\` on session \`${stagedStdin.execKey}\`: another interactive input modified this session's buffered command or working directory while this call was in flight. Retry sequentially.`,
        );
      }
    }
    return response;
  };

  if (env.COUNSEL_SKIP === '1' || env.COUNSEL_HOOK_DISABLED === '1') {
    return finish('allow');
  }

  const rawToolName = isAntigravity ? event?.toolCall?.name : event?.tool_name;
  const toolInput = (isAntigravity ? event?.toolCall?.args : event?.tool_input) || {};
  const toolBase = stripToolPrefix(rawToolName);
  const fallbackCwd = toolWorkingDirectory(event, rawToolName, toolInput);

  const isExternalMcp = /^mcp__/i.test(String(rawToolName || '').trim());

  let gatedActions = [];

  if (!isExternalMcp && SHELL_TOOL_NAMES.has(toolBase)) {
    const cmd = getShellCommand(toolInput);
    const analyzed = analyzeShellPublications(cmd, fallbackCwd);
    if (analyzed.bypassed) return finish('allow');
    gatedActions = analyzed.actions;
  } else if (!isExternalMcp && toolBase === 'write_stdin') {
    stagedStdin = prepareInteractiveStdin({ event, toolInput, fallbackCwd, homeDir, env });
    if (stagedStdin) {
      if (stagedStdin.overflowed) {
        return finish(
          'deny',
          `Counsel Pre-Push Gate blocked oversized unterminated interactive \`write_stdin\` input (>4096 chars without newline): partial shell lines cannot be truncated safely across chunks. Run long commands directly via \`exec_command\` or send Ctrl-C (\`\\x03\`) to clear the prompt.`,
        );
      }
      if (stagedStdin.hasControlEdit) {
        return finish(
          'deny',
          `Counsel Pre-Push Gate blocked interactive \`write_stdin\` containing terminal line-editing control bytes: partial command edits cannot be verified safely across chunks. Run git/PR commands directly via \`exec_command\` instead.`,
        );
      }

      // An interactive shell may have changed working directories or exported `GIT_DIR` via earlier `write_stdin`
      // calls (e.g. `cd /other-repo` or `export GIT_DIR=/repo-b/.git`), so pass `initialGitEnv` AND require
      // an explicit absolute target directory when no overriding git-dir resolved cleanly.
      const analyzed = analyzeShellPublications(stagedStdin.assembledCommand, fallbackCwd, 0, {
        initialGitEnv: stagedStdin.initialGitEnv,
      });
      if (analyzed.bypassed) return finish('allow');
      for (const act of analyzed.actions) {
        if (!act.explicitAbsoluteDir || act.cwdUncertain) {
          return finish(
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
    const ownerArg = typeof innerArgs.owner === 'string' ? innerArgs.owner.trim() : '';
    // GitHub MCP `create_pull_request` passes `owner` + `repo` as repository slugs (e.g. `repo: "src"`),
    // never filesystem paths! Only treat `innerArgs.repo` as a local path when `owner` is absent AND
    // the value is an explicit filesystem path (`/`, `./`, `../`, `~/`) that exists on disk.
    const isExplicitLocalPath = (v) =>
      typeof v === 'string' &&
      (isAbsolute(v) || v.startsWith('./') || v.startsWith('../') || v.startsWith('~/')) &&
      existsSync(expandTilde(v));
    const repoPathArg = !ownerArg && isExplicitLocalPath(innerArgs.repo) ? expandTilde(innerArgs.repo) : null;
    const cwdPathArg =
      [innerArgs.cwd, innerArgs.repoPath, innerArgs.repo_path, innerArgs.workdir].find(
        (v) => typeof v === 'string' && v.trim() && existsSync(expandTilde(v.trim())),
      ) || null;
    const repoSlugArg =
      typeof innerArgs.repo === 'string' && !repoPathArg ? innerArgs.repo.trim() : '';
    const fullNameArg =
      typeof innerArgs.repository_full_name === 'string' && innerArgs.repository_full_name.trim()
        ? innerArgs.repository_full_name.trim()
        : typeof innerArgs.repo_full_name === 'string' && innerArgs.repo_full_name.trim()
          ? innerArgs.repo_full_name.trim()
          : typeof innerArgs.repository === 'string' && innerArgs.repository.includes('/')
            ? innerArgs.repository.trim()
            : '';
    const requestedRepoSlug =
      fullNameArg ||
      (ownerArg && repoSlugArg
        ? `${ownerArg}/${repoSlugArg}`
        : repoSlugArg && repoSlugArg.includes('/')
          ? repoSlugArg
          : null);
    const requestedHead =
      [innerArgs.head_branch, innerArgs.head, innerArgs.source_branch, innerArgs.branch]
        .find((v) => typeof v === 'string' && v.trim())
        ?.trim() || null;
    const requestedHeadRepo =
      [innerArgs.head_repo, innerArgs.head_repository, innerArgs.source_repo]
        .find((v) => typeof v === 'string' && v.trim())
        ?.trim() || null;
    gatedActions = [
      {
        action: rawToolName || 'pull_request_create',
        kind: 'pr_create',
        isMcpPrTool: true,
        targetDir: repoPathArg || cwdPathArg || fallbackCwd,
        requestedRepoSlug,
        requestedHead,
        requestedHeadRepo,
        chainedWithCommit: false,
      },
    ];
  }

  if (gatedActions.length === 0) {
    return finish('allow');
  }

  for (const gated of gatedActions) {
    if (gated.cwdUncertain) {
      return finish(
        'deny',
        `Counsel Pre-Push Gate blocked \`${gated.action}\` because the target repository directory could not be determined statically (dynamic \`cd\`/\`pushd\`/\`popd\`, \`-C\`, or \`--git-dir\`). Pass an explicit repository path (\`git -C /abs/path/to/repo push\`) or run \`${gated.action}\` directly from the repo directory after stamping HEAD with \`counsel_diff(prePr=true)\`.`,
      );
    }
    // Resolve target git repository from the EFFECTIVE Git directory (independently of `--work-tree`,
    // because `git --work-tree=/approved-A push` from unapproved repo B still publishes B's HEAD!).
    const targetDir = gated.targetDir || fallbackCwd;
    const hasExplicitGitDirOverride = Boolean(gated.gitDirOverride);
    let repoRoot = '';
    if (hasExplicitGitDirOverride) {
      const resolvedGitDir = git(
        targetDir,
        ['--git-dir', gated.gitDirOverride, 'rev-parse', '--path-format=absolute', '--git-dir'],
        { allowFail: true },
      ).trim();
      if (resolvedGitDir && basename(resolvedGitDir) === '.git') {
        repoRoot = dirname(resolvedGitDir);
      } else if (resolvedGitDir) {
        const wtFile = join(resolvedGitDir, 'gitdir');
        if (existsSync(wtFile)) {
          const wtGitPointer = readFileSync(wtFile, 'utf8').trim();
          if (wtGitPointer) repoRoot = dirname(wtGitPointer);
        }
      }
      if (!repoRoot) {
        return finish(
          'deny',
          `Counsel Pre-Push Gate blocked \`${gated.action}\` because the explicit \`--git-dir\` repository override could not be verified. Stamp HEAD via \`counsel_diff(prePr=true)\` and push from the target repository directly.`,
        );
      }
    } else {
      // Even when `--work-tree` is passed without `--git-dir`, Git publishes from `targetDir`'s git-dir!
      repoRoot = git(targetDir, ['rev-parse', '--show-toplevel'], { allowFail: true }).trim();
      if (!repoRoot) {
        if (gated.workTreeOverride) {
          return finish(
            'deny',
            `Counsel Pre-Push Gate blocked \`${gated.action}\` because the repository for \`--work-tree\` could not be verified. Push directly from the reviewed repository.`,
          );
        }
        // Fail closed on bare Git repositories (`rev-parse --show-toplevel` fails while `--git-dir` succeeds!)
        if (gated.kind === 'push') {
          const bareGitDir = git(targetDir, ['rev-parse', '--path-format=absolute', '--git-dir'], {
            allowFail: true,
          }).trim();
          if (bareGitDir) {
            return finish(
              'deny',
              `Counsel Pre-Push Gate blocked \`${gated.action}\` from bare Git repository "${bareGitDir}": bare repositories cannot establish a reviewed working checkout or Counsel HEAD stamp. Push from a reviewed working tree after running \`counsel_diff(prePr=true)\`.`,
            );
          }
        }
        // Fail closed when a chained HEAD/worktree mutation precedes a push to a not-yet-existing path
        // (e.g. `git worktree add ../new-wt && git -C ../new-wt push origin HEAD`)!
        if (gated.kind === 'push' && gated.chainedWithCommit) {
          return finish(
            'deny',
            `Counsel Pre-Push Gate blocked chained \`${gated.chainedHeadMutation || 'git'}\` + \`${gated.action}\` targeting "${targetDir}" (checkout could not be verified before execution). Create the checkout first, run \`counsel_diff(prePr=true)\`, then push.`,
          );
        }
        // Fail closed on explicit remote PR creation (`gh --repo ... pr create` or GitHub PR MCP tool)
        // invoked outside a Git checkout so unreviewed remote PRs cannot slip through!
        if (
          gated.kind === 'pr_create' &&
          (gated.isMcpPrTool || gated.requestedRepoSlug || gated.requestedHead || gated.requestedHeadRepo)
        ) {
          return finish(
            'deny',
            `Counsel Pre-Push Gate blocked \`${gated.action}\`: no local Git checkout found at "${targetDir}" to verify Counsel HEAD approval${gated.requestedRepoSlug ? ` for \`${gated.requestedRepoSlug}\`` : ''}. Run \`counsel_diff(prePr=true)\` and open the PR from a reviewed local checkout.`,
          );
        }
        continue;
      }
    }

    // Respect repo-level opt-out (must be a regular file, never a directory!)
    const counselIgnorePath = join(repoRoot, '.counselignore');
    if (existsSync(counselIgnorePath)) {
      let isRegularIgnoreFile = false;
      try {
        isRegularIgnoreFile = statSync(counselIgnorePath).isFile();
      } catch {
        isRegularIgnoreFile = false;
      }
      if (isRegularIgnoreFile) {
        continue;
      }
    }
    const disabledFlag = git(repoRoot, ['config', '--bool', '--get', 'counsel.disabled'], { allowFail: true }).trim();
    if (disabledFlag === 'true') {
      continue;
    }

    const headSha = git(repoRoot, ['rev-parse', '--verify', '--quiet', 'HEAD'], { allowFail: true }).trim();
    if (!headSha) {
      if (
        hasExplicitGitDirOverride ||
        gated.kind === 'push' ||
        (gated.kind === 'pr_create' &&
          (gated.isMcpPrTool || gated.requestedRepoSlug || gated.requestedHead || gated.requestedHeadRepo))
      ) {
        return finish(
          'deny',
          `Counsel Pre-Push Gate blocked \`${gated.action}\` for "${repoRoot}" because HEAD has no commits yet to verify Counsel review coverage. Commit and run \`counsel_diff(prePr=true)\` from a reviewed checkout first.`,
        );
      }
      continue;
    }

    const shortSha = headSha.slice(0, 8);
    const branch = git(repoRoot, ['rev-parse', '--abbrev-ref', 'HEAD'], { allowFail: true }).trim() || 'HEAD';

    // When PR creation names an explicit target repository (`--repo owner/name` or MCP `repository_full_name` / `owner`+`repo`)
    // or explicit head branch/fork (`--head` / MCP `head_branch` / `head` / `head_repo`), bind BOTH host and slug
    // to this local checkout BEFORE trusting its approval stamp so a GitLab remote or checkout A can NEVER authorize
    // a GitHub PR for unapproved host/repo/fork/branch B!
    const localRemotes =
      gated.kind === 'pr_create' ||
      gated.requestedRepoSlug ||
      gated.requestedHead ||
      gated.requestedHeadRepo ||
      gated.isMcpPrTool
        ? getRepoRemotesWithSlugs(repoRoot)
        : [];
    const defaultPrHost = gated.requestedHost || 'github.com';
    const localHostSlugs = new Set(localRemotes.map((r) => `${r.host}/${r.slug}`));
    const requestedRepoId = gated.requestedRepoSlug
      ? normalizeRequestedRepoIdentity(gated.requestedRepoSlug, defaultPrHost)
      : null;
    const requestedHeadRepoId = gated.requestedHeadRepo
      ? normalizeRequestedRepoIdentity(gated.requestedHeadRepo, requestedRepoId?.host || defaultPrHost)
      : null;
    if (gated.requestedRepoSlug) {
      if (!requestedRepoId || !localHostSlugs.has(`${requestedRepoId.host}/${requestedRepoId.slug}`)) {
        return finish(
          'deny',
          `Counsel Pre-Push Gate blocked \`${gated.action}\` for \`${gated.requestedRepoSlug}\` (host \`${requestedRepoId?.host || defaultPrHost}\`): the current checkout "${repoRoot}" does not have a matching remote (${localHostSlugs.size > 0 ? [...localHostSlugs].join(', ') : 'none'}), so its approval cannot authorize this PR. Run \`counsel_diff(prePr=true)\` and open the PR from a checkout of \`${gated.requestedRepoSlug}\`.`,
        );
      }
    }
    if (gated.requestedHeadRepo) {
      if (!requestedHeadRepoId || !localHostSlugs.has(`${requestedHeadRepoId.host}/${requestedHeadRepoId.slug}`)) {
        return finish(
          'deny',
          `Counsel Pre-Push Gate blocked \`${gated.action}\` for head repository \`${gated.requestedHeadRepo}\`: the current checkout "${repoRoot}" does not have a matching remote on host \`${requestedHeadRepoId?.host || defaultPrHost}\` for that fork/source repository.`,
        );
      }
    }
    // Verify live remote source branch matches reviewed local HEAD for BOTH explicit `--head` / MCP heads
    // AND implicit PR heads whenever an explicit remote target repository OR any configured remote exists!
    const needsImplicitHeadVerify = Boolean(
      !gated.requestedHead &&
        gated.kind === 'pr_create' &&
        (gated.requestedRepoSlug || gated.requestedHeadRepo || localRemotes.length > 0),
    );
    if (gated.requestedHead || needsImplicitHeadVerify) {
      let headOwner = null;
      let wantBranch = gated.requestedHead ? gated.requestedHead.trim() : branch;
      if (needsImplicitHeadVerify && (!wantBranch || wantBranch === 'HEAD')) {
        return finish(
          'deny',
          `Counsel Pre-Push Gate blocked \`${gated.action}\` for \`${gated.requestedRepoSlug || gated.requestedHeadRepo}\`: cannot verify the implicit PR source branch from detached HEAD (${shortSha}). Check out a named branch or pass \`--head\` explicitly.`,
        );
      }
      if (wantBranch.includes(':')) {
        const colonIdx = wantBranch.indexOf(':');
        headOwner = wantBranch.slice(0, colonIdx).trim().toLowerCase();
        wantBranch = wantBranch.slice(colonIdx + 1).trim();
      }
      const targetHost = requestedHeadRepoId?.host || requestedRepoId?.host || defaultPrHost;
      const baseRepoId =
        requestedRepoId ||
        localRemotes.find((r) => r.name === 'upstream' && r.host === targetHost) ||
        localRemotes.find((r) => r.host === targetHost) ||
        null;
      const baseRepoName = baseRepoId ? baseRepoId.slug.split('/')[1] : null;
      const expectedForkId =
        requestedHeadRepoId ||
        (headOwner && baseRepoName ? { host: targetHost, slug: `${headOwner}/${baseRepoName}` } : null);
      if (headOwner) {
        // Fork-qualified head `alice:feature` MUST match the exact host + fork repository (`github.com/alice/<project>`
        // or explicit `head_repo`), NEVER an unrelated repository or different hosting service!
        const hasMatchingForkRemote = expectedForkId
          ? localRemotes.some((r) => r.host === expectedForkId.host && r.slug === expectedForkId.slug)
          : localRemotes.some((r) => r.host === targetHost && r.slug.split('/')[0] === headOwner);
        if (!hasMatchingForkRemote) {
          return finish(
            'deny',
            `Counsel Pre-Push Gate blocked \`${gated.action}\` for fork head \`${gated.requestedHead}\`: the current checkout "${repoRoot}" has no remote matching fork \`${expectedForkId ? `${expectedForkId.host}/${expectedForkId.slug}` : `${targetHost}/${headOwner}`}\`, so its approval cannot authorize commits from that fork.`,
          );
        }
      }
      const wantSha = wantBranch
        ? git(repoRoot, ['rev-parse', '--verify', '--quiet', wantBranch], { allowFail: true }).trim()
        : '';
      if (!wantBranch || (wantBranch !== branch && (!wantSha || wantSha !== headSha))) {
        return finish(
          'deny',
          `Counsel Pre-Push Gate blocked \`${gated.action}\` for head \`${gated.requestedHead || wantBranch}\`: the current checkout "${repoRoot}" is on \`${branch}\` (${shortSha}), which does not match the requested PR head. Check out and stamp \`${wantBranch || gated.requestedHead}\` with \`counsel_diff(prePr=true)\` first.`,
        );
      }
      // Verify the source remote branch commit matches reviewed local HEAD!
      // For explicit AND implicit PR heads against a target repo, query the EXACT source host+repository
      // (fork slug when owner-qualified, else target repo slug) via live `git ls-remote` or host-bound GitHub API.
      const sourceRemotes = expectedForkId
        ? localRemotes.filter((r) => r.host === expectedForkId.host && r.slug === expectedForkId.slug)
        : headOwner
          ? localRemotes.filter((r) => r.host === targetHost && r.slug.split('/')[0] === headOwner)
          : requestedRepoId
            ? localRemotes.filter((r) => r.host === requestedRepoId.host && r.slug === requestedRepoId.slug)
            : localRemotes.filter((r) => r.host === targetHost);
      let verifiedLiveRemoteMatch = false;
      const verifyDeadline = Date.now() + 6500; // Aggregate budget well below the 15s hook timeout
      const headLabel = gated.requestedHead || wantBranch;
      for (const rem of sourceRemotes) {
        const remainingMs = verifyDeadline - Date.now();
        if (remainingMs < 300) break;
        const live = queryLiveRemoteBranchSha(repoRoot, rem.url, wantBranch, rem.slug, remainingMs, rem.host);
        if (live.ok) {
          if (live.sha !== headSha.toLowerCase()) {
            return finish(
              'deny',
              `Counsel Pre-Push Gate blocked \`${gated.action}\` for head \`${headLabel}\`: live remote \`${rem.name}/${wantBranch}\` (${live.sha.slice(0, 8)}) diverges from reviewed local HEAD (${shortSha}). Fetch/rebase or push your reviewed commit before creating the PR.`,
            );
          }
          verifiedLiveRemoteMatch = true;
          continue;
        }
        // Always still check local remote-tracking ref for known divergence
        const remRef = `refs/remotes/${rem.name}/${wantBranch}^{commit}`;
        const remSha = git(repoRoot, ['rev-parse', '--verify', '--quiet', remRef], { allowFail: true }).trim();
        if (remSha && remSha.toLowerCase() !== headSha.toLowerCase()) {
          return finish(
            'deny',
            `Counsel Pre-Push Gate blocked \`${gated.action}\` for head \`${headLabel}\`: remote \`${rem.name}/${wantBranch}\` (${remSha.slice(0, 8)}) diverges from reviewed local HEAD (${shortSha}). Push your reviewed commit before creating the PR.`,
          );
        }
      }
      if (!verifiedLiveRemoteMatch) {
        return finish(
          'deny',
          `Counsel Pre-Push Gate blocked \`${gated.action}\` for head \`${headLabel}\`: could not verify live remote branch \`${wantBranch}\` matches reviewed local HEAD (${shortSha}) via \`git ls-remote\` or GitHub API. Ensure the remote is reachable and your reviewed commit is pushed before creating the PR.`,
        );
      }
    }

    // For `git push`, reject inline push-config overrides, inspect persisted `remote.<name>.push` / `push.default`,
    // and verify explicit refspecs / `--all` / `--mirror` / `:` only publish the reviewed HEAD commit!
    let effectivePushesMultipleRefs = Boolean(gated.pushesMultipleRefs);
    let hasConfiguredPushRefspecs = false;
    let pushesToDifferentRemote = false;
    if (gated.kind === 'push') {
      if (gated.hasPushConfigOverride) {
        return finish(
          'deny',
          `Counsel Pre-Push Gate blocked \`${gated.action}\` in "${repoRoot}": inline Git push-config overrides (\`-c remote.*.push\`, \`-c push.*\`, \`--config-env\`, or \`GIT_CONFIG_PARAMETERS\`/\`GIT_CONFIG_COUNT\`) can redirect published refs and bypass refspec verification. Push explicitly without inline push-config overrides after running \`counsel_diff(prePr=true)\`.`,
        );
      }
      // Inspect persisted Git push config when no explicit refspecs were passed on the CLI
      const hasExplicitCliRefspecs = Array.isArray(gated.pushRefspecs) && gated.pushRefspecs.length > 0;
      const branchRemote =
        branch && branch !== 'HEAD'
          ? git(repoRoot, ['config', '--get', `branch.${branch}.remote`], { allowFail: true }).trim()
          : '';
      const targetRemote =
        gated.pushRemote ||
        (branch && branch !== 'HEAD'
          ? git(repoRoot, ['config', '--get', `branch.${branch}.pushRemote`], { allowFail: true }).trim()
          : '') ||
        git(repoRoot, ['config', '--get', 'remote.pushDefault'], { allowFail: true }).trim() ||
        branchRemote ||
        'origin';
      if (targetRemote && branchRemote && targetRemote !== branchRemote) {
        pushesToDifferentRemote = true;
      }
      // Disable upstream-equality & tracking-ref exemptions when effective fetch and push destinations
      // differ (including `remote.<name>.pushurl`, `url.*.pushInsteadOf`, or multiple push URLs)
      // or cannot be resolved via Git's `remote get-url`!
      if (targetRemote) {
        const effFetchUrls = git(repoRoot, ['remote', 'get-url', '--all', targetRemote], { allowFail: true })
          .trim()
          .split('\n')
          .map((s) => s.trim())
          .filter(Boolean);
        const effPushUrls = git(repoRoot, ['remote', 'get-url', '--push', '--all', targetRemote], { allowFail: true })
          .trim()
          .split('\n')
          .map((s) => s.trim())
          .filter(Boolean);
        if (
          effFetchUrls.length !== 1 ||
          effPushUrls.length !== 1 ||
          effPushUrls[0] !== effFetchUrls[0]
        ) {
          pushesToDifferentRemote = true;
        }
      }
      // Block persisted `push.recurseSubmodules=on-demand|only` (or `submodule.recurse=true` when
      // `push.recurseSubmodules` is unset, since Git defaults push recursion to `on-demand`) unless
      // explicitly overridden to `no` or `check` on the CLI.
      if (gated.recurseSubmodules !== 'no' && gated.recurseSubmodules !== 'check') {
        const cfgRecurse = git(repoRoot, ['config', '--get', 'push.recurseSubmodules'], { allowFail: true })
          .trim()
          .toLowerCase();
        const cfgSubmoduleRecurse = !cfgRecurse
          ? git(repoRoot, ['config', '--bool', '--get', 'submodule.recurse'], { allowFail: true })
              .trim()
              .toLowerCase()
          : '';
        const pushRecurseBlocks = Boolean(cfgRecurse && cfgRecurse !== 'no' && cfgRecurse !== 'false' && cfgRecurse !== 'check');
        if (pushRecurseBlocks || cfgSubmoduleRecurse === 'true') {
          const reasonKey = pushRecurseBlocks
            ? `push.recurseSubmodules=${cfgRecurse}`
            : 'submodule.recurse=true (defaults push to on-demand)';
          return finish(
            'deny',
            `Counsel Pre-Push Gate blocked \`git push\` in "${repoRoot}": \`${reasonKey}\` can publish unreviewed submodule commits without independent verification. Review and push submodules explicitly or pass \`--recurse-submodules=no\`.`,
          );
        }
      }
      const configuredMirror = targetRemote
        ? git(repoRoot, ['config', '--bool', '--get', `remote.${targetRemote}.mirror`], { allowFail: true }).trim() ===
          'true'
        : false;
      const effectiveIsMirror = Boolean(gated.isMirror || configuredMirror);
      if (effectiveIsMirror) {
        effectivePushesMultipleRefs = true;
      }
      if (!hasExplicitCliRefspecs && !effectivePushesMultipleRefs) {
        const configuredPushSpecs = targetRemote
          ? git(repoRoot, ['config', '--get-all', `remote.${targetRemote}.push`], { allowFail: true })
              .trim()
              .split('\n')
              .map((s) => s.trim())
              .filter(Boolean)
          : [];
        if (configuredPushSpecs.length > 0) {
          hasConfiguredPushRefspecs = true;
          for (const rawSpec of configuredPushSpecs) {
            const clean = rawSpec.startsWith('+') ? rawSpec.slice(1) : rawSpec;
            if (clean === ':') {
              effectivePushesMultipleRefs = true;
              continue;
            }
            const colonIdx = clean.indexOf(':');
            const srcRef = colonIdx >= 0 ? clean.slice(0, colonIdx) : clean;
            if (!srcRef) continue; // deletion refspec `:dst`
            if (srcRef.includes('*')) {
              // Enumerate the ACTUAL source namespace WITHOUT a wildcard pattern (because `git for-each-ref`
              // `*` does not span `/`, whereas Git push refspecs DO match nested slash-containing refs like
              // `refs/heads/feature/topic`!). Fail closed if enumeration fails or multiple `*` appear.
              const firstStar = srcRef.indexOf('*');
              const lastStar = srcRef.lastIndexOf('*');
              if (!srcRef.startsWith('refs/') || firstStar !== lastStar) {
                return finish(
                  'deny',
                  `Counsel Pre-Push Gate blocked \`git push\` in "${repoRoot}": configured wildcard \`remote.${targetRemote}.push\` refspec \`${rawSpec}\` cannot be verified safely. Push an explicit reviewed refspec instead.`,
                );
              }
              const prefix = srcRef.slice(0, firstStar);
              const suffix = srcRef.slice(firstStar + 1);
              const lastSlash = prefix.lastIndexOf('/');
              const enumRoot = lastSlash > 0 ? prefix.slice(0, lastSlash) : 'refs';
              let wildcardRefs = '';
              try {
                wildcardRefs = execFileSync(
                  'git',
                  ['for-each-ref', '--format=%(refname)\t%(objectname)', enumRoot],
                  {
                    cwd: repoRoot,
                    encoding: 'utf8',
                    maxBuffer: 32 * 1024 * 1024,
                    stdio: ['ignore', 'pipe', 'ignore'],
                  },
                ).trim();
              } catch {
                return finish(
                  'deny',
                  `Counsel Pre-Push Gate blocked \`git push\` in "${repoRoot}": could not enumerate refs for configured wildcard \`remote.${targetRemote}.push\` refspec \`${rawSpec}\`. Push an explicit reviewed refspec instead.`,
                );
              }
              if (!wildcardRefs) {
                continue;
              }
              for (const wLine of wildcardRefs.split('\n')) {
                const [wRef] = wLine.split('\t');
                if (!wRef) continue;
                if (
                  !wRef.startsWith(prefix) ||
                  !wRef.endsWith(suffix) ||
                  wRef.length < prefix.length + suffix.length
                ) {
                  continue;
                }
                const wCommit = git(repoRoot, ['rev-parse', '--verify', '--quiet', `${wRef}^{commit}`], {
                  allowFail: true,
                }).trim();
                if (!wCommit || wCommit !== headSha) {
                  return finish(
                    'deny',
                    `Counsel Pre-Push Gate blocked \`git push\` in "${repoRoot}": configured wildcard \`remote.${targetRemote}.push\` refspec \`${rawSpec}\` publishes ref \`${wRef}\` (${wCommit ? wCommit.slice(0, 8) : 'unresolved'}) outside reviewed HEAD (${shortSha}). Push an explicit reviewed refspec instead.`,
                  );
                }
              }
              continue;
            }
            const srcSha = git(repoRoot, ['rev-parse', '--verify', '--quiet', `${srcRef}^{commit}`], {
              allowFail: true,
            }).trim();
            if (!srcSha || srcSha !== headSha) {
              return finish(
                'deny',
                `Counsel Pre-Push Gate blocked \`git push\` in "${repoRoot}": configured \`remote.${targetRemote}.push\` refspec \`${rawSpec}\` publishes ref \`${srcRef}\` (${srcSha ? srcSha.slice(0, 8) : 'unresolved'}), which differs from reviewed HEAD (${shortSha} on \`${branch}\`). Push an explicit reviewed refspec instead.`,
              );
            }
          }
        } else {
          const pushDefault = git(repoRoot, ['config', '--get', 'push.default'], { allowFail: true })
            .trim()
            .toLowerCase();
          if (pushDefault === 'matching') {
            effectivePushesMultipleRefs = true;
          }
        }
      }
      if (effectiveIsMirror) {
        // `git push --mirror` publishes EVERY ref under `refs/` (including `refs/remotes/*`, `refs/notes/*`, etc.)
        const allMirrorRefs = git(repoRoot, ['for-each-ref', '--format=%(refname)\t%(objectname)', 'refs'], {
          allowFail: true,
        }).trim();
        if (!allMirrorRefs) {
          return finish(
            'deny',
            `Counsel Pre-Push Gate blocked \`git push --mirror\` in "${repoRoot}": could not enumerate repository refs to verify review coverage. Push a single reviewed branch explicitly.`,
          );
        }
        for (const line of allMirrorRefs.split('\n')) {
          const [refName] = line.split('\t');
          if (!refName) continue;
          const commitSha = git(repoRoot, ['rev-parse', '--verify', '--quiet', `${refName}^{commit}`], {
            allowFail: true,
          }).trim();
          if (!commitSha || commitSha !== headSha) {
            return finish(
              'deny',
              `Counsel Pre-Push Gate blocked \`git push --mirror\` in "${repoRoot}": ref \`${refName}\` (${commitSha ? commitSha.slice(0, 8) : 'non-commit'}) differs from reviewed HEAD (${shortSha}). Push individual reviewed branches explicitly instead of \`--mirror\`.`,
            );
          }
        }
      }
      if (effectivePushesMultipleRefs) {
        // Use standard Git format `%(refname:short) %(objectname) %(upstream)` (compatible across all Git versions)
        // and resolve each upstream commit separately; fail CLOSED if enumeration returns empty!
        const refsOut = git(
          repoRoot,
          ['for-each-ref', '--format=%(refname:short)\t%(objectname)\t%(upstream)', 'refs/heads'],
          { allowFail: true },
        ).trim();
        if (!refsOut) {
          return finish(
            'deny',
            `Counsel Pre-Push Gate blocked multi-ref \`git push\` in "${repoRoot}": could not enumerate local branches to verify review coverage. Push a single reviewed branch explicitly.`,
          );
        }
        for (const line of refsOut.split('\n')) {
          const [refName, refSha] = line.split('\t');
          if (!refName || !refSha) continue;
          if (refSha === headSha) continue;
          // Apply unchanged-ref exemption ONLY when the destination remote has a single matching fetch/push URL
          // (never trust fetch-side tracking refs when `pushurl` diverges or multiple push destinations exist!).
          const destTrackingSha =
            !pushesToDifferentRemote && targetRemote && /^[A-Za-z0-9._-]+$/.test(targetRemote)
              ? git(repoRoot, ['rev-parse', '--verify', '--quiet', `refs/remotes/${targetRemote}/${refName}^{commit}`], {
                  allowFail: true,
                }).trim()
              : '';
          if (!destTrackingSha || refSha !== destTrackingSha) {
            return finish(
              'deny',
              `Counsel Pre-Push Gate blocked multi-ref \`git push\` to \`${targetRemote || 'remote'}\` in "${repoRoot}": branch \`${refName}\` (${refSha.slice(0, 8)}) has unreviewed commits different from checked-out HEAD (${shortSha}). Push one reviewed branch at a time after running \`counsel_diff(prePr=true)\`.`,
            );
          }
        }
      }
      if (Array.isArray(gated.pushRefspecs) && gated.pushRefspecs.length > 0) {
        for (const srcRef of gated.pushRefspecs) {
          const srcSha = git(repoRoot, ['rev-parse', '--verify', '--quiet', `${srcRef}^{commit}`], {
            allowFail: true,
          }).trim();
          if (!srcSha || srcSha !== headSha) {
            return finish(
              'deny',
              `Counsel Pre-Push Gate blocked \`git push\` of ref \`${srcRef}\` (${srcSha ? srcSha.slice(0, 8) : 'unresolved'}) in "${repoRoot}": Counsel approval only covers the checked-out HEAD (${shortSha} on \`${branch}\`). Check out \`${srcRef}\` and run \`counsel_diff(prePr=true)\` first.`,
            );
          }
        }
      }
    }

    const defaultBase = resolveDefaultBaseRef(repoRoot);
    const upstreamSha = git(repoRoot, ['rev-parse', '--verify', '--quiet', '@{u}'], { allowFail: true }).trim();
    const suggestedBase =
      defaultBase && branch !== defaultBase.replace(/^origin\//, '')
        ? defaultBase
        : upstreamSha
          ? '@{u}'
          : defaultBase || '<base-branch>';

    // Block chained HEAD-mutating git commands (`git commit`/`switch`/`checkout`/`reset`/`merge`/`rebase` + push/PR)
    // so the resulting HEAD is actually reviewed first!
    if (gated.chainedWithCommit) {
      const mutLabel =
        !gated.chainedHeadMutation || gated.chainedHeadMutation === 'commit'
          ? 'commit'
          : `git ${gated.chainedHeadMutation}`;
      return finish(
        'deny',
        `Counsel Pre-Push Gate blocked chained ${mutLabel} + \`${gated.action}\` in "${repoRoot}".\n` +
          `Complete the HEAD change first, then run:\n` +
          `  counsel_diff(repo="${repoRoot}", prePr=true, base="${suggestedBase}", task="${branch}")\n` +
          `(or CLI: counsel diff --pre-pr --base ${suggestedBase} --verifier auto --task "${branch}" --repo "${repoRoot}")\n` +
          `Wait for action="proceed" before running \`${gated.action}\`. (Emergency bypass: COUNSEL_SKIP=1)`,
      );
    }

    // For `git push`, allow cleanly when nothing new is being pushed (HEAD === upstream)
    // ONLY when pushing the current branch to its default upstream (no explicit alternate refspec/dest,
    // no persisted `remote.<name>.push` refspecs, no `push.default=matching`, and no alternate remote).
    const isImplicitCurrentBranchPush =
      !effectivePushesMultipleRefs &&
      !gated.hasNonDefaultDest &&
      !hasConfiguredPushRefspecs &&
      !pushesToDifferentRemote &&
      (!Array.isArray(gated.pushRefspecs) ||
        gated.pushRefspecs.length === 0 ||
        gated.pushRefspecs.every((r) => r === 'HEAD' || r === branch));
    if (gated.kind === 'push' && isImplicitCurrentBranchPush && upstreamSha && upstreamSha === headSha) {
      continue;
    }

    // Allow cleanly when there are zero non-noise source changes vs base.
    // Never compare a local branch against itself when no independent upstream or remote-tracking base exists,
    // and never exempt a push targeting a different destination (`pushurl` / alternate remote) via fetch-side refs!
    const rawCompareRef =
      gated.kind === 'push' && branch === defaultBase?.replace(/^origin\//, '') && upstreamSha
        ? upstreamSha
        : defaultBase;
    const isSelfLocalBranchBase = Boolean(
      rawCompareRef &&
        branch &&
        branch !== 'HEAD' &&
        (rawCompareRef === branch || rawCompareRef === `refs/heads/${branch}`),
    );
    const compareRef = isSelfLocalBranchBase ? null : rawCompareRef;
    if (!(gated.kind === 'push' && pushesToDifferentRemote) && compareRef && !hasSourceChangesSince(repoRoot, compareRef)) {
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

    return finish(
      'deny',
      `Counsel Pre-Push Gate blocked \`${gated.action}\` for "${repoRoot}" (HEAD ${shortSha} on \`${branch}\` has not passed Counsel review yet).\n\n` +
        `Run Counsel's fresh-context Pre-PR audit on this commit first:\n` +
        `  counsel_diff(repo="${repoRoot}", prePr=true, ${baseArg}, task="${branch}")\n` +
        `(or CLI: counsel diff --pre-pr ${cliBaseArg} --verifier auto --task "${branch}" --repo "${repoRoot}")\n\n` +
        `Fix any verified findings (commit fixes) and re-run until action="proceed" stamps HEAD, then retry \`${gated.action}\`.\n` +
        `(Emergency bypass only if explicitly authorized: prefix command with COUNSEL_SKIP=1)`,
    );
  }

  return finish('allow');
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
    (h.command.includes('counsel-hook.mjs') ||
      /[/\\]counsel-hook\.sh" --event /.test(h.command) ||
      (h.command.includes('counsel.mjs') && h.command.includes(' hook')))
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
    // Codex trusts a hook by its exact command, so its command stays as it is. Only these two events can be skipped.
    if (client === 'claude' && /^P(?:re|ost)ToolUse$/.test(eventName) && !pushGateOnly && process.platform !== 'win32') {
      return `sh "${fastBin.replace(/mjs$/, 'sh')}" --event ${eventName} --client ${client}`;
    }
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
          ? 'run_command|edit_file|write_file|mcp_t3-code_tool_call|.*(pull_request_create|create_pull_request)'
          : 'run_command|mcp_t3-code_tool_call|.*(pull_request_create|create_pull_request)',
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
 * and PostToolUse (outcome/test ledger).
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

  if (resolvedEvent === 'Stop' && client !== 'antigravity') {
    return suggestNextStep(event, { homeDir, env, callJevImpl });
  }
  if (resolvedEvent !== 'PreToolUse') {
    return client === 'antigravity' && resolvedEvent === 'Stop' ? { decision: 'allow' } : null;
  }

  // Default: PreToolUse — enforce Pre-Push/PR Gate first, then run Jev Runtime Guardrail.
  // Defer committing interactive `write_stdin` buffer updates until BOTH gates permit execution
  // so a runtime-guard denial never corrupts or clears the shell's still-pending partial input!
  const { response: pushDecision, assembledStdin, commitPendingStdin } = evaluatePreToolUse(event, {
    client,
    homeDir,
    env,
    deferStdinCommit: true,
  });
  const pushDenied =
    pushDecision?.decision === 'deny' ||
    pushDecision?.hookSpecificOutput?.permissionDecision === 'deny';
  if (pushDenied) {
    return pushDecision;
  }

  const guardDecision = await evaluatePreToolGuard(event, {
    client,
    homeDir,
    env,
    callJevImpl,
    cfgOverride,
    assembledStdin,
  });
  const guardDenied =
    guardDecision?.decision === 'deny' ||
    guardDecision?.hookSpecificOutput?.permissionDecision === 'deny';
  if (!guardDenied) {
    const cr = commitPendingStdin();
    if (cr?.conflict) {
      const resolvedClient = client === 'antigravity' || Boolean(event?.toolCall) ? 'antigravity' : client || 'claude-codex';
      return formatHookResponse(
        resolvedClient,
        'deny',
        `Counsel Guardrail blocked concurrent interactive \`write_stdin\` on session \`${assembledStdin?.execKey || 'unknown'}\`: another interactive input modified this session's buffered command or working directory while this call was in flight. Retry sequentially.`,
      );
    }
  }
  return guardDecision;
}

function writeApproveCommand(path, body) {
  const existing = lstatSync(path, { throwIfNoEntry: false });
  if (existing) {
    if (!existing.isFile()) return false;
    const previous = readFileSync(path, 'utf8');
    if (previous === body) return true;
    if (!previous.includes('<!-- counsel:approve -->') &&
        !previous.includes('# `/approve` — Counsel Manual Override & Precedent Teaching')) return false;
  }
  writeFileSync(path, body, 'utf8');
  return true;
}

/**
 * Idempotently installs Counsel's v2 hooks (UserPromptSubmit, PreToolUse,
 * PostToolUse) and concise global instructions across Codex, Claude Code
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
  const stopEntry = (client) => ({
    hooks: [{ type: 'command', command: buildHookCommand(resolvedBin, 'Stop', client), timeout: 15 }],
  });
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
        ? '(^|.*[_.])(Bash|bash|exec|exec_command|write_stdin|shell|shell_command|Edit|Write|MultiEdit|apply_patch|ApplyPatch)$|^mcp__.*|(^|.*(__|\\.|_))(pull_request_create|create_pull_request)$|(^|.*(__|\\.))tool_call$'
        : '(^|.*[_.])(Bash|bash|exec|exec_command|write_stdin|shell|shell_command)$|(^|.*(__|\\.|_))(pull_request_create|create_pull_request)$|(^|.*(__|\\.))tool_call$',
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
      upsertEventHook(resolvedHooksTarget, 'Stop', stopEntry('codex'));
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
          if (!statSync(acctDir).isDirectory()) continue;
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
            upsertEventHook(upsertTarget, 'Stop', stopEntry('codex'));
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
      : 'Bash|mcp__.*(pull_request_create|create_pull_request)|mcp__t3-code__tool_call',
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
  const approveSkill = existsSync(approveSkillSrc) ? readFileSync(approveSkillSrc, 'utf8') : null;
  const approveCmdBody = approveSkill?.replaceAll('`counsel ', () => "`node '" + resolvedBin.replaceAll("'", "'\\''") + "' ");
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
      upsertEventHook(settingsPath, 'Stop', stopEntry('claude'));
      if (approveCmdBody) {
        const cmdDir = join(dir, 'commands');
        mkdirSync(cmdDir, { recursive: true });
        writeApproveCommand(join(cmdDir, 'approve.md'), approveCmdBody);
      }
    } else {
      for (const ev of ['UserPromptSubmit', 'PostToolUse', 'PostToolUseFailure', 'Stop']) {
        removeCounselEventHook(settingsPath, ev);
      }
    }
    installed.rules.push(upsertRuleBlock(join(dir, 'CLAUDE.md')));
  }

  // Install one skill and link it into the same provider roots as the hooks.
  // Existing skills and symlinks owned by the user always win.
  const t3AgyRoots = [
    join(homeDir, '.t3', 'userdata', 'providers', 'antigravity'),
    join(homeDir, '.local', 'share', 't3', 'data', 'userdata', 'providers', 'antigravity'),
    join(homeDir, '.local', 'share', 't3-nightly', 'data', 'userdata', 'providers', 'antigravity'),
  ];
  const t3Providers = t3AgyRoots.flatMap((root) =>
    existsSync(root) ? readdirSync(root).map((entry) => join(root, entry)) : [],
  );
  if (includeRuntimeGuard && approveCmdBody) {
    const agents = join(homeDir, '.agents', 'skills');
    const shared = join(homeDir, '.config', 'toolbridge', 'shared', 'skills');
    const useShared = existsSync(shared);
    const source = join(useShared ? shared : agents, 'approve');
    const skillPath = join(source, 'SKILL.md');
    const stat = (path) => lstatSync(path, { throwIfNoEntry: false });
    mkdirSync(agents, { recursive: true });
    if (!stat(source)) mkdirSync(source);
    // The shared catalog travels between machines. Never embed a local path in it.
    if (stat(source)?.isDirectory() && writeApproveCommand(skillPath, useShared ? approveSkill : approveCmdBody)) {
      for (const parent of [agents, join(homeDir, '.gemini', 'skills'), ...t3Providers.map((dir) => join(dir, 'skills'))]) {
        const link = join(parent, 'approve');
        if (!existsSync(parent) || stat(link)) continue;
        symlinkSync(source, link);
        installed.symlinks.push(`${link} -> ${source}`);
      }
    }
  }
  // 4. Antigravity / Gemini (~/.gemini/config/hooks.json + ~/.gemini/GEMINI.md + T3 antigravity config symlinks)
  const geminiConfigDir = join(homeDir, '.gemini', 'config');
  if (existsSync(geminiConfigDir)) {
    const hooksPath = upsertAntigravityHooks(join(geminiConfigDir, 'hooks.json'), resolvedBin, {
      includeRuntimeGuard,
    });
    installed.hooks.push(hooksPath);
    installed.rules.push(upsertRuleBlock(join(homeDir, '.gemini', 'GEMINI.md')));
    installed.rules.push(upsertRuleBlock(join(geminiConfigDir, 'GEMINI.md')));

    for (const provider of t3Providers) {
      const cfgDir = join(provider, 'config');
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

  return installed;
}
