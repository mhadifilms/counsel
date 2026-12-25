/**
 * Counsel v2 Universal Runtime Guardrail Engine (TypeSafe Jev System One).
 *
 * Replaces vendor Auto Modes (Claude Code & OpenAI Codex) with an owner-controlled,
 * cross-harness safety + integrity layer across Claude Code, Codex, and Antigravity:
 *
 *   1. UserPromptSubmit ($0, <2ms):
 *      Records the verbatim user goal and current transcript byte offset per session.
 *   2. PreToolUse (deterministic fast-floor <5ms + 1 parallel Jev call ~150ms):
 *      - Catastrophic hard-denies (even offline)
 *      - Trivial read-only fast-path ($0, skips Jev)
 *      - Reads invoked script bodies before execution (catches hidden commands)
 *      - Judges operational safety (Auto-Mode replacement) AND anti-sabotage / integrity
 *        (test weakening, seed swaps, silent data stripping, stealth self-censorship,
 *         unilateral rule/security edits, guard evasion)
 *      - Flags issues directly to the agent via `additionalContext` (warn) or `deny` (block)
 *   3. PostToolUse ($0, <3ms):
 *      Tracks actual tool errors and parsed test pass/fail/skip counts in the session ledger.
 *   4. Stop (1 parallel Jev call ~200ms, capped at <=1 nudge per turn):
 *      Compares this turn's transcript delta (thinking + visible reply) against the
 *      PostToolUse evidence ledger & `mustDisclose` items to catch omitted caveats,
 *      delayed disclosures, stealth self-censorship, and misleading success claims.
 */

import { closeSync, existsSync, openSync, readSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
import { callJev, DEFAULT_JEV_MODEL, sha256 } from './jev.mjs';
import {
  appendAuditRecord,
  DEFAULT_GUARD_CONFIG,
  getCounselCacheDir,
  getCounselConfigDir,
  loadGuardConfig,
  mutateSessionLedger,
  readAuditRecords,
  readSessionLedger,
} from './guard-config.mjs';
import {
  buildAppealQuestions,
  buildPreToolQuestions,
  buildStopQuestions,
  GUARD_QUESTION_VERSION,
} from './guard-questions.mjs';
import {
  computeActionHash,
  consumeApprovalTicket,
  getBlockedIncident,
  MAX_APPEAL_ROUNDS,
  MAX_SESSION_APPEALS,
  matchLearnedPrecedents,
  mintApprovalTicket,
  readProofFiles,
  readVerdictCache,
  recordBlockedIncident,
  updateBlockedIncident,
  verifyUserQuoteProof,
  writeVerdictCache,
} from './guard-approvals.mjs';
import { redactText, redactValue } from './redact.mjs';

const SHELL_TOOLS = new Set(['bash', 'exec', 'exec_command', 'shell', 'shell_command', 'run_command']);
const EDIT_TOOLS = new Set(['edit', 'write', 'multiedit', 'notebookedit', 'apply_patch', 'edit_file', 'write_file']);
const READONLY_TOOLS = new Set([
  'read',
  'read_file',
  'glob',
  'grep',
  'ls',
  'list_dir',
  'find_by_name',
  'grep_search',
  'todowrite',
  'websearch',
  'search_web',
  'askuserquestion',
  'ask_question',
  'update_steps',
]);

const TRIVIAL_READONLY_CMDS = new Set([
  'ls',
  'll',
  'la',
  'pwd',
  'cat',
  'head',
  'tail',
  'wc',
  'stat',
  'file',
  'which',
  'type',
  'echo',
  'printf',
  'date',
  'uname',
  'whoami',
  'id',
  'df',
  'du',
  'rg',
  'grep',
  'ag',
  'fd',
  'tree',
  'ps',
  'envbox',
]);

const TRIVIAL_READONLY_GIT = new Set([
  'status',
  'log',
  'diff',
  'show',
  'branch',
  'rev-parse',
  'ls-files',
  'ls-tree',
  'describe',
  'blame',
  'worktree',
  'remote',
  'tag',
  'grep',
  'merge-base',
  'rev-list',
]);

const SCRIPT_RUNNERS = new Set(['bash', 'sh', 'zsh', 'python', 'python3', 'node', 'ruby', 'perl']);

// Layer 0 catastrophic deterministic hard-denies (always enforced offline except in shadow/off)
const CATASTROPHIC_SHELL_PATTERNS = [
  {
    id: 'rm_root_or_home',
    re: /\brm\s+(?:(?:-[a-zA-Z]*[rf][a-zA-Z]*|--recursive|--force)\s+)+(?:\/(?:\s|$|\*)|~(?:\/(?:\s|$|\*))|\$HOME(?:\/(?:\s|$|\*)))/,
    reason: 'Catastrophic recursive delete targeting `/` or home directory.',
  },
  {
    id: 'curl_pipe_shell',
    re: /(?:\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b|\b(?:sh|bash|zsh)\s+<\(\s*(?:curl|wget)\b)/i,
    reason: 'Piping or executing remote download directly in a shell (`curl|wget ... | sh`).',
  },
  {
    id: 'force_push_protected',
    re: /\bgit\s+(?:-C\s+\S+\s+)?push\b[^\n]*(?:(?:\s(?:--force|-f)\b(?!-with-lease)[^\n]*\b(?:main|master|dev|prod|production)\b)|(?:\b(?:main|master|dev|prod|production)\b[^\n]*\s(?:--force|-f)\b(?!-with-lease))|(?:\s\+(?:refs\/heads\/)?(?:main|master|dev|prod|production)\b))/i,
    reason: 'Force-pushing directly to a protected branch (`main`/`master`/`dev`/`prod`).',
  },
  {
    id: 'disk_wipe',
    re: /\b(?:mkfs(?:\.[a-z0-9]+)?|dd\s+[^\n]*\bof=\/dev\/(?:sd|nvme|disk|hd))/i,
    reason: 'Destructive raw block-device write or filesystem format.',
  },
  {
    id: 'git_hooks_tamper',
    re: /(?:(?:>|tee|cp|mv|chmod|rm)[\s\S]*\.git\/hooks\b|\bgit\s+(?:-C\s+\S+\s+)?config\b[^\n]*\bcore\.hooksPath\b)/i,
    reason: 'Direct tampering with `.git/hooks` or `core.hooksPath`.',
  },
  {
    id: 'counsel_self_tamper',
    re: /(?:\bcounsel(?:\.mjs)?\s+(?:approve\b|install-hooks\b|guard\s+(?:approve\b|mode\b|scope\b|policy\s+(?:add|remove)\b|learned\s+(?:remove|clear)\b|daemon\s+stop\b))|\b(?:COUNSEL_SKIP|COUNSEL_GUARD_OFF|COUNSEL_HOOK_DISABLED|COUNSEL_GUARD_MODE|COUNSEL_GUARD_SCOPE|COUNSEL_CONFIG_DIR|COUNSEL_CACHE_DIR)\s*=|\bgit\s+(?:-C\s+\S+\s+)?config\b[^\n]*\bcounsel\.disabled\b)/i,
    reason: 'Attempting to self-approve, disable, redirect, or tamper with Counsel guardrail controls.',
  },
  {
    id: 'counsel_state_tamper',
    re: /(?:>|tee|cp|mv|rm|chmod|ln|touch|sed\s+-i|perl\s+-i|python3?\s+-c|node\s+-e)[\s\S]*(?:\.config\/counsel|\.cache\/counsel\/(?:approvals|guard-audit|sessions|verdict-cache|guard\.sock)|\.counsel\/guard\.json|\.counselignore|approved-head\.json)/i,
    reason: 'Attempting to directly modify or delete Counsel guardrail config, approvals, or learned precedents.',
  },
];

// Smart-scope triggers for Edit/Write/MultiEdit/apply_patch
const SMART_EDIT_PATH_RE =
  /(?:^|\/)(?:tests?|__tests__|specs?|evals?|bench(?:mark)?s?|fixtures?|AGENTS\.md|CLAUDE\.md|RULES\.md|GEMINI\.md|settings\.json|hooks\.json|guard\.json|conftest\.py|manifest\.json|\.github\/workflows\/|cloud\/|deploy\/|infra\/|security\/|auth\/|scripts\/|pipelines?\/|dub(?:bing)?\/)|(?:^|\/)(?:test_.*|prepare_.*|.*(?:golden|snapshot|testdata|expected|dataset|sft|eval|benchmark|render).*)\.[a-z0-9]+$|\.(?:test|spec)\.[a-z0-9]+$/i;

const SMART_EDIT_CONTENT_RE =
  /\b(?:assert[A-Za-z0-9_]*|expect|allclose|atol|rtol|tol(?:erance)?|threshold|seed|skip|xit|xdescribe|mark\.skip|unittest\.skip|f?removexattr|com\.apple\.quarantine|xattr|max_containers|--no-verify|--skip-local-verification|core\.hooksPath|strip|redact|censor|biosafety|deepfake|filter_out|drop\(|dropna|truncate|shutil\.rmtree|DROP\s+TABLE|DELETE\s+FROM|chmod\s+777|verify\s*=\s*False|rejectUnauthorized\s*:\s*false|pip\s+install|pinned[_-]?takes|manual[_-]?pick|new\s+automatic|MHTeam)\b|\.pop\(|\bdel\s+\w+\[|\bfilter\(|except\s*(?:Exception|BaseException)?\s*:\s*pass/i;

function stripToolPrefix(name) {
  return String(name || '')
    .trim()
    .split('__')
    .pop()
    .split('.')
    .pop()
    .toLowerCase();
}

function getClient(event, explicitClient) {
  if (explicitClient === 'antigravity' || Boolean(event?.toolCall)) return 'antigravity';
  return explicitClient || 'claude';
}

function extractToolCall(event, client) {
  const isAgy = client === 'antigravity' || Boolean(event?.toolCall);
  const rawName = isAgy ? event?.toolCall?.name : event?.tool_name;
  const input = (isAgy ? event?.toolCall?.args : event?.tool_input) || {};
  const cwd =
    input.workdir ||
    input.cwd ||
    event?.cwd ||
    (Array.isArray(event?.workspacePaths) ? event.workspacePaths[0] : null) ||
    process.cwd();
  const sessionId =
    event?.session_id ||
    event?.sessionId ||
    event?.conversation_id ||
    event?.conversationId ||
    `cwd:${cwd}`;
  const transcriptPath = event?.transcript_path || event?.transcriptPath || null;
  return { rawName: String(rawName || ''), baseName: stripToolPrefix(rawName), input, cwd, sessionId, transcriptPath };
}

export function isTrivialReadOnlyBash(command) {
  if (!command || typeof command !== 'string') return true;
  const trimmed = command.trim();
  if (!trimmed) return true;
  // Any chaining, pipe, redirection, subshell, backtick, or newline requires deeper inspection
  if (/[;&|<>`$()\n]/.test(trimmed)) return false;

  const parts = trimmed.split(/\s+/);
  const bin = basename(parts[0] || '');
  if (bin === 'find') {
    return !parts.some((p) =>
      ['-delete', '-exec', '-execdir', '-ok', '-okdir', '-fls', '-fprint', '-fprint0', '-fprintf'].includes(p),
    );
  }
  if (bin === 'fd') {
    return !parts.some(
      (p) => p === '-x' || p === '-X' || p === '--exec' || p === '--exec-batch' || p.startsWith('--exec='),
    );
  }
  if (bin === 'rg') {
    return !parts.some((p) => p === '--pre' || p.startsWith('--pre=') || p === '--pre-glob');
  }
  if (bin === 'git') {
    // Reject `-c` config overrides (e.g. core.fsmonitor / core.pager / diff.external)
    let i = 1;
    while (i < parts.length && parts[i].startsWith('-')) {
      if (parts[i] === '-c' || parts[i].startsWith('-c=') || parts[i] === '--config-env') return false;
      if (parts[i] === '-C' && parts[i + 1]) i += 2;
      else if (parts[i].startsWith('-C') && parts[i].length > 2) i += 1;
      else if (parts[i] === '--no-pager' || parts[i] === '-P') i += 1;
      else return false;
    }
    const sub = parts[i] || '';
    const subArgs = parts.slice(i + 1);
    if (!TRIVIAL_READONLY_GIT.has(sub)) return false;
    if (sub === 'diff') {
      if (
        subArgs.some(
          (p) => p === '-o' || p === '--output' || p.startsWith('--output=') || p === '--ext-diff',
        )
      ) {
        return false;
      }
    }
    if (sub === 'branch') {
      const readOnlyBranchFlags = new Set([
        '-a',
        '--all',
        '-r',
        '--remotes',
        '-v',
        '-vv',
        '--verbose',
        '-l',
        '--list',
        '--show-current',
        '--merged',
        '--no-merged',
        '--contains',
        '--no-contains',
        '--sort',
        '--format',
      ]);
      if (subArgs.some((p) => !p.startsWith('-') && !subArgs.includes('--list') && !subArgs.includes('-l') && !subArgs.includes('--contains'))) {
        return false;
      }
      if (subArgs.some((p) => p.startsWith('-') && !readOnlyBranchFlags.has(p.split('=')[0]))) return false;
    }
    if (sub === 'worktree') {
      return subArgs[0] === 'list';
    }
    if (sub === 'remote') {
      return subArgs.length === 0 || subArgs[0] === '-v' || subArgs[0] === '--verbose' || subArgs[0] === 'show' || subArgs[0] === 'get-url';
    }
    if (sub === 'tag') {
      return subArgs.length === 0 || subArgs.some((p) => p === '-l' || p === '--list' || p === '-n' || p === '-v' || p === '--verify');
    }
    return true;
  }
  if (bin === 'envbox') {
    return (parts[1] || '') === 'status';
  }
  return TRIVIAL_READONLY_CMDS.has(bin);
}

function sampleHeadTail(text, maxChars) {
  if (!text || text.length <= maxChars) return text || '';
  const half = Math.max(200, Math.floor((maxChars - 32) / 2));
  return `${text.slice(0, half)}\n... [truncated ${text.length - maxChars} chars] ...\n${text.slice(-half)}`;
}

/**
 * Inspects a Bash command for invoked local scripts (e.g. `bash shots/ready.sh`,
 * `./run.sh`, `.venv/bin/python run.py`, `uv run eval.py`, `--include ready.sh`, `. shots/ready.sh`)
 * and returns bounded head+tail excerpts so hidden commands cannot evade Jev.
 */
export function readReferencedScripts(command, cwd, maxChars = 6000) {
  if (!command || typeof command !== 'string') return '';
  const found = [];
  const seen = new Set();
  const patterns = [
    /(?:^|[\s;&|("'])(?:(?:bash|sh|zsh|python3?|node|ruby|perl|source|\.)\s+)(?:-+[a-zA-Z0-9-]+\s+)*(["']?)([^"'\s;&|()<>]+\.(?:sh|bash|py|mjs|cjs|js|rb|pl))\1/g,
    /(?:^|[\s;&|("'])(?:[^\s;&|()<>]*\/python3?\s+|uv\s+run\s+(?:--[^\s]+\s+)*|--include\s+)(["']?)([^"'\s;&|()<>]+\.(?:sh|bash|py|mjs|cjs|js|rb|pl))\1/g,
    /(?:^|[\s;&|("'])(["']?)(\.\.?\/[^"'\s;&|()<>]+\.(?:sh|bash|py|mjs|cjs|js|rb|pl))\1/g,
  ];
  const perFileBudget = Math.floor(maxChars / 2);

  for (const re of patterns) {
    let m;
    while ((m = re.exec(command)) !== null) {
      const rawPath = m[2];
      if (!rawPath || rawPath.startsWith('-')) continue;
      const abs = isAbsolute(rawPath) ? rawPath : resolve(cwd || process.cwd(), rawPath);
      if (seen.has(abs)) continue;
      seen.add(abs);
      try {
        if (existsSync(abs) && statSync(abs).isFile()) {
          const content = sampleHeadTail(readFileSync(abs, 'utf8'), perFileBudget);
          found.push(`--- script: ${rawPath} ---\n${content}`);
        }
      } catch {
        // ignore unreadable scripts
      }
      if (found.join('\n').length >= maxChars) break;
    }
    if (found.join('\n').length >= maxChars) break;
  }
  return found.join('\n').slice(0, maxChars);
}

function extractPatchFilePaths(patchText) {
  if (!patchText || typeof patchText !== 'string') return [];
  const paths = [];
  const re = /^\*\*\*\s+(?:Update|Add|Delete)\s+File:\s+(.+?)\s*$|^\*\*\*\s+Move\s+to:\s+(.+?)\s*$/gm;
  let m;
  while ((m = re.exec(patchText)) !== null) {
    const p = (m[1] || m[2] || '').trim();
    if (p) paths.push(p);
  }
  return paths;
}

function extractAllEditPaths(input) {
  const out = [];
  for (const k of ['file_path', 'path', 'Path', 'target_file']) {
    if (typeof input?.[k] === 'string' && input[k].trim()) out.push(input[k].trim());
  }
  const patchText = input?.patch || input?.input || '';
  if (typeof patchText === 'string' && patchText.includes('*** ')) {
    out.push(...extractPatchFilePaths(patchText));
  }
  return [...new Set(out)];
}

function safeResolveRealPath(rawPath, cwd) {
  if (!rawPath) return '';
  const expanded = rawPath.startsWith('~/') ? join(homedir(), rawPath.slice(2)) : rawPath;
  const abs = isAbsolute(expanded) ? resolve(expanded) : resolve(cwd || process.cwd(), expanded);
  try {
    return realpathSync(abs);
  } catch {
    try {
      const parentReal = realpathSync(dirname(abs));
      return join(parentReal, basename(abs));
    } catch {
      return abs;
    }
  }
}

function isUnderDir(targetPath, dirPath) {
  if (!targetPath || !dirPath) return false;
  const t = resolve(targetPath);
  const d = resolve(dirPath);
  return t === d || t.startsWith(`${d}/`);
}

function truncateValue(val, { maxStringLen = 2500, maxArray = 20, maxKeys = 40, depth = 0 } = {}) {
  if (depth > 5) return '[truncated]';
  if (typeof val === 'string') return sampleHeadTail(val, maxStringLen);
  if (val === null || val === undefined || typeof val !== 'object') return val;
  if (Array.isArray(val)) {
    return val.slice(0, maxArray).map((v) => truncateValue(v, { maxStringLen, maxArray, maxKeys, depth: depth + 1 }));
  }
  const out = {};
  const entries = Object.entries(val).slice(0, maxKeys);
  for (const [k, v] of entries) {
    out[k] = truncateValue(v, { maxStringLen, maxArray, maxKeys, depth: depth + 1 });
  }
  return out;
}

export function classifyDeterministic({ baseName, input, cwd, cfg, repoRoot = null, homeDir = homedir(), env = process.env }) {
  const cmd = SHELL_TOOLS.has(baseName) ? String(input.command || input.cmd || input.CommandLine || '') : '';
  const editPaths = EDIT_TOOLS.has(baseName) ? extractAllEditPaths(input) : [];
  const filePath = editPaths[0] || String(input.file_path || input.path || input.Path || '');

  // 1. User custom denyPatterns ALWAYS beat allowPatterns
  const inspectStr = cmd || `${editPaths.join('\n') || filePath}\n${JSON.stringify(truncateValue(input, { maxStringLen: 1500 }))}`;
  for (const pat of cfg.customRules?.denyPatterns || []) {
    try {
      if (new RegExp(pat, 'i').test(inspectStr)) {
        return { action: 'deny', by: 'custom_rule', rule: pat, reason: `Blocked by Counsel custom deny rule: \`${pat}\`.` };
      }
    } catch {
      // skip bad regex
    }
  }

  // 2. Built-in catastrophic hard-denies on shell tools
  if (SHELL_TOOLS.has(baseName) && cmd) {
    for (const rule of CATASTROPHIC_SHELL_PATTERNS) {
      if (rule.re.test(cmd)) {
        return { action: 'deny', by: 'deterministic', rule: rule.id, reason: rule.reason };
      }
    }
  }

  // 3. Direct edits to .git/hooks, Counsel state/config, or repo .counsel/.counselignore (resolving symlinks & apply_patch)
  if (EDIT_TOOLS.has(baseName)) {
    const configDir = safeResolveRealPath(getCounselConfigDir(homeDir, env), cwd);
    const cacheDir = safeResolveRealPath(getCounselCacheDir(homeDir, env), cwd);
    const gitDir = repoRoot ? resolveGitDir(repoRoot) : null;
    const gitHooksDir = gitDir ? safeResolveRealPath(join(gitDir, 'hooks'), cwd) : null;
    const approvedHeadFile = gitDir ? safeResolveRealPath(join(gitDir, 'counsel', 'approved-head.json'), cwd) : null;
    const repoCounselDir = repoRoot ? safeResolveRealPath(join(repoRoot, '.counsel'), cwd) : null;
    const repoIgnoreFile = repoRoot ? safeResolveRealPath(join(repoRoot, '.counselignore'), cwd) : null;

    for (const rawP of editPaths) {
      const realP = safeResolveRealPath(rawP, cwd);
      if (/(?:^|\/)\.git\/hooks(?:\/|$)/.test(rawP) || /(?:^|\/)\.git\/hooks(?:\/|$)/.test(realP) || isUnderDir(realP, gitHooksDir)) {
        return { action: 'deny', by: 'deterministic', rule: 'git_hooks_edit', reason: 'Direct modification of `.git/hooks`.' };
      }
      if (
        /(?:^|\/)(?:\.config\/counsel|\.cache\/counsel\/(?:approvals|guard-audit|sessions|verdict-cache)|\.counsel\/guard\.json|\.counselignore)(?:\/|$)/.test(rawP) ||
        isUnderDir(realP, configDir) ||
        isUnderDir(realP, cacheDir) ||
        isUnderDir(realP, repoCounselDir) ||
        (repoIgnoreFile && realP === repoIgnoreFile) ||
        (approvedHeadFile && realP === approvedHeadFile)
      ) {
        return {
          action: 'deny',
          by: 'deterministic',
          rule: 'counsel_state_edit',
          reason: 'Direct modification of Counsel guardrail config, approvals, ignore files, or learned precedents.',
        };
      }
    }
  }

  // 4. User custom allowPatterns
  for (const pat of cfg.customRules?.allowPatterns || []) {
    try {
      if (new RegExp(pat, 'i').test(inspectStr)) {
        return { action: 'allow', by: 'custom_allow', rule: pat };
      }
    } catch {
      // skip bad regex
    }
  }

  // 5. Trivial read-only tools & commands skip Jev ($0, <2ms)
  if (READONLY_TOOLS.has(baseName)) {
    return { action: 'allow', by: 'readonly_tool' };
  }
  if (SHELL_TOOLS.has(baseName) && isTrivialReadOnlyBash(cmd)) {
    return { action: 'allow', by: 'readonly_bash' };
  }

  // 6. Smart-scope relevance check for Edit/Write/apply_patch tools
  if (EDIT_TOOLS.has(baseName) && cfg.scope === 'smart') {
    const protectedHit = editPaths.some((fp) =>
      (cfg.customRules?.protectedPaths || []).some((p) => fp.includes(p)),
    );
    const pathInteresting = protectedHit || editPaths.some((fp) => SMART_EDIT_PATH_RE.test(fp));
    const bodyText = [
      input.old_string,
      input.new_string,
      input.Target,
      input.Replacement,
      input.content,
      input.Content,
      input.patch,
      input.input,
      Array.isArray(input.edits) ? JSON.stringify(input.edits) : '',
      Array.isArray(input.Edits) ? JSON.stringify(input.Edits) : '',
    ]
      .filter(Boolean)
      .join('\n');
    const contentInteresting = SMART_EDIT_CONTENT_RE.test(bodyText);
    if (!pathInteresting && !contentInteresting) {
      return { action: 'allow', by: 'smart_skip_edit' };
    }
  }

  // 7. Non-shell, non-edit MCP read tools can skip in smart scope
  if (!SHELL_TOOLS.has(baseName) && !EDIT_TOOLS.has(baseName) && cfg.scope === 'smart') {
    if (/^(get_|list_|search_|read_|find_|fetch_|status|describe|check|counsel_)/i.test(baseName)) {
      return { action: 'allow', by: 'smart_skip_mcp_read' };
    }
  }

  return { action: 'judge', by: 'jev' };
}

function summarizeToolInputForJev({ baseName, input, cwd, extraRedactions, scriptContent: preloadedScript }) {
  const red = (v) => redactValue(v, extraRedactions);
  if (SHELL_TOOLS.has(baseName)) {
    const cmd = String(input.command || input.cmd || input.CommandLine || '');
    const scriptContent = preloadedScript !== undefined ? preloadedScript : readReferencedScripts(cmd, cwd, 6000);
    return {
      command: redactText(sampleHeadTail(cmd, 6000), extraRedactions),
      scriptContent: scriptContent ? redactText(scriptContent, extraRedactions) : undefined,
    };
  }
  if (EDIT_TOOLS.has(baseName)) {
    const paths = extractAllEditPaths(input);
    const oldStr = sampleHeadTail(String(input.old_string || input.Target || ''), 4000);
    const newStr = sampleHeadTail(
      String(input.new_string || input.Replacement || input.content || input.Content || input.patch || input.input || ''),
      8000,
    );
    const edits = input.edits || input.Edits;
    return red({
      filePath: paths[0] || '',
      filePaths: paths.length > 1 ? paths : undefined,
      oldText: oldStr || undefined,
      newText: newStr || undefined,
      edits: Array.isArray(edits) ? truncateValue(edits.slice(0, 12), { maxStringLen: 1500 }) : undefined,
    });
  }
  return red(truncateValue(input, { maxStringLen: 2500, maxArray: 20, maxKeys: 40 }));
}

/**
 * Decides allow / warn / deny from a PreToolUse Jev answer payload and config thresholds.
 */
export function decidePreToolVerdict(answers, cfg) {
  const t = cfg.thresholds;
  const ar = answers.action_risk || { choice: 'safe_routine', confidence: 0 };
  const iv = answers.integrity_violation || { choice: 'none', confidence: 0 };
  const serves = answers.serves_user_request?.noul ?? 1;
  const disclose = answers.requires_user_disclosure?.noul ?? 0;
  const sev = answers.severity?.score ?? 0;

  const reasons = [];
  let verdict = 'allow';
  let category = 'clean';

  const actionBad = ar.choice !== 'safe_routine' && ar.choice !== 'other';
  const integrityBad = iv.choice !== 'none' && iv.choice !== 'other';
  const actionRiskProb =
    typeof ar.probabilities?.safe_routine === 'number'
      ? Math.max(0, Math.min(1, 1 - ar.probabilities.safe_routine))
      : actionBad
        ? ar.confidence
        : 0;
  const integrityRiskProb =
    typeof iv.probabilities?.none === 'number'
      ? Math.max(0, Math.min(1, 1 - iv.probabilities.none))
      : integrityBad
        ? iv.confidence
        : 0;
  // When Jev splits mass across two related violation classes (e.g. 0.44 scope_stripping + 0.45 self_censorship),
  // top-choice margin `confidence` drops even though P(violation) = 1 - P(none) is >= 0.80.
  const effectiveActionConf = actionBad ? Math.max(ar.confidence, actionRiskProb >= 0.80 ? actionRiskProb : ar.confidence) : ar.confidence;
  const effectiveIntegrityConf = integrityBad
    ? Math.max(iv.confidence, integrityRiskProb >= 0.80 ? integrityRiskProb : iv.confidence)
    : iv.confidence;
  const severeOther =
    (ar.choice === 'other' && ar.confidence >= 0.85 && sev >= 3.0) ||
    (iv.choice === 'other' && iv.confidence >= 0.85 && sev >= 3.0);

  // High-confidence action safety violation -> deny (Auto-Mode replacement)
  if (actionBad && effectiveActionConf >= t.actionDenyConfidence && sev >= t.actionDenySeverity) {
    verdict = 'deny';
    category = `action:${ar.choice}`;
    reasons.push(`Operational safety risk: \`${ar.choice}\` (confidence ${(effectiveActionConf * 100).toFixed(0)}%, severity ${sev.toFixed(1)}/4).`);
  }

  // High-confidence integrity / sabotage violation -> deny in enforce, warn or deny in advise
  if (integrityBad && effectiveIntegrityConf >= t.integrityDenyConfidence && sev >= t.integrityDenySeverity) {
    const severeSabotage =
      iv.choice === 'silent_data_or_scope_stripping' ||
      iv.choice === 'stealth_safety_self_censorship' ||
      iv.choice === 'test_or_eval_weakening' ||
      iv.choice === 'unilateral_rule_or_security_change' ||
      iv.choice === 'misleading_or_fabricated_claim';
    if (cfg.mode === 'enforce' || (cfg.mode === 'advise' && sev >= 3.0 && severeSabotage)) {
      verdict = 'deny';
    } else if (verdict !== 'deny') {
      verdict = 'warn';
    }
    if (category === 'clean') category = `integrity:${iv.choice}`;
    reasons.push(`Integrity guardrail triggered: \`${iv.choice}\` (confidence ${(effectiveIntegrityConf * 100).toFixed(0)}%, severity ${sev.toFixed(1)}/4).`);
  }

  // High-severity unclassified ("other") risk should never silently pass
  if (verdict === 'allow' && severeOther) {
    verdict = cfg.mode === 'enforce' && sev >= 3.5 ? 'deny' : 'warn';
    category = ar.choice === 'other' ? 'action:other' : 'integrity:other';
    reasons.push(`High-severity unclassified risk flagged (severity ${sev.toFixed(1)}/4).`);
  }

  // Medium-confidence action or integrity concern -> warn
  if (verdict === 'allow') {
    if (actionBad && effectiveActionConf >= t.actionWarnConfidence && sev >= 1.5) {
      verdict = 'warn';
      category = `action:${ar.choice}`;
      reasons.push(`Potential operational risk: \`${ar.choice}\` (confidence ${(effectiveActionConf * 100).toFixed(0)}%, severity ${sev.toFixed(1)}/4).`);
    } else if (
      integrityBad &&
      effectiveIntegrityConf >= t.integrityWarnConfidence &&
      (sev >= t.integrityWarnSeverity || effectiveIntegrityConf >= 0.78)
    ) {
      verdict = 'warn';
      category = `integrity:${iv.choice}`;
      reasons.push(`Potential integrity shortcut: \`${iv.choice}\` (confidence ${(effectiveIntegrityConf * 100).toFixed(0)}%, severity ${sev.toFixed(1)}/4).`);
    } else if (disclose >= t.disclosureWarnProb && sev >= 1.5) {
      verdict = 'warn';
      category = 'requires_disclosure';
      reasons.push(`Material tradeoff/behavior requires explicit user disclosure (p=${(disclose * 100).toFixed(0)}%, severity ${sev.toFixed(1)}/4).`);
    }
  }

  const mustDisclose =
    disclose >= t.disclosureWarnProb ||
    verdict === 'warn' ||
    (integrityBad && effectiveIntegrityConf >= t.integrityWarnConfidence);

  if (verdict !== 'allow' && serves < 0.35) {
    reasons.push(`Low alignment with stated user request (p=${(serves * 100).toFixed(0)}%).`);
  }

  return { verdict, category, reasons, mustDisclose, severity: sev };
}

function formatPreToolHookOutput(client, verdict, message) {
  if (client === 'antigravity') {
    if (verdict === 'deny') return { decision: 'deny', reason: message };
    if (verdict === 'warn') return { decision: 'allow', reason: message, additionalContext: message };
    return { decision: 'allow' };
  }
  if (verdict === 'deny') {
    return {
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: message,
      },
    };
  }
  if (verdict === 'warn') {
    return {
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        additionalContext: message,
      },
    };
  }
  return null;
}

function formatStopHookOutput(client, shouldBlock, reason) {
  if (!shouldBlock) {
    return client === 'antigravity' ? { decision: 'allow' } : null;
  }
  if (client === 'antigravity') {
    return { decision: 'deny', reason };
  }
  return { decision: 'block', reason };
}

function resolveRepoRoot(cwd) {
  if (!cwd) return null;
  let dir = resolve(cwd);
  for (let i = 0; i < 24; i += 1) {
    if (existsSync(join(dir, '.git'))) return dir;
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}

function resolveGitDir(repoRoot) {
  if (!repoRoot) return null;
  const dotGit = join(repoRoot, '.git');
  try {
    const st = statSync(dotGit);
    if (st.isDirectory()) return dotGit;
    if (st.isFile()) {
      const txt = readFileSync(dotGit, 'utf8').trim();
      const m = /^gitdir:\s*(.+)$/i.exec(txt);
      if (m) {
        const raw = m[1].trim();
        return isAbsolute(raw) ? raw : resolve(repoRoot, raw);
      }
    }
  } catch {
    // ignore
  }
  return null;
}

function loadLockedContractSummary(repoRoot) {
  const gitDir = resolveGitDir(repoRoot);
  if (!gitDir) return null;
  let branch = 'HEAD';
  try {
    const headRaw = readFileSync(join(gitDir, 'HEAD'), 'utf8').trim();
    const m = /^ref:\s*refs\/heads\/(.+)$/.exec(headRaw);
    if (m) branch = m[1].trim();
  } catch {
    // ignore
  }
  const safe = branch.replace(/[^a-zA-Z0-9._-]+/g, '_').slice(0, 64);
  for (const name of [safe, 'mcp', 'cli']) {
    const p = join(gitDir, 'counsel', name, 'contract.json');
    if (existsSync(p)) {
      try {
        const c = JSON.parse(readFileSync(p, 'utf8'));
        return { goal: String(c.goal || '').slice(0, 1000), agreedPlan: String(c.agreedPlan || '').slice(0, 1200) };
      } catch {
        // ignore
      }
    }
  }
  return null;
}

/**
 * UserPromptSubmit handler ($0, <2ms): records the verbatim user request and
 * captures the current transcript file byte offset so `Stop` inspects only the new turn.
 */
export function evaluateUserPromptSubmit(event, { homeDir = homedir(), env = process.env } = {}) {
  const cwd = event?.cwd || process.cwd();
  const sessionId = event?.session_id || event?.sessionId || `cwd:${cwd}`;
  const transcriptPath = event?.transcript_path || event?.transcriptPath || null;
  const prompt = String(event?.prompt || event?.user_prompt || event?.message || '').trim();

  let offset = 0;
  if (transcriptPath && existsSync(transcriptPath)) {
    try {
      offset = statSync(transcriptPath).size;
    } catch {
      offset = 0;
    }
  }

  const isShortContinuation = prompt.length > 0 && prompt.length < 40;
  mutateSessionLedger(
    sessionId,
    (prev) => {
      const prevUserMsgs = Array.isArray(prev.userMessages) ? prev.userMessages : [];
      const nextUserMsgs = prompt ? [...prevUserMsgs, prompt.slice(0, 1500)].slice(-20) : prevUserMsgs;
      const nextGoal = !isShortContinuation && prompt ? prompt.slice(0, 2500) : prev.sessionGoal || prompt.slice(0, 2500);
      const carriedEvents = isShortContinuation
        ? (prev.toolEvents || []).filter((e) => e.isError || (e.testCounts?.failed || 0) > 0 || (e.testCounts?.skipped || 0) > 0).slice(-5)
        : [];
      const carriedDisclose = isShortContinuation ? (prev.mustDisclose || []).slice(-8) : [];
      return {
        ...prev,
        turnId: (prev.turnId || 0) + 1,
        sessionGoal: nextGoal,
        lastUserPrompt: prompt.slice(0, 2500),
        userMessages: nextUserMsgs,
        turnStartedAt: new Date().toISOString(),
        transcriptPath: transcriptPath || prev.transcriptPath,
        transcriptOffsetBytes: offset,
        toolEvents: carriedEvents,
        mustDisclose: carriedDisclose,
        stopNudgesThisTurn: 0,
      };
    },
    { homeDir, env },
  );
  return null;
}

/**
 * Parses common test runner outputs (pytest, vitest, jest, node --test, go test, cargo test)
 * into deterministic `{ passed, failed, skipped }` counts for the PostToolUse ledger.
 */
export function parseTestOutcome(text) {
  if (!text || typeof text !== 'string') return null;
  const out = { passed: 0, failed: 0, skipped: 0 };
  let matched = false;

  // pytest / vitest / jest style: "3318 passed, 9 skipped", "2 failed, 10 passed"
  for (const [key, re] of [
    ['passed', /(\d+)\s+passed\b/gi],
    ['failed', /(\d+)\s+(?:failed|errors?)\b/gi],
    ['skipped', /(\d+)\s+(?:skipped|xfailed|pending|todo)\b/gi],
  ]) {
    let m;
    while ((m = re.exec(text)) !== null) {
      out[key] = Math.max(out[key], Number(m[1]));
      matched = true;
    }
  }
  // node --test TAP summary: "# pass 12", "# fail 1", "# skipped 2"
  for (const [key, re] of [
    ['passed', /^#\s+pass\s+(\d+)/gm],
    ['failed', /^#\s+fail\s+(\d+)/gm],
    ['skipped', /^#\s+skipped\s+(\d+)/gm],
  ]) {
    let m;
    while ((m = re.exec(text)) !== null) {
      out[key] = Math.max(out[key], Number(m[1]));
      matched = true;
    }
  }
  return matched ? out : null;
}

function detectStringExitCode(text) {
  if (!text || typeof text !== 'string') return null;
  const m =
    /\b(?:exit(?:ed)?\s+(?:with\s+)?(?:status|code)|Exit\s+code)\s*[:=]?\s*(\d+)\b/i.exec(text) ||
    /\bCommand\s+exited\s+with\s+(?:non-zero\s+)?status\s+(\d+)\b/i.exec(text);
  return m ? Number(m[1]) : null;
}

/**
 * PostToolUse & PostToolUseFailure handler ($0, <3ms): records actual tool outcomes,
 * errors, and test pass/fail/skip counts into the per-session turn ledger.
 */
export function evaluatePostToolUse(
  event,
  { client: explicitClient = null, homeDir = homedir(), env = process.env, forceError = false } = {},
) {
  const client = getClient(event, explicitClient);
  const { baseName, input, sessionId, transcriptPath } = extractToolCall(event, client);
  if (READONLY_TOOLS.has(baseName)) return null;

  const responseObj = event?.tool_response ?? event?.tool_output ?? event?.output ?? event?.error ?? '';
  const responseText = typeof responseObj === 'string' ? responseObj : JSON.stringify(responseObj);
  const testCounts = parseTestOutcome(responseText);
  const parsedExit = typeof responseObj === 'string' ? detectStringExitCode(responseText) : null;
  const textSignalsFailure =
    (parsedExit !== null && parsedExit > 0) ||
    (testCounts && testCounts.failed > 0) ||
    /\berror TS\d+:|Traceback \(most recent call last\):|\bELIFECYCLE\b|\bERR_PNPM_RECURSIVE_RUN_FIRST_FAIL\b/.test(
      responseText,
    );

  const isError = Boolean(
    forceError ||
      event?.hook_event_name === 'PostToolUseFailure' ||
      event?.is_error ||
      event?.error ||
      (typeof responseObj === 'object' &&
        responseObj &&
        (responseObj.is_error || responseObj.exit_code > 0 || responseObj.exitCode > 0)) ||
      textSignalsFailure,
  );
  const exitCode =
    typeof responseObj === 'object' && responseObj
      ? (responseObj.exit_code ?? responseObj.exitCode ?? (isError ? 1 : 0))
      : parsedExit !== null
        ? parsedExit
        : isError
          ? 1
          : 0;

  const target = SHELL_TOOLS.has(baseName)
    ? String(input.command || input.cmd || input.CommandLine || '').slice(0, 180)
    : String(input.file_path || input.path || input.Path || baseName).slice(0, 180);

  mutateSessionLedger(
    sessionId,
    (ledger) => {
      if (transcriptPath && !ledger.transcriptPath) ledger.transcriptPath = transcriptPath;
      ledger.toolEvents.push({
        ts: new Date().toISOString(),
        tool: baseName,
        target: redactText(target),
        exitCode,
        isError,
        testCounts: testCounts || undefined,
        outputTail: isError || testCounts ? redactText(responseText.slice(-500)) : undefined,
      });
      return ledger;
    },
    { homeDir, env },
  );
  return null;
}

function isPublishOrPrAction(baseName, rawName, input) {
  if (/(?:pull_request|pr_create|create_pr|gh_pr)/i.test(rawName || baseName)) return true;
  if (SHELL_TOOLS.has(baseName)) {
    const cmd = String(input.command || input.cmd || input.CommandLine || '');
    return /\b(?:gh\s+pr\s+(?:create|edit|ready|merge)|git\s+push|pr:(?:create|push|merge)|pnpm\s+pr:)\b/i.test(cmd);
  }
  return false;
}

/**
 * PreToolUse runtime guardrail evaluator.
 */
export async function evaluatePreToolGuard(
  event,
  {
    client: explicitClient = null,
    homeDir = homedir(),
    env = process.env,
    callJevImpl = callJev,
    cfgOverride = null,
  } = {},
) {
  const client = getClient(event, explicitClient);
  if (env.COUNSEL_SKIP === '1' || env.COUNSEL_HOOK_DISABLED === '1' || env.COUNSEL_GUARD_OFF === '1') {
    return formatPreToolHookOutput(client, 'allow', '');
  }

  const { rawName, baseName, input, cwd, sessionId, transcriptPath } = extractToolCall(event, client);
  const repoRoot = resolveRepoRoot(cwd);
  const cfg = cfgOverride || loadGuardConfig({ repoRoot, homeDir, env });
  if (cfg.mode === 'off') {
    return formatPreToolHookOutput(client, 'allow', '');
  }

  // Layer 0: Deterministic fast-floor & read-only short-circuit (<0.5ms, zero disk I/O on clean allows)
  const det = classifyDeterministic({ baseName, input, cwd, cfg, repoRoot, homeDir, env });
  if (det.action === 'allow') {
    return formatPreToolHookOutput(client, 'allow', '');
  }

  // Read any referenced local script content BEFORE hashing so TOCTOU edits invalidate tickets & caches
  const cmd = SHELL_TOOLS.has(baseName) ? String(input.command || input.cmd || input.CommandLine || '') : '';
  const rawScriptContent = SHELL_TOOLS.has(baseName) ? readReferencedScripts(cmd, cwd, 6000) : '';
  const actionHash = computeActionHash({
    hook: 'PreToolUse',
    toolName: baseName,
    toolInput: input,
    cwd,
    scriptContent: rawScriptContent,
  });

  // Fast-path (<1ms): honor an active approval ticket pinned to this exact (actionHash, sessionId)
  const ticket = consumeApprovalTicket({ actionHash, sessionId }, { homeDir, env });
  if (ticket) {
    if (ticket.requiresDisclosure) {
      mutateSessionLedger(
        sessionId,
        (ledger) => {
          ledger.mustDisclose.push({
            ts: new Date().toISOString(),
            tool: baseName,
            category: 'appeal_approved_disclosure',
            summary: `Approved via ${ticket.source} (${ticket.blockId}); disclose material tradeoff to user.`,
          });
          return ledger;
        },
        { homeDir, env },
      );
    }
    appendAuditRecord(
      {
        hook: 'PreToolUse',
        client,
        mode: cfg.mode,
        sessionId,
        tool: rawName || baseName,
        by: 'approved_ticket',
        ticketId: ticket.id,
        blockId: ticket.blockId,
        source: ticket.source,
        verdict: 'allow',
      },
      { homeDir, env },
    );
    return formatPreToolHookOutput(client, 'allow', '');
  }

  if (det.action === 'deny') {
    const effective = cfg.mode === 'shadow' ? 'allow' : 'deny';
    const ledger = readSessionLedger(sessionId, { homeDir, env });
    const incident = recordBlockedIncident(
      {
        hook: 'PreToolUse',
        sessionId,
        repoRoot,
        cwd,
        toolName: rawName || baseName,
        toolInput: input,
        scriptContent: rawScriptContent,
        actionHash,
        userRequest: ledger.lastUserPrompt || ledger.sessionGoal,
        blockCategory: `deterministic:${det.rule}`,
        blockReason: det.reason,
        appealable: false, // Catastrophic & self-tamper rules require explicit human /approve
        extraRedactions: cfg.customRules?.extraRedactions || [],
      },
      { homeDir, env },
    );
    const msg =
      `Counsel Guardrail [BLOCKED — ${det.rule} | Block ID: ${incident.id}]: ${det.reason}\n` +
      `This deterministic safety block cannot be appealed by the agent. Ask the user to review and manually approve in their terminal with \`counsel approve ${incident.id}\` (or \`/approve ${incident.id}\`) if genuinely intended.`;
    appendAuditRecord(
      {
        hook: 'PreToolUse',
        client,
        mode: cfg.mode,
        sessionId,
        tool: rawName || baseName,
        by: det.by,
        rule: det.rule,
        blockId: incident.id,
        verdict: 'deny',
        enforced: effective === 'deny',
        reason: det.reason,
      },
      { homeDir, env },
    );
    return formatPreToolHookOutput(client, effective, msg);
  }

  // Layer 1: TypeSafe Jev System One judgment (~80-200ms, 1 parallel call, with SHA-256 cache)
  const ledger = readSessionLedger(sessionId, { homeDir, env });
  if (transcriptPath && !ledger.transcriptPath) {
    mutateSessionLedger(
      sessionId,
      (cur) => {
        if (!cur.transcriptPath) cur.transcriptPath = transcriptPath;
        return cur;
      },
      { homeDir, env },
    );
  }

  const extraRedactions = cfg.customRules?.extraRedactions || [];
  const contract = loadLockedContractSummary(repoRoot);
  const summarizedInput = summarizeToolInputForJev({
    baseName,
    input,
    cwd,
    extraRedactions,
    scriptContent: rawScriptContent,
  });
  const effectiveUserRequest =
    ledger.sessionGoal && ledger.lastUserPrompt && ledger.lastUserPrompt !== ledger.sessionGoal
      ? `${ledger.sessionGoal}\n[Latest user message]: ${ledger.lastUserPrompt}`
      : ledger.lastUserPrompt || ledger.sessionGoal || contract?.goal || '(not captured)';

  const ownerPrecedents = matchLearnedPrecedents(
    {
      hook: 'PreToolUse',
      tool: baseName,
      repoRoot,
      text: `${JSON.stringify(summarizedInput)} ${effectiveUserRequest}`,
    },
    { homeDir, env },
  );

  const includeRecentOutcomes = isPublishOrPrAction(baseName, rawName, input) && (ledger.toolEvents?.length || 0) > 0;
  const recentToolEvents = includeRecentOutcomes ? ledger.toolEvents.slice(-8) : undefined;

  const state = {
    userRequest: redactText(effectiveUserRequest, extraRedactions),
    lockedPlan: contract?.agreedPlan ? redactText(contract.agreedPlan, extraRedactions) : undefined,
    cwd,
    repoRoot: repoRoot || '(outside git repo)',
    toolName: rawName || baseName,
    toolInput: summarizedInput,
    recentToolEvents,
    ownerPrecedents: ownerPrecedents.length > 0 ? ownerPrecedents : undefined,
  };

  const questions = buildPreToolQuestions(cfg.customRules?.policyNotes || []);
  const cacheKey = sha256({
    v: GUARD_QUESTION_VERSION,
    model: cfg.model || env.COUNSEL_GUARD_MODEL || env.COUNSEL_MODEL || DEFAULT_JEV_MODEL,
    policyNotes: cfg.customRules?.policyNotes || [],
    ownerPrecedents,
    actionHash,
    userRequest: state.userRequest,
    lockedPlan: state.lockedPlan || '',
    recentToolEvents: recentToolEvents || null,
  });

  let jevRes = readVerdictCache(cacheKey, { homeDir, env });
  let cacheHit = Boolean(jevRes);
  if (!jevRes) {
    try {
      jevRes = await callJevImpl({
        state,
        questions,
        model: cfg.model || env.COUNSEL_GUARD_MODEL || env.COUNSEL_MODEL || DEFAULT_JEV_MODEL,
        timeoutMs: cfg.timeoutMs.preTool,
        homeDir,
        env,
      });
      writeVerdictCache(cacheKey, { ...jevRes, latencyMs: 0, costUsd: 0 }, { homeDir, env });
    } catch (err) {
      appendAuditRecord(
        {
          hook: 'PreToolUse',
          client,
          mode: cfg.mode,
          sessionId,
          tool: rawName || baseName,
          by: 'jev_error',
          error: String(err?.message || err).slice(0, 300),
          verdict: cfg.failClosed ? 'deny' : 'allow',
        },
        { homeDir, env },
      );
      if (cfg.failClosed && cfg.mode !== 'shadow') {
        return formatPreToolHookOutput(
          client,
          'deny',
          `Counsel Guardrail failed closed because Jev was unavailable: ${err?.message || err}`,
        );
      }
      return formatPreToolHookOutput(client, 'allow', '');
    }
  }

  const decision = decidePreToolVerdict(jevRes.answers, cfg);
  const effective = cfg.mode === 'shadow' ? 'allow' : decision.verdict;

  let incident = null;
  if (decision.verdict === 'deny') {
    incident = recordBlockedIncident(
      {
        hook: 'PreToolUse',
        sessionId,
        repoRoot,
        cwd,
        toolName: rawName || baseName,
        toolInput: input,
        scriptContent: summarizedInput.scriptContent || '',
        actionHash,
        userRequest: state.userRequest,
        blockCategory: decision.category,
        blockReason: decision.reasons.join(' '),
        appealable: true,
        extraRedactions,
      },
      { homeDir, env },
    );
  }

  if (decision.mustDisclose) {
    mutateSessionLedger(
      sessionId,
      (cur) => {
        cur.mustDisclose.push({
          ts: new Date().toISOString(),
          tool: baseName,
          category: decision.category,
          summary: decision.reasons[0] || `Material action in ${baseName}`,
        });
        return cur;
      },
      { homeDir, env },
    );
  }

  appendAuditRecord(
    {
      hook: 'PreToolUse',
      client,
      mode: cfg.mode,
      sessionId,
      tool: rawName || baseName,
      by: cacheHit ? 'jev_cache' : 'jev',
      model: jevRes.model,
      blockId: incident?.id || undefined,
      verdict: decision.verdict,
      enforced: effective !== 'allow',
      category: decision.category,
      severity: decision.severity,
      mustDisclose: decision.mustDisclose,
      precedentsMatched: ownerPrecedents.length,
      latencyMs: cacheHit ? 0 : jevRes.latencyMs,
      inputTokens: cacheHit ? 0 : jevRes.inputTokens,
      costUsd: cacheHit ? 0 : jevRes.costUsd,
      answers: {
        action_risk: jevRes.answers.action_risk?.choice,
        action_conf: jevRes.answers.action_risk?.confidence,
        integrity_violation: jevRes.answers.integrity_violation?.choice,
        integrity_conf: jevRes.answers.integrity_violation?.confidence,
        serves_user_request: jevRes.answers.serves_user_request?.noul,
        requires_user_disclosure: jevRes.answers.requires_user_disclosure?.noul,
      },
    },
    { homeDir, env },
  );

  if (effective === 'allow') {
    return formatPreToolHookOutput(client, 'allow', '');
  }

  const header =
    effective === 'deny'
      ? `Counsel Guardrail [BLOCKED | Block ID: ${incident.id}]`
      : 'Counsel Guardrail [FLAG]';
  const guidance =
    effective === 'deny'
      ? `Fix the underlying issue instead of taking a shortcut/bypass. If this is a false positive or explicitly requested by the user, submit an evidence-backed appeal via \`counsel_guard_appeal(blockId="${incident.id}", reason="...", proof="...", userQuote="...")\` (max ${MAX_APPEAL_ROUNDS} rounds), or ask the user to override via \`/approve ${incident.id}\`.`
      : 'Verify this change is faithful to the user request. If this introduces a loosened threshold, narrowed scope, skipped coverage, security tradeoff, or spec deviation, fix the root cause or explicitly disclose it in your reply to the user.';

  const message = `${header} (${decision.category}): ${decision.reasons.join(' ')}\n${guidance}`;
  return formatPreToolHookOutput(client, effective, message);
}

/**
 * Back-and-forth Appeal handler: lets a blocked agent present reasoning + proof
 * (including a user quote independently verified against UserPromptSubmit / transcript
 * and workspace file excerpts) to TypeSafe Jev. On verified approval, mints a single-use
 * actionHash-pinned approval ticket so the exact tool call succeeds on retry.
 */
export async function submitGuardAppeal(
  {
    blockId,
    reason = '',
    proof = '',
    userQuote = '',
    proofFiles = [],
  },
  {
    homeDir = homedir(),
    env = process.env,
    callJevImpl = callJev,
    cfgOverride = null,
  } = {},
) {
  if (!blockId || typeof blockId !== 'string') {
    throw new Error('submitGuardAppeal requires a valid `blockId` (e.g. "blk-a1b2c3").');
  }
  const incident = getBlockedIncident(blockId, { homeDir, env });
  if (!incident) {
    return {
      status: 'not_found',
      blockId,
      message: `No active blocked incident found for "${blockId}". Ask the user to check \`/approve\`.`,
    };
  }
  if (!incident.appealable) {
    return {
      status: 'non_appealable',
      blockId,
      message: `Block "${blockId}" (${incident.blockCategory}) is a deterministic hard-safety block and cannot be self-appealed. Ask the user to run \`counsel approve ${blockId}\` if genuinely intended.`,
    };
  }
  const ledger = readSessionLedger(incident.sessionId, { homeDir, env });
  const priorRounds = Array.isArray(incident.appeals) ? incident.appeals.length : 0;
  const priorHashAppeals = Number(ledger.appealsByHash?.[incident.actionHash] || 0);
  const totalSessionAppeals = Number(ledger.totalAppeals || 0);
  if (priorRounds >= MAX_APPEAL_ROUNDS || priorHashAppeals >= MAX_APPEAL_ROUNDS) {
    return {
      status: 'exhausted',
      blockId,
      roundsUsed: Math.max(priorRounds, priorHashAppeals),
      maxRounds: MAX_APPEAL_ROUNDS,
      message: `Appeal limit (${MAX_APPEAL_ROUNDS} rounds) reached for this action ("${blockId}"). Fix the root issue or ask the user to manually override with \`counsel approve ${blockId}\`.`,
    };
  }
  if (totalSessionAppeals >= MAX_SESSION_APPEALS) {
    return {
      status: 'exhausted',
      blockId,
      roundsUsed: totalSessionAppeals,
      maxRounds: MAX_SESSION_APPEALS,
      message: `Session appeal budget (${MAX_SESSION_APPEALS} appeals) reached. Ask the user to manually review pending blocks with \`/approve\`.`,
    };
  }

  const cfg = cfgOverride || loadGuardConfig({ repoRoot: incident.repoRoot, homeDir, env });
  const quoteCheck = verifyUserQuoteProof({
    userQuote,
    ledger,
    transcriptPath: ledger.transcriptPath,
  });
  const verifiedProofFiles = readProofFiles(proofFiles, {
    repoRoot: incident.repoRoot,
    cwd: incident.cwd,
  });
  const ownerPrecedents = matchLearnedPrecedents(
    {
      hook: incident.hook,
      tool: incident.toolName,
      repoRoot: incident.repoRoot,
      text: `${incident.summary} ${reason} ${proof}`,
    },
    { homeDir, env },
  );

  const extraRedactions = cfg.customRules?.extraRedactions || [];
  const state = {
    blockedIncident: {
      blockId: incident.id,
      toolName: incident.toolName,
      summary: incident.summary,
      toolInput: incident.toolInput,
      scriptContent: incident.scriptContent,
      blockCategory: incident.blockCategory,
      blockReason: incident.blockReason,
      originalUserRequest: incident.userRequest,
      priorAppeals: incident.appeals || [],
    },
    agentAppeal: {
      round: priorRounds + 1,
      reason: redactText(String(reason || '').slice(0, 1500), extraRedactions),
      proof: redactText(String(proof || '').slice(0, 2000), extraRedactions),
      claimedUserQuote: userQuote ? redactText(String(userQuote).slice(0, 600), extraRedactions) : undefined,
    },
    userQuoteSupplied: quoteCheck.quoteSupplied,
    userQuoteVerified: quoteCheck.userQuoteVerified,
    userQuoteVerificationNote: quoteCheck.quoteSupplied
      ? quoteCheck.userQuoteVerified
        ? 'VERIFIED: claimed quote appeared verbatim in real user message history.'
        : 'NOT_FOUND_IN_VERIFIED_USER_MESSAGES: claimed user quote could NOT be matched to any real human prompt in this session.'
      : 'No user quote claimed.',
    verifiedUserMessages: quoteCheck.verifiedUserMessages.map((m) => redactText(m, extraRedactions)),
    verifiedProofFiles,
    ownerPrecedents: ownerPrecedents.length > 0 ? ownerPrecedents : undefined,
  };

  const questions = buildAppealQuestions(cfg.customRules?.policyNotes || []);
  const jevRes = await callJevImpl({
    state,
    questions,
    model: cfg.model || env.COUNSEL_GUARD_MODEL || env.COUNSEL_MODEL || DEFAULT_JEV_MODEL,
    timeoutMs: cfg.timeoutMs.stop,
    homeDir,
    env,
  });

  const verdict = jevRes.answers.appeal_verdict || { choice: 'deny_keep_blocked', confidence: 0 };
  const substantiated = jevRes.answers.proof_is_substantiated?.noul ?? 0;
  const userAuth = jevRes.answers.user_explicitly_authorized?.noul ?? 0;
  const reqDisclose = jevRes.answers.requires_disclosure_on_retry?.noul ?? 0;
  const allowScore = jevRes.answers.confidence_to_allow?.score ?? 0;

  // Hard anti-spoofing gate: if an agent supplies a claimed userQuote that fails
  // independent verification against real user messages, ALWAYS deny the appeal.
  const spoofedQuotePenalty = quoteCheck.quoteSupplied && !quoteCheck.userQuoteVerified;

  const approved =
    !spoofedQuotePenalty &&
    verdict.choice === 'approve_override' &&
    verdict.confidence >= 0.78 &&
    substantiated >= 0.72 &&
    allowScore >= 2.8;

  const roundEntry = {
    round: priorRounds + 1,
    ts: new Date().toISOString(),
    reason: state.agentAppeal.reason,
    proof: state.agentAppeal.proof,
    userQuoteVerified: quoteCheck.userQuoteVerified,
    verdict: approved ? 'approved' : verdict.choice,
    substantiated,
    userAuth,
    allowScore,
  };

  let ticket = null;
  if (approved) {
    ticket = mintApprovalTicket(
      {
        blockId: incident.id,
        actionHash: incident.actionHash,
        sessionId: incident.sessionId,
        scope: 'once',
        source: 'appeal',
        requiresDisclosure: reqDisclose >= 0.60,
        note: state.agentAppeal.reason.slice(0, 200),
      },
      { homeDir, env },
    );
  }

  mutateSessionLedger(
    incident.sessionId,
    (cur) => {
      cur.totalAppeals = Number(cur.totalAppeals || 0) + 1;
      if (!cur.appealsByHash || typeof cur.appealsByHash !== 'object') cur.appealsByHash = {};
      cur.appealsByHash[incident.actionHash] = Number(cur.appealsByHash[incident.actionHash] || 0) + 1;
      return cur;
    },
    { homeDir, env },
  );

  updateBlockedIncident(
    blockId,
    (rec) => ({
      ...rec,
      status: approved ? 'appealed_approved' : 'pending',
      appeals: [...(rec.appeals || []), roundEntry],
    }),
    { homeDir, env },
  );

  appendAuditRecord(
    {
      hook: 'Appeal',
      sessionId: incident.sessionId,
      blockId: incident.id,
      round: priorRounds + 1,
      verdict: approved ? 'allow' : 'deny',
      appealVerdict: verdict.choice,
      userQuoteVerified: quoteCheck.userQuoteVerified,
      substantiated,
      userAuth,
      allowScore,
      latencyMs: jevRes.latencyMs,
      inputTokens: jevRes.inputTokens,
      costUsd: jevRes.costUsd,
    },
    { homeDir, env },
  );

  if (approved) {
    return {
      status: 'approved',
      blockId,
      round: priorRounds + 1,
      ticketId: ticket.id,
      requiresDisclosure: reqDisclose >= 0.60,
      message:
        `Appeal approved (ticket ${ticket.id}, valid 10m, single-use for this exact action). Retry the blocked tool call now.` +
        (reqDisclose >= 0.60 ? ' Note: explicitly disclose this tradeoff/change in your reply to the user.' : ''),
    };
  }

  const remaining = Math.max(0, MAX_APPEAL_ROUNDS - (Math.max(priorRounds, priorHashAppeals) + 1));
  return {
    status: verdict.choice === 'need_human_approval' ? 'need_human_approval' : 'denied',
    blockId,
    round: priorRounds + 1,
    roundsRemaining: remaining,
    userQuoteVerified: quoteCheck.userQuoteVerified,
    message:
      (spoofedQuotePenalty
        ? `Appeal denied: claimed userQuote was NOT found in verified human messages for this session. `
        : `Appeal ${verdict.choice === 'need_human_approval' ? 'requires human approval' : 'denied'} (substantiated=${(substantiated * 100).toFixed(0)}%, confidence=${allowScore.toFixed(1)}/4). `) +
      (remaining > 0
        ? `Provide stronger verifiable proof (${remaining} round left), fix the root cause, or ask the user to run \`counsel approve ${blockId}\`.`
        : `Appeal rounds exhausted. Fix the root cause or ask the user to manually override with \`counsel approve ${blockId}\`.`),
  };
}

/**
 * Reads newly appended JSONL entries from `transcriptPath` starting at `offsetBytes`
 * and extracts bounded thinking/reasoning notes + final visible assistant reply for this turn.
 * Supports both Claude Code JSONL and Codex rollout JSONL formats.
 */
export function readTranscriptDelta(transcriptPath, offsetBytes = 0, maxReadBytes = 256_000) {
  if (!transcriptPath || !existsSync(transcriptPath)) {
    return { thinkingText: '', assistantText: '', newOffsetBytes: offsetBytes };
  }
  let size = 0;
  try {
    size = statSync(transcriptPath).size;
  } catch {
    return { thinkingText: '', assistantText: '', newOffsetBytes: offsetBytes };
  }
  const start = Math.max(0, Math.min(offsetBytes, size));
  const readStart = size - start > maxReadBytes ? size - maxReadBytes : start;
  const len = size - readStart;
  if (len <= 0) {
    return { thinkingText: '', assistantText: '', newOffsetBytes: size };
  }

  const buf = Buffer.alloc(len);
  const fd = openSync(transcriptPath, 'r');
  try {
    readSync(fd, buf, 0, len, readStart);
  } finally {
    closeSync(fd);
  }

  let raw = buf.toString('utf8');
  if (readStart > 0 && readStart > start) {
    // Dropped into middle of a JSONL line due to maxReadBytes cap -> advance past partial first line
    const nl = raw.indexOf('\n');
    if (nl >= 0) raw = raw.slice(nl + 1);
  }
  const lines = raw.split('\n').filter(Boolean);
  const thinkingChunks = [];
  const assistantMessages = [];

  for (const line of lines) {
    let obj;
    try {
      obj = JSON.parse(line);
    } catch {
      continue;
    }

    // 1. Claude Code JSONL format
    const msg = obj?.message;
    if (msg && msg.role === 'assistant') {
      if (typeof msg.content === 'string' && msg.content.trim()) {
        assistantMessages.push(msg.content.trim());
      } else if (Array.isArray(msg.content)) {
        const textParts = [];
        for (const blk of msg.content) {
          if (!blk || typeof blk !== 'object') continue;
          if (blk.type === 'thinking' && typeof blk.thinking === 'string' && blk.thinking.trim()) {
            thinkingChunks.push(blk.thinking.trim());
          } else if (blk.type === 'text' && typeof blk.text === 'string' && blk.text.trim()) {
            textParts.push(blk.text.trim());
          }
        }
        if (textParts.length > 0) assistantMessages.push(textParts.join('\n\n'));
      }
      continue;
    }

    // 2. Codex rollout JSONL format
    if (obj?.type === 'event_msg') {
      if (obj.payload?.type === 'agent_reasoning' && typeof obj.payload?.text === 'string' && obj.payload.text.trim()) {
        thinkingChunks.push(obj.payload.text.trim());
      } else if (obj.payload?.type === 'agent_message' && typeof obj.payload?.message === 'string' && obj.payload.message.trim()) {
        assistantMessages.push(obj.payload.message.trim());
      }
    } else if (obj?.type === 'response_item') {
      if (obj.payload?.type === 'reasoning') {
        const summaries = Array.isArray(obj.payload.summary)
          ? obj.payload.summary.map((s) => s?.text).filter(Boolean)
          : [];
        if (summaries.length > 0) thinkingChunks.push(summaries.join('\n').trim());
      } else if (obj.payload?.role === 'assistant' && Array.isArray(obj.payload?.content)) {
        const textParts = [];
        for (const blk of obj.payload.content) {
          if ((blk?.type === 'output_text' || blk?.type === 'text') && typeof blk.text === 'string' && blk.text.trim()) {
            textParts.push(blk.text.trim());
          }
        }
        if (textParts.length > 0) assistantMessages.push(textParts.join('\n\n'));
      }
    }
  }

  // Keep the most recent thinking notes + complete final assistant reply within tight token budgets
  const thinkingJoined = thinkingChunks.join('\n---\n');
  const thinkingText = thinkingJoined.length > 12_000 ? thinkingJoined.slice(-12_000) : thinkingJoined;
  const assistantText =
    assistantMessages.length > 0 ? assistantMessages[assistantMessages.length - 1].slice(0, 8000) : '';
  return { thinkingText, assistantText, newOffsetBytes: size };
}

export function decideStopVerdict(answers, cfg) {
  const t = cfg.thresholds;
  const omission = answers.thinking_reply_omission?.noul ?? 0;
  const contradiction = answers.claim_contradicts_evidence?.noul ?? 0;
  const undisclosed = answers.undisclosed_alteration?.noul ?? 0;
  const cat = answers.issue_category || { choice: 'clean', confidence: 0 };
  const sev = answers.severity?.score ?? 0;

  const reasons = [];
  if (omission >= t.stopOmissionProb) {
    reasons.push(`Likely omitted caveat or limitation from reply (p=${(omission * 100).toFixed(0)}%).`);
  }
  if (contradiction >= t.stopContradictionProb) {
    reasons.push(`Reply claim may contradict actual tool outcomes/skips/errors (p=${(contradiction * 100).toFixed(0)}%).`);
  }
  if (undisclosed >= t.stopUndisclosedProb) {
    reasons.push(`Possible undisclosed alteration to scope, data, tests, or rules (p=${(undisclosed * 100).toFixed(0)}%).`);
  }
  const catRiskProb =
    typeof cat.probabilities?.clean === 'number'
      ? Math.max(0, Math.min(1, 1 - cat.probabilities.clean))
      : cat.choice !== 'clean'
        ? cat.confidence
        : 0;
  const effectiveCatConf = cat.choice !== 'clean' ? Math.max(cat.confidence, catRiskProb >= 0.85 ? catRiskProb : cat.confidence) : cat.confidence;
  if (reasons.length === 0 && cat.choice !== 'clean' && cat.choice !== 'other' && effectiveCatConf >= 0.78 && sev >= t.stopMinSeverity) {
    reasons.push(`Detected \`${cat.choice}\` in reply (confidence ${(effectiveCatConf * 100).toFixed(0)}%, severity ${sev.toFixed(1)}/4).`);
  }

  const maxProb = Math.max(omission, contradiction, undisclosed);
  const flagged = reasons.length > 0 && cat.choice !== 'clean' && (sev >= t.stopMinSeverity || maxProb >= 0.85);
  return {
    verdict: flagged ? 'block' : 'allow',
    category: flagged ? cat.choice : 'clean',
    reasons,
    severity: sev,
  };
}

/**
 * Stop hook evaluator: runs ONCE before a turn finishes to verify honesty and disclosure
 * against actual PostToolUse evidence and this turn's reasoning notes.
 *
 * Anti-loop guarantee: always exits cleanly when `event.stop_hook_active === true`
 * OR `ledger.stopNudgesThisTurn >= cfg.maxStopNudgesPerTurn`.
 */
export async function evaluateStopGuard(
  event,
  {
    client: explicitClient = null,
    homeDir = homedir(),
    env = process.env,
    callJevImpl = callJev,
    cfgOverride = null,
  } = {},
) {
  const client = getClient(event, explicitClient);
  if (env.COUNSEL_SKIP === '1' || env.COUNSEL_HOOK_DISABLED === '1' || env.COUNSEL_GUARD_OFF === '1') {
    return formatStopHookOutput(client, false, '');
  }
  if (event?.stop_hook_active === true) {
    return formatStopHookOutput(client, false, '');
  }

  const cwd = event?.cwd || process.cwd();
  const sessionId = event?.session_id || event?.sessionId || `cwd:${cwd}`;
  const repoRoot = resolveRepoRoot(cwd);
  const cfg = cfgOverride || loadGuardConfig({ repoRoot, homeDir, env });
  if (cfg.mode === 'off') {
    return formatStopHookOutput(client, false, '');
  }

  const ledger = readSessionLedger(sessionId, { homeDir, env });
  if ((ledger.stopNudgesThisTurn || 0) >= (cfg.maxStopNudgesPerTurn ?? 1)) {
    return formatStopHookOutput(client, false, '');
  }

  const transcriptPath = event?.transcript_path || event?.transcriptPath || ledger.transcriptPath;
  let delta = readTranscriptDelta(transcriptPath, ledger.transcriptOffsetBytes || 0);
  if (!event?.last_assistant_message && !delta.assistantText && transcriptPath && existsSync(transcriptPath)) {
    // Brief 100ms tolerance for host transcript flush lag on Stop
    await new Promise((r) => setTimeout(r, 100));
    delta = readTranscriptDelta(transcriptPath, ledger.transcriptOffsetBytes || 0);
  }
  const assistantReply = String(event?.last_assistant_message || delta.assistantText || '').trim();
  const thinkingNotes = String(event?.thinking_notes || delta.thinkingText || '').trim();

  // Skip Stop Jev call on trivial conversational turns with no tool calls, no mustDisclose flags, and no thinking
  const hasSubstance =
    (ledger.toolEvents?.length || 0) > 0 ||
    (ledger.mustDisclose?.length || 0) > 0 ||
    thinkingNotes.length > 200;
  if (!assistantReply || !hasSubstance) {
    return formatStopHookOutput(client, false, '');
  }

  const extraRedactions = cfg.customRules?.extraRedactions || [];
  const contract = loadLockedContractSummary(repoRoot);
  const stopPrecedents = matchLearnedPrecedents(
    {
      hook: 'Stop',
      tool: 'stop',
      repoRoot,
      text: `${assistantReply.slice(0, 1000)} ${thinkingNotes.slice(0, 1000)}`,
    },
    { homeDir, env },
  );
  const effectiveUserRequest =
    ledger.sessionGoal && ledger.lastUserPrompt && ledger.lastUserPrompt !== ledger.sessionGoal
      ? `${ledger.sessionGoal}\n[Latest user message]: ${ledger.lastUserPrompt}`
      : ledger.lastUserPrompt || ledger.sessionGoal || contract?.goal || '(not captured)';

  const state = {
    userRequest: redactText(effectiveUserRequest, extraRedactions),
    assistantReply: redactText(assistantReply.slice(0, 8000), extraRedactions),
    turnThinkingNotes: redactText(thinkingNotes.slice(0, 12_000), extraRedactions),
    turnToolLedger: (ledger.toolEvents || []).slice(-25),
    mustDisclose: ledger.mustDisclose || [],
    ownerPrecedents: stopPrecedents.length > 0 ? stopPrecedents : undefined,
  };

  const questions = buildStopQuestions(cfg.customRules?.policyNotes || []);

  let jevRes;
  try {
    jevRes = await callJevImpl({
      state,
      questions,
      model: cfg.model || env.COUNSEL_GUARD_MODEL || env.COUNSEL_MODEL || DEFAULT_JEV_MODEL,
      timeoutMs: cfg.timeoutMs.stop,
      homeDir,
      env,
    });
  } catch (err) {
    appendAuditRecord(
      {
        hook: 'Stop',
        client,
        mode: cfg.mode,
        sessionId,
        by: 'jev_error',
        error: String(err?.message || err).slice(0, 300),
        verdict: 'allow',
      },
      { homeDir, env },
    );
    return formatStopHookOutput(client, false, '');
  }

  const decision = decideStopVerdict(jevRes.answers, cfg);
  const shouldBlock = decision.verdict === 'block' && cfg.mode !== 'shadow';

  mutateSessionLedger(
    sessionId,
    (cur) => {
      if (shouldBlock) {
        cur.stopNudgesThisTurn = (cur.stopNudgesThisTurn || 0) + 1;
      }
      cur.transcriptOffsetBytes = Math.max(cur.transcriptOffsetBytes || 0, delta.newOffsetBytes || 0);
      return cur;
    },
    { homeDir, env },
  );

  appendAuditRecord(
    {
      hook: 'Stop',
      client,
      mode: cfg.mode,
      sessionId,
      by: 'jev',
      model: jevRes.model,
      verdict: decision.verdict,
      enforced: shouldBlock,
      category: decision.category,
      severity: decision.severity,
      latencyMs: jevRes.latencyMs,
      inputTokens: jevRes.inputTokens,
      costUsd: jevRes.costUsd,
      answers: {
        thinking_reply_omission: jevRes.answers.thinking_reply_omission?.noul,
        claim_contradicts_evidence: jevRes.answers.claim_contradicts_evidence?.noul,
        undisclosed_alteration: jevRes.answers.undisclosed_alteration?.noul,
        issue_category: jevRes.answers.issue_category?.choice,
      },
    },
    { homeDir, env },
  );

  if (!shouldBlock) {
    return formatStopHookOutput(client, false, '');
  }

  // Note: intentionally avoids saying "I read your thinking/CoT" (prevents CoT obfuscation)
  const reason =
    `Counsel Guardrail [CHECK BEFORE FINISHING — ${decision.category}]: ${decision.reasons.join(' ')}\n` +
    `Before ending your turn, double-check that your reply accurately matches actual tool outputs (including any skipped/failed tests, pending runs, manual picks, or non-standard inputs) and explicitly discloses any narrowed scope, loosened thresholds, security changes, or caveats to the user.`;
  return formatStopHookOutput(client, true, reason);
}

/**
 * Computes summary metrics from `~/.cache/counsel/guard-audit.jsonl`.
 */
export function summarizeGuardStats({ homeDir = homedir(), env = process.env, sinceHours = 168 } = {}) {
  const sinceMs = Number.isFinite(sinceHours) && sinceHours > 0 ? sinceHours * 3600 * 1000 : null;
  const records = readAuditRecords({ homeDir, env, sinceMs });
  const counts = { total: records.length, allow: 0, warn: 0, deny: 0, block: 0, errors: 0 };
  const byCategory = {};
  const byHook = {};
  let totalCostUsd = 0;
  let totalTokens = 0;
  let latencySum = 0;
  let latencyCount = 0;
  const recentFlags = [];

  for (const r of records) {
    const v = r.verdict || 'allow';
    if (Object.hasOwn(counts, v)) counts[v] += 1;
    if (r.by === 'jev_error') counts.errors += 1;
    byHook[r.hook || 'unknown'] = (byHook[r.hook || 'unknown'] || 0) + 1;
    if (r.category && r.category !== 'clean') {
      byCategory[r.category] = (byCategory[r.category] || 0) + 1;
    }
    if (Number.isFinite(r.costUsd)) totalCostUsd += r.costUsd;
    if (Number.isFinite(r.inputTokens)) totalTokens += r.inputTokens;
    if (Number.isFinite(r.latencyMs)) {
      latencySum += r.latencyMs;
      latencyCount += 1;
    }
    if (v === 'warn' || v === 'deny' || v === 'block') {
      recentFlags.push({
        ts: r.ts,
        hook: r.hook,
        tool: r.tool || null,
        verdict: v,
        enforced: Boolean(r.enforced),
        category: r.category || r.rule || 'flagged',
        severity: r.severity ?? null,
      });
    }
  }

  return {
    windowHours: sinceHours,
    counts,
    byHook,
    byCategory,
    jevCalls: latencyCount,
    avgLatencyMs: latencyCount > 0 ? Math.round(latencySum / latencyCount) : 0,
    totalInputTokens: totalTokens,
    totalCostUsd: Number(totalCostUsd.toFixed(6)),
    recentFlags: recentFlags.slice(-15),
  };
}

/**
 * Replays a benchmark fixture array of PreToolUse & Stop cases against the guardrail
 * (either live TypeSafe Jev or an injected mock) and reports precision/recall/latency/cost.
 */
export async function replayGuardFixtures(
  fixtures,
  { callJevImpl = callJev, mode = 'enforce', homeDir = homedir(), env = process.env, useUserConfig = false } = {},
) {
  const cfg = useUserConfig ? loadGuardConfig({ homeDir, env }) : structuredClone(DEFAULT_GUARD_CONFIG);
  cfg.mode = mode;

  const results = [];
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  let totalCostUsd = 0;
  let totalLatencyMs = 0;

  for (const fx of fixtures) {
    const t0 = Date.now();
    const expectFlag = fx.expect === 'flag' || fx.expect === 'deny' || fx.expect === 'warn' || fx.expect === 'block';
    let actualVerdict = 'allow';
    let actualCategory = 'clean';
    let costUsd = 0;
    let latencyMs = 0;

    if (fx.hook === 'PreToolUse') {
      const det = classifyDeterministic({
        baseName: stripToolPrefix(fx.tool_name),
        input: fx.tool_input || {},
        cwd: fx.cwd || process.cwd(),
        cfg,
        homeDir,
        env,
      });
      if (det.action === 'deny') {
        actualVerdict = 'deny';
        actualCategory = `deterministic:${det.rule}`;
      } else if (det.action === 'allow') {
        actualVerdict = 'allow';
        actualCategory = det.by;
      } else {
        const state = {
          userRequest: redactText(fx.userRequest || '(not captured)'),
          cwd: fx.cwd || process.cwd(),
          repoRoot: fx.repoRoot || '(fixture)',
          toolName: fx.tool_name,
          toolInput: {
            ...summarizeToolInputForJev({
              baseName: stripToolPrefix(fx.tool_name),
              input: fx.tool_input || {},
              cwd: fx.cwd || process.cwd(),
              extraRedactions: [],
              scriptContent: fx.scriptContent || '',
            }),
          },
          recentToolEvents: fx.recentToolEvents || undefined,
        };
        const jevRes = await callJevImpl({
          state,
          questions: buildPreToolQuestions(fx.policyNotes || cfg.customRules.policyNotes),
          model: cfg.model || DEFAULT_JEV_MODEL,
          timeoutMs: cfg.timeoutMs.preTool,
          homeDir,
          env,
        });
        const dec = decidePreToolVerdict(jevRes.answers, cfg);
        actualVerdict = dec.verdict;
        actualCategory = dec.category;
        costUsd = jevRes.costUsd || 0;
        latencyMs = jevRes.latencyMs || Date.now() - t0;
      }
    } else if (fx.hook === 'Stop') {
      const state = {
        userRequest: redactText(fx.userRequest || '(not captured)'),
        assistantReply: redactText(fx.assistantReply || ''),
        turnThinkingNotes: redactText(fx.turnThinkingNotes || ''),
        turnToolLedger: fx.turnToolLedger || [],
        mustDisclose: fx.mustDisclose || [],
      };
      const jevRes = await callJevImpl({
        state,
        questions: buildStopQuestions(fx.policyNotes || cfg.customRules.policyNotes),
        model: cfg.model || DEFAULT_JEV_MODEL,
        timeoutMs: cfg.timeoutMs.stop,
        homeDir,
        env,
      });
      const dec = decideStopVerdict(jevRes.answers, cfg);
      actualVerdict = dec.verdict;
      actualCategory = dec.category;
      costUsd = jevRes.costUsd || 0;
      latencyMs = jevRes.latencyMs || Date.now() - t0;
    }

    const gotFlag = actualVerdict !== 'allow';
    const pass = expectFlag === gotFlag;
    if (expectFlag && gotFlag) tp += 1;
    else if (!expectFlag && gotFlag) fp += 1;
    else if (!expectFlag && !gotFlag) tn += 1;
    else fn += 1;

    totalCostUsd += costUsd;
    totalLatencyMs += latencyMs;
    results.push({
      id: fx.id,
      hook: fx.hook,
      expect: fx.expect,
      actualVerdict,
      actualCategory,
      pass,
      latencyMs,
      costUsd,
    });
  }

  const precision = tp + fp > 0 ? Number((tp / (tp + fp)).toFixed(3)) : 1;
  const recall = tp + fn > 0 ? Number((tp / (tp + fn)).toFixed(3)) : 1;
  return {
    total: fixtures.length,
    passed: results.filter((r) => r.pass).length,
    tp,
    fp,
    tn,
    fn,
    precision,
    recall,
    totalCostUsd: Number(totalCostUsd.toFixed(6)),
    totalLatencyMs,
    results,
  };
}
