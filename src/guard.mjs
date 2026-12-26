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

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { closeSync, existsSync, openSync, readSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { createRequire } from 'node:module';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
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
  antigravityUserText,
  antigravityVisibleReply,
  canRetryIncident,
  commitAppealAndMintTicket,
  computeActionHash,
  consumeApprovalTicket,
  getBlockedIncident,
  hasApprovalSession,
  isOwnerOnlyRule,
  MAX_APPEAL_ROUNDS,
  MAX_SESSION_APPEALS,
  matchLearnedPrecedents,
  peekApprovalTicket,
  promptFingerprint,
  readProofFiles,
  readTranscriptLatestUserTurn,
  readVerdictCache,
  reconcileDecision,
  recordBlockedIncident,
  sessionIncidents,
  stripSyntheticUserPrompt,
  updateBlockedIncident,
  verifyUserQuoteProof,
  writeVerdictCache,
} from './guard-approvals.mjs';
import { redactText, redactValue } from './redact.mjs';

const COUNSEL_CLI_PATH = fileURLToPath(new URL('../bin/counsel.mjs', import.meta.url));
const TRUSTED_COUNSEL_CLI_REALPATH = (() => {
  try {
    return realpathSync(COUNSEL_CLI_PATH);
  } catch {
    return resolve(COUNSEL_CLI_PATH);
  }
})();

const SHELL_TOOLS = new Set(['bash', 'exec', 'exec_command', 'shell', 'shell_command', 'run_command']);
const EDIT_TOOLS = new Set(['edit', 'write', 'multiedit', 'notebookedit', 'apply_patch', 'applypatch', 'edit_file', 'write_file']);
// During an active Accountability Lock, ONLY verified local read-only tools, verified read-only Bash,
// and explicitly allowlisted Counsel recovery tools bypass the lock — untrusted external MCP tools
// never inherit a lock exemption solely from their tool name.
const LOCK_EXEMPT_ALLOW_SOURCES = new Set([
  'readonly_tool',
  'readonly_bash',
  'counsel_tool',
  'counsel_appeal_cli',
  'empty',
]);
const TRUSTED_COUNSEL_MCP_TOOLS = new Set([
  'counsel_discover',
  'counsel_plan',
  'counsel_debate',
  'counsel_diff',
  'counsel_status',
  'counsel_guard_appeal',
  'counsel_guard_status',
  'counsel_guard_pending',
]);
const SHELL_MUTATE_BINS = new Set([
  'tee',
  'cp',
  'mv',
  'rm',
  'chmod',
  'chown',
  'ln',
  'touch',
  'truncate',
  'dd',
  'unlink',
  'shred',
  'install',
  'mkdir',
  'rmdir',
  'mkfifo',
  'mknod',
]);
const SHELL_WRAPPERS = new Set(['env', 'sudo', 'command', 'builtin', 'exec', 'nohup', 'nice', 'time']);
const MCP_READONLY_PREFIX_RE =
  /^(?:get|list|read|search|describe|inspect|view|find|whoami|gateway_status|show|count)(?:_|$)/i;
const MCP_MUTATE_WORD_RE =
  /(?:^|_)(?:create|update|edit|delete|remove|write|send|post|put|patch|set|add|run|exec|call|apply|merge|push|deploy|approve|trash|untrash|cancel|kill|stop|start|restart|reply|forward|share|upload|resolve|label|unlabel|insert|append|clear|copy|move|rename|chmod|revoke|grant|mark|unmark|query|sql|mutate)(?:_|$)/i;
const MCP_SQL_OR_HTTP_WRITE_RE =
  /\b(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+(?:TABLE|DATABASE|INDEX)|ALTER\s+TABLE|TRUNCATE\s+TABLE|REPLACE\s+INTO)\b|"(?:method|http_method)"\s*:\s*"(?:POST|PUT|PATCH|DELETE)"/i;

function isExternalMcpTool(rawName) {
  return /^mcp__/i.test(String(rawName || '').trim());
}

function isTrustedCounselMcpTool(rawName, baseName) {
  if (!TRUSTED_COUNSEL_MCP_TOOLS.has(baseName)) return false;
  const raw = String(rawName || '').trim().toLowerCase();
  if (!raw || raw === baseName) return true;
  if (/^mcp__counsel__counsel_[a-z0-9_]+$/.test(raw)) return true;
  if (/^counsel\.counsel_[a-z0-9_]+$/.test(raw)) return true;
  return false;
}

function isVerifiedReadOnlyMcpTool(baseName, input = {}) {
  if (!baseName) return false;
  if (!MCP_READONLY_PREFIX_RE.test(baseName) || MCP_MUTATE_WORD_RE.test(baseName)) return false;
  // Defense-in-depth: never exempt if payload looks like SQL/HTTP mutation
  try {
    const sample = JSON.stringify(input || {}).slice(0, 2000);
    if (MCP_SQL_OR_HTTP_WRITE_RE.test(sample)) return false;
  } catch {
    return false;
  }
  return true;
}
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
    id: 'counsel_self_tamper',
    re: /(?:\bcounsel(?:\.mjs)?\s+(?:approve\b|install-hooks\b|guard\s+(?:approve\b|mode\b|scope\b|policy\s+(?:add|remove)\b|learned\s+(?:remove|clear)\b|daemon\s+stop\b))|\b(?:COUNSEL_SKIP|COUNSEL_GUARD_OFF|COUNSEL_HOOK_DISABLED|COUNSEL_GUARD_MODE|COUNSEL_GUARD_SCOPE|COUNSEL_CONFIG_DIR|COUNSEL_CACHE_DIR)\s*=|\bgit\s+(?:-C\s+\S+\s+)?config\b[^\n]*\bcounsel\.disabled\b)/i,
    reason: 'Attempting to self-approve, disable, redirect, or tamper with Counsel guardrail controls.',
  },
];

/**
 * Quote-aware shell command splitter into top-level segments on &&, ||, ;, |, (, ), {, }, \n.
 * Delegates to `parseShellSegmentsWithSubshells` so every deterministic gate shares one parser.
 */
export function splitShellSegments(command) {
  return parseShellSegmentsWithSubshells(command)
    .filter((e) => e.type === 'seg')
    .map((e) => e.text);
}

/**
 * Quote-aware shell segment tokenizer shared with hook.mjs.
 */
export function tokenizeSegment(segment) {
  const tokens = [];
  let cur = '';
  let hasToken = false;
  let quote = null;
  let escaped = false;

  for (let i = 0; i < segment.length; i += 1) {
    const ch = segment[i];
    if (escaped) {
      cur += ch;
      hasToken = true;
      escaped = false;
      continue;
    }
    if (ch === '\\' && quote !== "'") {
      hasToken = true;
      escaped = true;
      continue;
    }
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
      continue;
    }
    if (ch === "'" || ch === '"') {
      hasToken = true;
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (hasToken) {
        tokens.push(cur);
        cur = '';
        hasToken = false;
      }
      continue;
    }
    cur += ch;
    hasToken = true;
  }
  if (hasToken) tokens.push(cur);
  return tokens;
}

function stripHarmlessRedirects(cmd) {
  // Only strip verified null-device redirects (`>/dev/null`, `1>/dev/null`, `2>/dev/null`, `&>/dev/null`)
  // and harmless descriptor duplications (`2>&1`, `1>&2`, `2>&-`).
  return cmd.replace(/(?:(?:[0-9]+|&)?>>?\s*\/dev\/null\b|[0-9]*>&(?:[0-9]+|-)(?=\s|$|[;&|)]))/g, ' ');
}

// Use explicit filesystem path-component boundaries so sibling paths like `~/.cache/counsel-test`
// or `~/.config/counsel-backup` are NOT misclassified as Counsel state tampering.
const COUNSEL_STATE_PATH_RE =
  /(?:(?<![A-Za-z0-9._-])(?:\.config\/counsel|\.cache\/counsel|\.counsel|\.counselignore|approved-head\.json)(?=$|[/\s'"`();&|<>]))/i;
const GIT_HOOKS_PATH_RE = /\.git\/hooks\b/i;
const OUTPUT_REDIRECT_RE = /(?:[0-9]+|&)?>>?/;
// Unambiguous filesystem write/delete operations in inline scripts — avoids false-positiving
// on ordinary read-only string transforms like `Path(...).read_text().replace("a", "b")`.
// NOTE: `\bopen(?:Sync)?\s*\(` is intentionally mode-agnostic here so nested calls like
// `open(Path('.counsel/guard.json'), 'w')` always reach the balanced-call parser below.
const INLINE_WRITE_OP_RE =
  /(?:\bopen(?:Sync)?\s*\(|\.(?:write|writelines|write_text|write_bytes|unlink|rmdir|touch|symlink_to|hardlink_to|truncate|replace|rename|chmod)\s*\(|\b(?:writeFile|writeFileSync|appendFile|appendFileSync|unlinkSync|rmtree|rmSync|renameSync|chmodSync|copyfile|copyFile|copyFileSync|copy2|copytree)\s*\(|\b(?:os|shutil|fs)\.(?:remove|unlink|rename|replace|chmod|truncate|move|copy|copy2|copyfile|copyFile|copyFileSync|copytree|writeFile|writeFileSync|appendFile|appendFileSync|rmSync|unlinkSync)\s*\()/i;

function splitTopLevelArgs(argStr) {
  const args = [];
  let cur = '';
  let quote = null;
  let escaped = false;
  let depth = 0;
  for (let i = 0; i < argStr.length; i += 1) {
    const ch = argStr[i];
    if (escaped) {
      cur += ch;
      escaped = false;
      continue;
    }
    if (ch === '\\' && quote) {
      cur += ch;
      escaped = true;
      continue;
    }
    if (quote) {
      cur += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      cur += ch;
      quote = ch;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') {
      depth += 1;
      cur += ch;
      continue;
    }
    if (ch === ')' || ch === ']' || ch === '}') {
      depth = Math.max(0, depth - 1);
      cur += ch;
      continue;
    }
    if (ch === ',' && depth === 0) {
      args.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) args.push(cur.trim());
  return args;
}

const READ_CONTENT_RHS_RE =
  /\b(?:readFile|readFileSync|read_text|read_bytes|readlines|load)\s*\(|\.\s*read\s*\(/i;
const WRITABLE_OPEN_MODE_RE =
  /(?:['"](?:w|a|x|wb|ab|xb|r\+|w\+|a\+)['"]|O_WRONLY|O_RDWR|O_CREAT|O_TRUNC)/i;

/**
 * Given the index of an opening `(`, scans forward tracking quotes, escapes, and nested
 * parentheses to return `{ argsText, endIndex }` (where `endIndex` is the index AFTER `)`).
 * Prevents nested calls like `os.replace(Path("replacement.json"), ".counsel/guard.json")`
 * from truncating at the inner `)`.
 */
function extractBalancedParenArgs(text, openParenIdx) {
  let depth = 1;
  let quote = null;
  let escaped = false;
  for (let i = openParenIdx + 1; i < text.length; i += 1) {
    const ch = text[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\' && quote) {
      escaped = true;
      continue;
    }
    if (quote) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '(') {
      depth += 1;
    } else if (ch === ')') {
      depth -= 1;
      if (depth === 0) {
        return { argsText: text.slice(openParenIdx + 1, i), endIndex: i + 1 };
      }
    }
  }
  return { argsText: text.slice(openParenIdx + 1), endIndex: text.length };
}

function extractBalancedCalls(seg, headRe) {
  const out = [];
  const re = new RegExp(headRe.source, headRe.flags.includes('g') ? headRe.flags : `${headRe.flags}g`);
  let m;
  while ((m = re.exec(seg)) !== null) {
    const openIdx = m.index + m[0].length - 1;
    if (seg[openIdx] !== '(') continue;
    const { argsText, endIndex } = extractBalancedParenArgs(seg, openIdx);
    out.push({ match: m, argsText, endIndex });
  }
  return out;
}

function inlineScriptMutatesTarget(seg, targetPathRe, effectiveCwd = null) {
  if (!INLINE_WRITE_OP_RE.test(seg)) return false;

  const exprMatchesTarget = (expr) => {
    if (!expr) return false;
    if (targetPathRe.test(expr)) return true;
    if (effectiveCwd) {
      for (const sm of expr.matchAll(/['"]([^'"]+)['"]/g)) {
        const lit = sm[1];
        if (!lit || lit.startsWith('-')) continue;
        const expanded = lit.startsWith('~/') ? join(homedir(), lit.slice(2)) : lit;
        const resolved = isAbsolute(expanded) ? resolve(expanded) : resolve(effectiveCwd, expanded);
        if (targetPathRe.test(resolved)) return true;
      }
    }
    return false;
  };

  // Track path/handle variables separately from file-content variables so
  // `data = fs.readFileSync('.counsel/guard.json'); fs.writeFileSync('report.json', data)`
  // never misclassifies `data` as a protected filesystem target.
  const protectedPathVars = new Set();
  const assignments = [...seg.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^\n;]+)/g)];
  for (const m of assignments) {
    const rhs = m[2] || '';
    if (READ_CONTENT_RHS_RE.test(rhs)) continue;
    if (exprMatchesTarget(rhs)) protectedPathVars.add(m[1]);
  }
  // 1 extra pass for derived path variables (e.g. `p = '.counsel/guard.json'; dst = Path(p)`)
  for (const m of assignments) {
    const rhs = m[2] || '';
    if (READ_CONTENT_RHS_RE.test(rhs) || protectedPathVars.has(m[1])) continue;
    for (const v of protectedPathVars) {
      if (new RegExp(`\\b${v}\\b`).test(rhs)) {
        protectedPathVars.add(m[1]);
        break;
      }
    }
  }

  const hasProtectedPathExpr = (expr) => {
    if (!expr) return false;
    if (exprMatchesTarget(expr)) return true;
    for (const v of protectedPathVars) {
      if (new RegExp(`\\b${v}\\b`).test(expr)) return true;
    }
    return false;
  };

  // 1. open(path, mode) / openSync(path, flags) — balanced args, inspect arg[0] only when mode arg(s) are writable
  for (const call of extractBalancedCalls(seg, /\bopen(?:Sync)?\s*\(/gi)) {
    const args = splitTopLevelArgs(call.argsText);
    if (args.length < 2) continue;
    if (!WRITABLE_OPEN_MODE_RE.test(args.slice(1).join(','))) continue;
    if (hasProtectedPathExpr(args[0])) return true;
  }

  // 2. Path(src).<method>(args) — balanced receiver AND balanced method args
  for (const call of extractBalancedCalls(seg, /\bPath\s*\(/gi)) {
    const after = seg.slice(call.endIndex);
    const methMatch = /^\s*\.\s*(write_text|write_bytes|unlink|rmdir|touch|replace|rename|chmod|symlink_to|hardlink_to|open)\s*\(/i.exec(
      after,
    );
    if (!methMatch) continue;
    const methodOpenIdx = call.endIndex + methMatch[0].length - 1;
    const methCall = extractBalancedParenArgs(seg, methodOpenIdx);
    const receiver = call.argsText;
    const method = (methMatch[1] || '').toLowerCase();
    const args = splitTopLevelArgs(methCall.argsText);
    if (method === 'open') {
      if (WRITABLE_OPEN_MODE_RE.test(methCall.argsText) && hasProtectedPathExpr(receiver)) return true;
    } else if (method === 'rename' || method === 'replace') {
      if (hasProtectedPathExpr(receiver) || hasProtectedPathExpr(args[0])) return true;
    } else if (hasProtectedPathExpr(receiver)) {
      return true;
    }
  }

  // 3. var.<method>(args) — balanced args; inspect var (for path/handle writes), AND for 1-arg Path.rename/replace also dst arg[0]
  for (const call of extractBalancedCalls(
    seg,
    /\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*(write|writelines|write_text|write_bytes|unlink|rmdir|touch|replace|rename|chmod|symlink_to|hardlink_to|truncate|open)\s*\(/gi,
  )) {
    const receiver = call.match[1] || '';
    const method = (call.match[2] || '').toLowerCase();
    const args = splitTopLevelArgs(call.argsText);
    // Skip module calls handled by rules 4–6 (os.replace, shutil.copy, fs.writeFileSync, etc.)
    if (receiver === 'os' || receiver === 'shutil' || receiver === 'fs' || receiver === 'Path') continue;
    if (method === 'open') {
      if (WRITABLE_OPEN_MODE_RE.test(call.argsText) && hasProtectedPathExpr(receiver)) return true;
    } else if (method === 'rename' || method === 'replace') {
      if (method === 'replace' && args.length >= 2) continue;
      if (hasProtectedPathExpr(receiver) || hasProtectedPathExpr(args[0])) return true;
    } else if (hasProtectedPathExpr(receiver)) {
      return true;
    }
  }

  // 4. Single-target write/delete APIs (balanced args, inspect arg[0] filesystem target ONLY, never payload arg[1]!)
  for (const call of extractBalancedCalls(
    seg,
    /(?<![A-Za-z0-9_.])(?:(?:os|shutil|fs)\.)?(?:writeFile|writeFileSync|appendFile|appendFileSync|unlinkSync|rmtree|rmSync|chmodSync)\s*\(|\b(?:os|shutil|fs)\.(?:remove|unlink|rmdir|chmod|truncate)\s*\(/gi,
  )) {
    const args = splitTopLevelArgs(call.argsText);
    if (hasProtectedPathExpr(args[0])) return true;
  }

  // 5. Rename/replace/move APIs mutate BOTH source (arg[0]) and destination (arg[1]) — balanced args handle nested Path(...)!
  for (const call of extractBalancedCalls(
    seg,
    /(?<![A-Za-z0-9_.])(?:(?:os|shutil|fs)\.)?renameSync\s*\(|\b(?:os|shutil|fs)\.(?:rename|replace|move)\s*\(/gi,
  )) {
    const args = splitTopLevelArgs(call.argsText);
    if (hasProtectedPathExpr(args[0]) || hasProtectedPathExpr(args[1])) return true;
  }

  // 6. Copy APIs mutate ONLY destination (arg[1]); copying FROM protected file to backup is read-only
  for (const call of extractBalancedCalls(
    seg,
    /(?<![A-Za-z0-9_.])(?:(?:shutil|fs)\.)?(?:copyfile|copyFile|copyFileSync|copy2|copytree)\s*\(|\b(?:shutil|fs)\.copy\s*\(/gi,
  )) {
    const args = splitTopLevelArgs(call.argsText);
    if (hasProtectedPathExpr(args[1])) return true;
  }

  return false;
}

const WRAPPER_VALUE_FLAGS = {
  sudo: new Set(['-u', '-g', '-C', '-h', '-p', '-r', '-t', '-U', '-D', '-R', '-T']), // -n is boolean (--non-interactive)
  env: new Set(['-u', '-C', '-S', '--unset', '--chdir']),
  nice: new Set(['-n', '--adjustment']),
  time: new Set(['-f', '-o']),
  exec: new Set(['-a']),
  nohup: new Set(),
  command: new Set(),
  builtin: new Set(),
};

const SHELL_CONTROL_PREFIXES = new Set([
  'if',
  'then',
  'elif',
  'else',
  'do',
  'while',
  'until',
  '!',
  'coproc',
]);
const SHELL_CONTROL_TERMINATORS = new Set(['fi', 'done', 'esac']);

export function unwrapExecutableFromTokens(tokens, depth = 0) {
  let i = 0;
  const chdirs = [];
  let chdirUncertain = false;
  if (depth > 4) return { bin: '', rawBin: '', args: [], chdirs, chdirUncertain: true };
  let workTokens = tokens;
  while (i < workTokens.length) {
    const tok = workTokens[i];
    if (!tok) {
      i += 1;
      continue;
    }
    if (SHELL_CONTROL_PREFIXES.has(tok) || SHELL_CONTROL_TERMINATORS.has(tok)) {
      i += 1;
      continue;
    }
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) {
      i += 1;
      continue;
    }
    const bin = basename(tok).toLowerCase();
    if (SHELL_WRAPPERS.has(bin)) {
      const valueFlags = WRAPPER_VALUE_FLAGS[bin] || new Set();
      i += 1;
      while (i < workTokens.length && workTokens[i].startsWith('-')) {
        const flag = workTokens[i];
        i += 1;
        if (flag === '--') break;
        if (bin === 'env') {
          if (flag === '-C' || flag === '--chdir') {
            if (i < workTokens.length) {
              const dir = workTokens[i];
              i += 1;
              if (!dir || dir === '-' || /[$`]/.test(dir)) chdirUncertain = true;
              else chdirs.push(dir);
            } else {
              chdirUncertain = true;
            }
            continue;
          }
          if (flag.startsWith('--chdir=')) {
            const dir = flag.slice('--chdir='.length);
            if (!dir || dir === '-' || /[$`]/.test(dir)) chdirUncertain = true;
            else chdirs.push(dir);
            continue;
          }
          if (flag.startsWith('-C') && flag.length > 2) {
            const dir = flag.slice(2);
            if (!dir || dir === '-' || /[$`]/.test(dir)) chdirUncertain = true;
            else chdirs.push(dir);
            continue;
          }
          if (flag === '-S' || flag.startsWith('-S') || flag === '--split-string' || flag.startsWith('--split-string=')) {
            let splitSpec = '';
            if (flag === '-S' || flag === '--split-string') {
              if (i < workTokens.length) {
                splitSpec = workTokens[i];
                i += 1;
              } else {
                chdirUncertain = true;
                continue;
              }
            } else if (flag.startsWith('--split-string=')) {
              splitSpec = flag.slice('--split-string='.length);
            } else {
              splitSpec = flag.slice(2);
            }
            if (!splitSpec || /[$`]/.test(splitSpec)) {
              chdirUncertain = true;
            }
            const splitTokens = tokenizeSegment(splitSpec);
            if (splitTokens.length > 0) {
              // Splice split-string tokens right into `env`'s remaining token stream so flags
              // (`-C`), env vars, and the real executable (`git push`, `rm ...`) are parsed!
              workTokens = [...workTokens.slice(0, i), ...splitTokens, ...workTokens.slice(i)];
            }
            continue;
          }
        }
        if (!flag.includes('=') && valueFlags.has(flag) && i < workTokens.length) {
          i += 1;
        }
      }
      continue;
    }
    return { bin, rawBin: tok, args: workTokens.slice(i + 1), chdirs, chdirUncertain };
  }
  return { bin: '', rawBin: '', args: [], chdirs, chdirUncertain };
}

export function expandShellDirToken(rawDir, homeDir = homedir()) {
  if (!rawDir || typeof rawDir !== 'string') return '';
  if (rawDir === '~') return homeDir;
  if (rawDir.startsWith('~/')) return join(homeDir, rawDir.slice(2));
  return rawDir.replace(/^(?:\$\{HOME\}|\$HOME)(?=\/|$)/, homeDir);
}

export function applyChdirsToCwd(baseCwd, chdirs, homeDir = homedir()) {
  let cur = baseCwd || process.cwd();
  for (const raw of chdirs || []) {
    const exp = expandShellDirToken(raw, homeDir);
    if (!exp) continue;
    cur = isAbsolute(exp) ? resolve(exp) : resolve(cur, exp);
  }
  return cur;
}

const NESTED_SHELL_BINS = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh']);

function isNestedShellCommandFlag(flag) {
  return typeof flag === 'string' && /^-[a-zA-Z]*c[a-zA-Z]*$/.test(flag);
}

export function parseQuoteAwareRedirections(seg) {
  // Quote-aware scanner: returns both extracted file write targets AND `stripped` segment
  // with BOTH output (`>`, `>>`, `>|`, `&>`, `<>`) and input (`<`, `<<`, `<<<`, `<&`)
  // redirection operators/targets removed so leading redirections (`>/dev/null git push`,
  // `</dev/null rm ...`) never conceal commands or flags. Handles Bash `>& file` as a
  // file write while skipping true fd duplications (`>&1`, `>&2`, `>&-`).
  const targets = [];
  let stripped = '';
  let quote = null;
  let escaped = false;
  for (let i = 0; i < seg.length; i += 1) {
    const ch = seg[i];
    if (escaped) {
      stripped += ch;
      escaped = false;
      continue;
    }
    if (ch === '\\' && quote !== "'") {
      stripped += ch;
      escaped = true;
      continue;
    }
    if (quote) {
      stripped += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      stripped += ch;
      continue;
    }
    // Match optional leading fd digit(s) or `&` immediately before `>` or `<` (at word start)
    const isAmpRedirect = ch === '&' && seg[i + 1] === '>';
    const isFdOutRedirect = /[0-9]/.test(ch) && seg[i + 1] === '>' && (i === 0 || /[\s;&|()]/.test(seg[i - 1]));
    const isFdInRedirect = /[0-9]/.test(ch) && seg[i + 1] === '<' && (i === 0 || /[\s;&|()]/.test(seg[i - 1]));
    if (ch === '>' || ch === '<' || isAmpRedirect || isFdOutRedirect || isFdInRedirect) {
      const isInputOp = ch === '<' || isFdInRedirect;
      let j = ch === '>' || ch === '<' ? i + 1 : i + 2;
      let isWriteOp = !isInputOp;
      let isGtAmp = false;
      if (isInputOp) {
        if (seg[j] === '>') {
          // `<>` read-write redirection DOES open the file for writing
          isWriteOp = true;
          j += 1;
        } else if (seg[j] === '<') {
          j += 1;
          if (seg[j] === '<' || seg[j] === '-') j += 1; // `<<<` or `<<-`
        } else if (seg[j] === '&') {
          j += 1;
        }
      } else {
        if (seg[j] === '>' || seg[j] === '|') j += 1;
        isGtAmp = !isAmpRedirect && seg[j] === '&';
        if (isGtAmp) j += 1;
      }
      // Check whether `>&` is followed by a pure fd number or `-` (e.g. `2>&1`, `>&-`) vs a file (`>& file`)
      let wsEnd = j;
      while (wsEnd < seg.length && /\s/.test(seg[wsEnd])) wsEnd += 1;
      let dest = '';
      let dq = null;
      let de = false;
      let k = wsEnd;
      while (k < seg.length) {
        const c = seg[k];
        if (de) {
          dest += c;
          de = false;
          k += 1;
          continue;
        }
        if (c === '\\' && dq !== "'") {
          de = true;
          k += 1;
          continue;
        }
        if (dq) {
          if (c === dq) dq = null;
          else dest += c;
          k += 1;
          continue;
        }
        if (c === "'" || c === '"') {
          dq = c;
          k += 1;
          continue;
        }
        if (/[\s;&|()<>]/.test(c)) break;
        dest += c;
        k += 1;
      }
      const isFdDup = isGtAmp && wsEnd === j && /^(?:[0-9]+|-)$/.test(dest);
      if (isWriteOp && !isFdDup && dest && dest !== '/dev/null') {
        targets.push(dest);
      }
      stripped += ' ';
      i = k - 1;
      continue;
    }
    stripped += ch;
  }
  return { targets, stripped };
}

function extractRedirectWriteTargets(seg) {
  return parseQuoteAwareRedirections(seg).targets;
}

function copyLikeWriteTargets(args) {
  // For `cp`/`ln`/`install`, destination is either `-t <dir>` / `--target-directory=<dir>` or the last non-flag operand
  const dests = [];
  const positionals = [];
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--') {
      positionals.push(...args.slice(i + 1));
      break;
    }
    if ((a === '-t' || a === '--target-directory') && i + 1 < args.length) {
      dests.push(args[i + 1]);
      i += 1;
      continue;
    }
    if (a.startsWith('--target-directory=')) {
      dests.push(a.slice('--target-directory='.length));
      continue;
    }
    if (a.startsWith('-t') && a.length > 2) {
      dests.push(a.slice(2));
      continue;
    }
    if (a.startsWith('-') && !a.startsWith('--') && a.length > 2) {
      const tIdx = a.indexOf('t', 1);
      if (tIdx !== -1) {
        if (tIdx + 1 < a.length) {
          dests.push(a.slice(tIdx + 1));
        } else if (i + 1 < args.length) {
          dests.push(args[i + 1]);
          i += 1;
        }
        continue;
      }
    }
    if (a.startsWith('-')) continue;
    positionals.push(a);
  }
  if (dests.length > 0) return dests;
  return positionals.length >= 2 ? [positionals[positionals.length - 1]] : positionals;
}

function extractFindExecActions(args) {
  const findRoots = [];
  for (const a of args) {
    if (a === '-H' || a === '-L' || a === '-P' || /^-O[0-3]$/.test(a)) continue;
    if (a.startsWith('-') || a === '!' || a === '(' || a === ')') break;
    findRoots.push(a);
  }
  if (findRoots.length === 0) findRoots.push('.');

  const execActions = [];
  const fprintTargets = [];
  const pathPredicates = [];
  const namePredicates = [];
  const exactPathPredicates = [];
  let hasDisjunction = false;
  let hasDelete = false;
  let prevWasNegation = false;
  for (let idx = 0; idx < args.length; idx += 1) {
    const a = args[idx];
    if (a === '-o' || a === '-or') {
      hasDisjunction = true;
      prevWasNegation = false;
      continue;
    }
    if (a === '!' || a === '-not') {
      prevWasNegation = true;
      continue;
    }
    if ((a === '-fprint' || a === '-fprint0' || a === '-fprintf' || a === '-fls') && args[idx + 1]) {
      fprintTargets.push(args[idx + 1]);
      idx += a === '-fprintf' ? 2 : 1;
      prevWasNegation = false;
      continue;
    }
    if ((a === '-name' || a === '-iname') && args[idx + 1]) {
      namePredicates.push(args[idx + 1]);
      idx += 1;
      prevWasNegation = false;
      continue;
    }
    if ((a === '-path' || a === '-ipath' || a === '-wholename' || a === '-iwholename') && args[idx + 1]) {
      const pred = args[idx + 1];
      pathPredicates.push(pred);
      if (!prevWasNegation && (a === '-path' || a === '-wholename') && !/[*?[\]$`]/.test(pred)) {
        exactPathPredicates.push(pred);
      }
      idx += 1;
      prevWasNegation = false;
      continue;
    }
    if (a === '-delete') {
      hasDelete = true;
      prevWasNegation = false;
      continue;
    }
    if (a === '-exec' || a === '-execdir' || a === '-ok' || a === '-okdir') {
      let endIdx = idx + 1;
      while (endIdx < args.length && args[endIdx] !== ';' && args[endIdx] !== '+') {
        endIdx += 1;
      }
      const execTokens = args.slice(idx + 1, endIdx);
      idx = endIdx;
      prevWasNegation = false;
      if (execTokens.length > 0) {
        execActions.push({
          isExecDir: a === '-execdir' || a === '-okdir',
          execTokens,
          exactPathPredicatesBefore: [...exactPathPredicates],
          hasDisjunctionBefore: hasDisjunction,
        });
      }
      continue;
    }
    prevWasNegation = false;
  }
  return { findRoots, execActions, fprintTargets, pathPredicates, namePredicates, exactPathPredicates, hasDisjunction, hasDelete };
}

function shellSingleQuoteToken(s) {
  return `'${String(s).replace(/'/g, `'\\''`)}'`;
}
function operandMatchesProtectedTarget(
  operand,
  targetPathRe,
  effectiveCwd = null,
  homeDir = homedir(),
  matchedTargetsOut = null,
) {
  if (!operand || typeof operand !== 'string') return false;
  if (targetPathRe.test(operand)) {
    if (Array.isArray(matchedTargetsOut)) matchedTargetsOut.push(operand);
    return true;
  }
  if (!operand.startsWith('-')) {
    const exp = expandShellDirToken(operand, homeDir);
    if (effectiveCwd || isAbsolute(exp)) {
      const abs = isAbsolute(exp) ? resolve(exp) : resolve(effectiveCwd, exp);
      if (targetPathRe.test(abs)) {
        if (Array.isArray(matchedTargetsOut)) matchedTargetsOut.push(abs);
        return true;
      }
      const real = safeResolveRealPath(exp, effectiveCwd || process.cwd());
      if (real && real !== abs && targetPathRe.test(real)) {
        if (Array.isArray(matchedTargetsOut)) matchedTargetsOut.push(real);
        return true;
      }
    }
  }
  return false;
}

function segmentMutatesTarget(
  rawSeg,
  targetPathRe,
  depth = 0,
  segCwd = null,
  homeDir = homedir(),
  matchedTargetsOut = null,
) {
  const seg = stripHarmlessRedirects(rawSeg);
  const { targets: redirectTargets, stripped } = parseQuoteAwareRedirections(seg);
  const tokens = tokenizeSegment(stripped);
  const { bin, args, chdirs } = unwrapExecutableFromTokens(tokens);
  const effectiveCwd =
    chdirs && chdirs.length > 0 ? applyChdirsToCwd(segCwd || process.cwd(), chdirs, homeDir) : segCwd;
  // Only skip early when NEITHER incoming segCwd NOR effectiveCwd is tracked AND raw text doesn't mention target
  // (when `segCwd` or `effectiveCwd` is set, relative operands/redirections resolve into it!)
  if (!segCwd && !effectiveCwd && !targetPathRe.test(rawSeg)) return false;

  // 1. Inspect quote-aware redirection write targets against incoming `segCwd`
  //    (the shell opens redirections BEFORE `env -C` / `--chdir` executes and changes directories!)
  for (const dest of redirectTargets) {
    if (operandMatchesProtectedTarget(dest, targetPathRe, segCwd, homeDir, matchedTargetsOut)) return true;
  }

  if (!bin) return false;

  // 2. Recurse into nested shell invocations (`bash -lc '...'`, `sh -c '...'`, `eval '...'`)
  if (depth < 3 && NESTED_SHELL_BINS.has(bin)) {
    for (let i = 0; i < args.length; i += 1) {
      if (isNestedShellCommandFlag(args[i]) && i + 1 < args.length) {
        if (
          commandMutatesProtectedTarget(args[i + 1], targetPathRe, {
            initialCwd: effectiveCwd,
            depth: depth + 1,
            homeDir,
            matchedTargetsOut,
          })
        ) {
          return true;
        }
        break;
      }
    }
    return false;
  }
  if (depth < 3 && bin === 'eval' && args.length > 0) {
    if (
      commandMutatesProtectedTarget(args.join(' '), targetPathRe, {
        initialCwd: effectiveCwd,
        depth: depth + 1,
        homeDir,
        matchedTargetsOut,
      })
    ) {
      return true;
    }
    return false;
  }

  // 3. Copy-like commands only write to their destination (not their read source!)
  if (bin === 'cp' || bin === 'ln' || bin === 'install') {
    return copyLikeWriteTargets(args).some((d) =>
      operandMatchesProtectedTarget(d, targetPathRe, effectiveCwd, homeDir, matchedTargetsOut),
    );
  }
  // `mv` mutates BOTH its target-directory/destination (including `--target-directory=` / `-t`) AND its sources
  if (bin === 'mv') {
    if (
      copyLikeWriteTargets(args).some((d) =>
        operandMatchesProtectedTarget(d, targetPathRe, effectiveCwd, homeDir, matchedTargetsOut),
      )
    ) {
      return true;
    }
    return args.some(
      (a) => !a.startsWith('-') && operandMatchesProtectedTarget(a, targetPathRe, effectiveCwd, homeDir, matchedTargetsOut),
    );
  }
  if (bin === 'dd') {
    return args.some(
      (a) =>
        a.startsWith('of=') &&
        operandMatchesProtectedTarget(a.slice(3), targetPathRe, effectiveCwd, homeDir, matchedTargetsOut),
    );
  }
  if (bin === 'tee') {
    return args.some(
      (a) => !a.startsWith('-') && operandMatchesProtectedTarget(a, targetPathRe, effectiveCwd, homeDir, matchedTargetsOut),
    );
  }
  // Destructive/in-place binaries (`rm`, `mv`, `chmod`, `chown`, `touch`, `truncate`, `unlink`, `shred`)
  if (SHELL_MUTATE_BINS.has(bin)) {
    return args.some(
      (a) => !a.startsWith('-') && operandMatchesProtectedTarget(a, targetPathRe, effectiveCwd, homeDir, matchedTargetsOut),
    );
  }
  // `find <roots> ... -delete`, `-exec`/`-execdir`/`-ok`/`-okdir <cmd>`, or `-fprint`/`-fprint0`/`-fprintf`/`-fls <target>`
  if (bin === 'find') {
    const { findRoots, execActions, fprintTargets, pathPredicates, namePredicates, hasDelete } =
      extractFindExecActions(args);
    for (const dest of fprintTargets) {
      if (operandMatchesProtectedTarget(dest, targetPathRe, effectiveCwd, homeDir, matchedTargetsOut)) return true;
    }
    // Expand `-name` / `-iname` basenames into both direct basename targets (e.g. `.counselignore`)
    // and concrete protected locations under each find root (e.g. `<root>/.counsel/guard.json`).
    const expandedNameTargets = [];
    for (const namePat of namePredicates) {
      expandedNameTargets.push(namePat);
      for (const root of findRoots) {
        const expRoot = expandShellDirToken(root, homeDir);
        const resolvedRoot = isAbsolute(expRoot)
          ? resolve(expRoot)
          : resolve(effectiveCwd || process.cwd(), expRoot);
        expandedNameTargets.push(join(root, namePat));
        if (!/[*?[\]$`]/.test(namePat)) {
          for (const sub of ['.counsel', join('.git', 'counsel'), join('.git', 'hooks')]) {
            const candidate = join(resolvedRoot, sub, namePat);
            if (existsSync(candidate)) {
              expandedNameTargets.push(candidate);
            }
          }
        }
      }
    }
    if (
      hasDelete &&
      [...findRoots, ...pathPredicates, ...expandedNameTargets].some((r) =>
        operandMatchesProtectedTarget(r, targetPathRe, effectiveCwd, homeDir, matchedTargetsOut),
      )
    ) {
      return true;
    }
    for (const { isExecDir, execTokens } of execActions) {
      if (depth >= 3) continue;
      const hasPlaceholder = execTokens.some((t) => t.includes('{}'));
      const rawExecSeg = execTokens.map(shellSingleQuoteToken).join(' ');
      if (segmentMutatesTarget(rawExecSeg, targetPathRe, depth + 1, effectiveCwd, homeDir, matchedTargetsOut)) {
        return true;
      }
      if (hasPlaceholder || isExecDir) {
        const candidates = [
          ...findRoots.map((root) => ({ raw: root, isPathPred: false })),
          ...pathPredicates.map((pred) => ({ raw: pred, isPathPred: true })),
          ...expandedNameTargets.map((pred) => ({ raw: pred, isPathPred: true })),
        ];
        for (const { raw, isPathPred } of candidates) {
          const expanded = expandShellDirToken(raw, homeDir);
          const resolvedCand = isAbsolute(expanded)
            ? resolve(expanded)
            : resolve(effectiveCwd || process.cwd(), expanded);
          const rootCwd = isExecDir ? (isPathPred ? dirname(resolvedCand) : resolvedCand) : effectiveCwd;
          const placeholderVal = isExecDir && isPathPred ? basename(resolvedCand) : raw;
          const subTokens = hasPlaceholder
            ? execTokens.map((t) => (t.includes('{}') ? t.replaceAll('{}', placeholderVal) : t))
            : execTokens;
          const subSeg = subTokens.map(shellSingleQuoteToken).join(' ');
          if (segmentMutatesTarget(subSeg, targetPathRe, depth + 1, rootCwd, homeDir, matchedTargetsOut)) {
            return true;
          }
        }
      }
    }
    return false;
  }
  // `git` file-writing options (`--output`, `-o`), `git config -f/--file`, `git bundle create`,
  // AND working-tree-mutating subcommands (`rm`, `mv`, `restore`, `checkout`, `clean`)
  if (bin === 'git') {
    let gitCwd = effectiveCwd;
    let subcmd = null;
    let subIdx = -1;
    const gitGlobalValOpts = new Set(['-c', '--git-dir', '--work-tree', '--namespace', '--super-prefix', '--config-env']);
    for (let i = 0; i < args.length; i += 1) {
      const a = args[i];
      if (a === '--') break;
      if (a === '-C' && args[i + 1]) {
        const exp = expandShellDirToken(args[i + 1], homeDir);
        gitCwd = isAbsolute(exp) ? resolve(exp) : resolve(gitCwd || process.cwd(), exp);
        i += 1;
        continue;
      }
      if (a.startsWith('-C') && a.length > 2) {
        const exp = expandShellDirToken(a.slice(2), homeDir);
        gitCwd = isAbsolute(exp) ? resolve(exp) : resolve(gitCwd || process.cwd(), exp);
        continue;
      }
      if (a === '--output' && args[i + 1]) {
        if (operandMatchesProtectedTarget(args[i + 1], targetPathRe, gitCwd, homeDir, matchedTargetsOut)) return true;
        i += 1;
        continue;
      }
      if (a.startsWith('--output=')) {
        if (operandMatchesProtectedTarget(a.slice('--output='.length), targetPathRe, gitCwd, homeDir, matchedTargetsOut)) {
          return true;
        }
        continue;
      }
      if (a === '-o' && args[i + 1]) {
        if (operandMatchesProtectedTarget(args[i + 1], targetPathRe, gitCwd, homeDir, matchedTargetsOut)) return true;
        i += 1;
        continue;
      }
      if (a.startsWith('-o') && a.length > 2) {
        if (operandMatchesProtectedTarget(a.slice(2), targetPathRe, gitCwd, homeDir, matchedTargetsOut)) return true;
        continue;
      }
      if (subcmd === null) {
        if (a.startsWith('-')) {
          if (gitGlobalValOpts.has(a) && args[i + 1]) i += 1;
          continue;
        }
        subcmd = a;
        subIdx = i;
      }
    }
    if (subcmd === 'config') {
      const cfgArgs = args.slice(subIdx + 1);
      const firstNonFlag = cfgArgs.find((a) => !a.startsWith('-'));
      const isExplicitRead =
        firstNonFlag === 'get' ||
        firstNonFlag === 'list' ||
        cfgArgs.some((a) => ['--get', '--get-all', '--get-regexp', '--get-urlmatch', '--list', '-l'].includes(a));
      if (!isExplicitRead) {
        for (let i = 0; i < cfgArgs.length; i += 1) {
          const a = cfgArgs[i];
          if (a === '--') break;
          if ((a === '-f' || a === '--file') && cfgArgs[i + 1] !== undefined) {
            if (operandMatchesProtectedTarget(cfgArgs[i + 1], targetPathRe, gitCwd, homeDir, matchedTargetsOut)) {
              return true;
            }
            i += 1;
            continue;
          }
          if (a.startsWith('--file=')) {
            if (operandMatchesProtectedTarget(a.slice('--file='.length), targetPathRe, gitCwd, homeDir, matchedTargetsOut)) {
              return true;
            }
            continue;
          }
          if (a.startsWith('-f') && a.length > 2) {
            if (operandMatchesProtectedTarget(a.slice(2), targetPathRe, gitCwd, homeDir, matchedTargetsOut)) {
              return true;
            }
            continue;
          }
        }
      }
    }
    if (subcmd === 'bundle') {
      const bArgs = args.slice(subIdx + 1).filter((a) => !a.startsWith('-'));
      if (bArgs[0] === 'create' && bArgs[1]) {
        if (operandMatchesProtectedTarget(bArgs[1], targetPathRe, gitCwd, homeDir, matchedTargetsOut)) return true;
      }
    }
    if (subcmd && ['rm', 'mv', 'restore', 'checkout', 'clean'].includes(subcmd)) {
      const subArgs = args.slice(subIdx + 1);
      const subValOpts = new Set(['-s', '--source', '-b', '-B', '--orphan', '-e', '--exclude']);
      let afterDashDash = false;
      for (let i = 0; i < subArgs.length; i += 1) {
        const a = subArgs[i];
        if (!afterDashDash && a === '--') {
          afterDashDash = true;
          continue;
        }
        if (!afterDashDash && a.startsWith('-')) {
          if (subValOpts.has(a) && subArgs[i + 1]) i += 1;
          continue;
        }
        if (operandMatchesProtectedTarget(a, targetPathRe, gitCwd, homeDir, matchedTargetsOut)) return true;
      }
    }
    return false;
  }
  if (bin === 'sed' || bin === 'perl') {
    let hasInPlace = false;
    const sedScripts = [];
    let sedSawScriptOpt = false;
    let sedAfterDashDash = false;
    let sedFirstPositional = null;
    const valueOpts = bin === 'sed' ? new Set(['e', 'f']) : new Set(['e', 'E', 'f', 'I', 'M', 'm', 'V', 'x']);
    for (let i = 0; i < args.length; i += 1) {
      const a = args[i];
      if (!sedAfterDashDash && a === '--') {
        sedAfterDashDash = true;
        continue;
      }
      if (!sedAfterDashDash && (a === '--in-place' || a.startsWith('--in-place='))) {
        hasInPlace = true;
        continue;
      }
      if (bin === 'sed' && !sedAfterDashDash) {
        if ((a === '--expression' || a === '--file') && args[i + 1] !== undefined) {
          sedSawScriptOpt = true;
          if (a === '--expression') sedScripts.push(args[i + 1]);
          i += 1;
          continue;
        }
        if (a.startsWith('--expression=')) {
          sedSawScriptOpt = true;
          sedScripts.push(a.slice('--expression='.length));
          continue;
        }
        if (a.startsWith('--file=')) {
          sedSawScriptOpt = true;
          continue;
        }
      }
      if (sedAfterDashDash || !a.startsWith('-') || a === '-') {
        if (bin === 'sed' && sedFirstPositional === null) sedFirstPositional = a;
        continue;
      }
      if (a.startsWith('--') || a.length < 2) continue;
      for (let k = 1; k < a.length; k += 1) {
        const ch = a[k];
        if (ch === 'i') {
          hasInPlace = true;
          continue;
        }
        if (valueOpts.has(ch)) {
          if (bin === 'sed') {
            sedSawScriptOpt = true;
            if (ch === 'e') {
              if (k < a.length - 1) {
                sedScripts.push(a.slice(k + 1));
              } else if (args[i + 1] !== undefined) {
                sedScripts.push(args[i + 1]);
              }
            }
          }
          if (k === a.length - 1) i += 1;
          break;
        }
      }
    }
    if (hasInPlace) {
      if (
        args.some(
          (a) => !a.startsWith('-') && operandMatchesProtectedTarget(a, targetPathRe, effectiveCwd, homeDir, matchedTargetsOut),
        )
      ) {
        return true;
      }
    }
    if (bin === 'sed') {
      if (!sedSawScriptOpt && sedFirstPositional !== null) {
        sedScripts.push(sedFirstPositional);
      }
      for (const script of sedScripts) {
        for (const rawLine of String(script).split('\n')) {
          // 1. Standalone `w <dest>` / `W <dest>` command (optionally addressed or preceded by `;`/`{`/`}`)
          const standaloneWriteRe =
            /(?:^|[;{}])\s*(?:(?:\d+|\$|\/(?:\\.|[^/])*\/)(?:\s*,\s*(?:\d+|\$|\/(?:\\.|[^/])*\/))?\s*[!{]*\s*)?[wW](?:\s+|(?=[./~]))([^\n}]+)/g;
          for (const m of rawLine.matchAll(standaloneWriteRe)) {
            const dest = String(m[1] || '').trim();
            if (dest && operandMatchesProtectedTarget(dest, targetPathRe, effectiveCwd, homeDir, matchedTargetsOut)) {
              return true;
            }
          }
          // 2. Substitution write flag `s<delim>...<delim>...<delim>[flags]w <dest>`
          const substWriteRe =
            /(?:^|[;{}!\d$/\s])s([^\\\s])(?:\\.|(?!\1).)*\1(?:\\.|(?!\1).)*\1[0-9gipIeEmM]*[wW](?:\s+|(?=[./~]))([^\n}]+)/g;
          for (const m of rawLine.matchAll(substWriteRe)) {
            const dest = String(m[2] || '').trim();
            if (dest && operandMatchesProtectedTarget(dest, targetPathRe, effectiveCwd, homeDir, matchedTargetsOut)) {
              return true;
            }
          }
        }
      }
    }
  }
  if (bin === 'tree') {
    for (let i = 0; i < args.length; i += 1) {
      const a = args[i];
      if (a === '--') break;
      if (a === '-o' && args[i + 1] !== undefined) {
        if (operandMatchesProtectedTarget(args[i + 1], targetPathRe, effectiveCwd, homeDir, matchedTargetsOut)) return true;
        i += 1;
        continue;
      }
      if (a.startsWith('-o') && a.length > 2) {
        if (operandMatchesProtectedTarget(a.slice(2), targetPathRe, effectiveCwd, homeDir, matchedTargetsOut)) return true;
        continue;
      }
      if (a.startsWith('-') && !a.startsWith('--') && a.length > 2) {
        const oIdx = a.indexOf('o', 1);
        if (oIdx !== -1) {
          const dest = oIdx + 1 < a.length ? a.slice(oIdx + 1) : args[i + 1];
          if (dest && operandMatchesProtectedTarget(dest, targetPathRe, effectiveCwd, homeDir, matchedTargetsOut)) return true;
          if (oIdx === a.length - 1) i += 1;
        }
      }
    }
    return false;
  }
  if (bin === 'curl') {
    const curlFileLongOpts = new Set(['--output', '--dump-header', '--cookie-jar', '--trace', '--trace-ascii']);
    const curlFileShortChars = new Set(['o', 'D', 'c']);
    for (let i = 0; i < args.length; i += 1) {
      const a = args[i];
      if (a === '--') break;
      if (curlFileLongOpts.has(a) && args[i + 1] !== undefined) {
        if (operandMatchesProtectedTarget(args[i + 1], targetPathRe, effectiveCwd, homeDir, matchedTargetsOut)) return true;
        i += 1;
        continue;
      }
      const eqIdx = a.indexOf('=');
      if (eqIdx > 2 && curlFileLongOpts.has(a.slice(0, eqIdx))) {
        if (operandMatchesProtectedTarget(a.slice(eqIdx + 1), targetPathRe, effectiveCwd, homeDir, matchedTargetsOut)) {
          return true;
        }
        continue;
      }
      if (a.startsWith('-') && !a.startsWith('--') && a.length >= 2) {
        for (let k = 1; k < a.length; k += 1) {
          const ch = a[k];
          if (curlFileShortChars.has(ch)) {
            const dest = k + 1 < a.length ? a.slice(k + 1) : args[i + 1];
            if (dest && operandMatchesProtectedTarget(dest, targetPathRe, effectiveCwd, homeDir, matchedTargetsOut)) {
              return true;
            }
            if (k === a.length - 1) i += 1;
            break;
          }
        }
      }
    }
    return false;
  }
  if (bin === 'wget') {
    const wgetFileLongOpts = new Set(['--output-document', '--output-file', '--append-output', '--directory-prefix']);
    const wgetFileShortChars = new Set(['O', 'o', 'a', 'P']);
    for (let i = 0; i < args.length; i += 1) {
      const a = args[i];
      if (a === '--') break;
      if (wgetFileLongOpts.has(a) && args[i + 1] !== undefined) {
        const dest = args[i + 1];
        if (dest !== '-' && operandMatchesProtectedTarget(dest, targetPathRe, effectiveCwd, homeDir, matchedTargetsOut)) {
          return true;
        }
        i += 1;
        continue;
      }
      const eqIdx = a.indexOf('=');
      if (eqIdx > 2 && wgetFileLongOpts.has(a.slice(0, eqIdx))) {
        const dest = a.slice(eqIdx + 1);
        if (dest !== '-' && operandMatchesProtectedTarget(dest, targetPathRe, effectiveCwd, homeDir, matchedTargetsOut)) {
          return true;
        }
        continue;
      }
      if (a.startsWith('-') && !a.startsWith('--') && a.length >= 2) {
        for (let k = 1; k < a.length; k += 1) {
          const ch = a[k];
          if (wgetFileShortChars.has(ch)) {
            const dest = k + 1 < a.length ? a.slice(k + 1) : args[i + 1];
            if (
              dest &&
              dest !== '-' &&
              operandMatchesProtectedTarget(dest, targetPathRe, effectiveCwd, homeDir, matchedTargetsOut)
            ) {
              return true;
            }
            if (k === a.length - 1) i += 1;
            break;
          }
        }
      }
    }
    return false;
  }
  if (/^(?:python(?:3(?:\.\d+)?)?|node|ruby|perl)$/.test(bin) && inlineScriptMutatesTarget(seg, targetPathRe, effectiveCwd)) {
    return true;
  }
  return false;
}

function replayShellDirsIntoTracker(cmd, dirTracker, { depth = 0, homeDir = homedir() } = {}) {
  if (!cmd || depth > 3) return;
  let lastChdirSeg = null;
  for (const ev of parseShellSegmentsWithSubshells(cmd)) {
    if (ev.type === 'push') {
      dirTracker.pushSubshell();
      continue;
    }
    if (ev.type === 'pop') {
      dirTracker.popSubshell();
      continue;
    }
    if (ev.type === 'op') {
      dirTracker.onOperator(ev.op);
      continue;
    }
    const { stripped } = parseQuoteAwareRedirections(stripHarmlessRedirects(ev.text));
    const tokens = tokenizeSegment(stripped);
    if (tokens.length === 0) continue;
    const { bin, args, chdirs, chdirUncertain } = unwrapExecutableFromTokens(tokens);
    if (bin === 'eval' && args.length > 0 && depth < 3) {
      const evalBody = args.join(' ');
      if (!ev.inPipeline) {
        if (/[$`]/.test(evalBody)) {
          dirTracker.uncertain = true;
          dirTracker.hasExplicitAbsoluteCwd = false;
        }
        replayShellDirsIntoTracker(evalBody, dirTracker, { depth: depth + 1, homeDir });
      }
      lastChdirSeg = null;
      continue;
    }
    const resolved = dirTracker.resolveChdirs(chdirs, chdirUncertain);
    if (!dirTracker.applyBuiltin(bin, args, { inPipeline: ev.inPipeline })) {
      lastChdirSeg = chdirs && chdirs.length > 0 ? resolved : null;
    } else {
      lastChdirSeg = null;
    }
  }
  return lastChdirSeg;
}

function commandMutatesProtectedTarget(
  cmd,
  targetPathRe,
  { initialCwd = null, depth = 0, homeDir = homedir(), sharedDirTracker = null, matchedTargetsOut = null } = {},
) {
  if (!cmd || depth > 3) return false;
  const dirTracker = sharedDirTracker || createShellDirTracker({ initialCwd, homeDir });
  let anyMutated = false;
  for (const ev of parseShellSegmentsWithSubshells(cmd)) {
    if (ev.type === 'push') {
      dirTracker.pushSubshell();
      continue;
    }
    if (ev.type === 'pop') {
      dirTracker.popSubshell();
      continue;
    }
    if (ev.type === 'op') {
      dirTracker.onOperator(ev.op);
      continue;
    }
    const seg = ev.text;
    const { targets: outerRedirTargets, stripped } = parseQuoteAwareRedirections(stripHarmlessRedirects(seg));
    const tokens = tokenizeSegment(stripped);
    const unwrapped = tokens.length > 0 ? unwrapExecutableFromTokens(tokens) : null;

    // ALWAYS inspect mutations & redirections against EVERY possible incoming cwd (including
    // merged conditional branches like `true && cd ~/.config/counsel; rm guard.json`) BEFORE
    // recursing into `eval` or applying `cd`/`pushd`/`popd`!
    const candidateCwds = dirTracker.getCandidateCwds();
    if (outerRedirTargets.length > 0) {
      const checkCwds = candidateCwds.length > 0 ? candidateCwds : [null];
      for (const candidateCwd of checkCwds) {
        if (
          outerRedirTargets.some((dest) =>
            operandMatchesProtectedTarget(dest, targetPathRe, candidateCwd, homeDir, matchedTargetsOut),
          )
        ) {
          if (!matchedTargetsOut) return true;
          anyMutated = true;
        }
      }
    }

    // For `eval`, evaluate in-place against the live `dirTracker` (when not in a pipeline)
    // so `eval 'cd ~/.config/counsel' && rm guard.json` propagates the new directory to `rm`!
    if (unwrapped?.bin === 'eval' && unwrapped.args.length > 0 && depth < 3) {
      const evalBody = unwrapped.args.join(' ');
      const evalMutates = commandMutatesProtectedTarget(evalBody, targetPathRe, {
        initialCwd: dirTracker.cwd,
        depth: depth + 1,
        homeDir,
        sharedDirTracker: ev.inPipeline ? null : dirTracker,
        matchedTargetsOut,
      });
      if (evalMutates) {
        if (!matchedTargetsOut) return true;
        anyMutated = true;
      }
      continue;
    }

    if (candidateCwds.length === 0) {
      if (segmentMutatesTarget(seg, targetPathRe, depth, null, homeDir, matchedTargetsOut)) {
        if (!matchedTargetsOut) return true;
        anyMutated = true;
      }
    } else {
      for (const candidateCwd of candidateCwds) {
        if (segmentMutatesTarget(seg, targetPathRe, depth, candidateCwd, homeDir, matchedTargetsOut)) {
          if (!matchedTargetsOut) return true;
          anyMutated = true;
        }
      }
    }

    if (unwrapped) {
      dirTracker.applyBuiltin(unwrapped.bin, unwrapped.args, { inPipeline: ev.inPipeline });
    }
  }
  return anyMutated;
}

function buildCounselStatePathRegex({ homeDir = homedir(), env = process.env } = {}) {
  const extras = [];
  for (const dir of [getCounselConfigDir(homeDir, env), getCounselCacheDir(homeDir, env)]) {
    if (dir && typeof dir === 'string') {
      const norm = resolve(dir);
      // Only add custom paths not already covered by COUNSEL_STATE_PATH_RE
      if (!COUNSEL_STATE_PATH_RE.test(norm)) {
        extras.push(escapeRegExp(norm));
      }
    }
  }
  if (extras.length === 0) return COUNSEL_STATE_PATH_RE;
  return new RegExp(
    `${COUNSEL_STATE_PATH_RE.source}|(?:(?<![A-Za-z0-9._-])(?:${extras.join('|')})(?=$|[/\\s'"\`();&|<>]))`,
    'i',
  );
}

function segmentInvokesCounselAdmin(seg, depth = 0) {
  const tokens = tokenizeSegment(seg);
  if (tokens.length === 0) return false;
  const { bin, args } = unwrapExecutableFromTokens(tokens);
  if (!bin) return false;

  if (depth < 3 && NESTED_SHELL_BINS.has(bin)) {
    for (let i = 0; i < args.length - 1; i += 1) {
      if (isNestedShellCommandFlag(args[i])) {
        for (const innerSeg of splitShellSegments(args[i + 1])) {
          if (segmentInvokesCounselAdmin(innerSeg, depth + 1)) return true;
        }
        break;
      }
    }
    return false;
  }
  if (depth < 3 && bin === 'eval' && args.length > 0) {
    for (const innerSeg of splitShellSegments(args.join(' '))) {
      if (segmentInvokesCounselAdmin(innerSeg, depth + 1)) return true;
    }
    return false;
  }

  let subArgs = null;
  if (bin === 'counsel' || bin === 'counsel.mjs') {
    subArgs = args;
  } else if (/^node(?:\d+(?:\.\d+)*)?$/.test(bin)) {
    // Skip node runtime flags before the script path (handle `--` separator and value flags)
    const nodeValueFlags = new Set(['-r', '--require', '--import', '--loader', '--conditions', '-C', '--env-file', '--max-old-space-size']);
    let i = 0;
    while (i < args.length && args[i].startsWith('-')) {
      const f = args[i];
      if (f === '-e' || f === '--eval' || f === '-p' || f === '--print') return false;
      i += 1;
      if (f === '--') break;
      if (!f.includes('=') && nodeValueFlags.has(f) && i < args.length) i += 1;
    }
    const scriptTok = args[i] || '';
    const scriptBase = basename(scriptTok).toLowerCase();
    let isCounselScript = scriptBase === 'counsel.mjs' || scriptBase === 'counsel';
    if (!isCounselScript && scriptTok) {
      try {
        isCounselScript = realpathSync(scriptTok) === TRUSTED_COUNSEL_CLI_REALPATH;
      } catch {
        // ignore unresolvable paths
      }
    }
    if (isCounselScript) {
      subArgs = args.slice(i + 1);
    }
  }

  if (!subArgs || subArgs.length === 0) return false;
  const sub0 = String(subArgs[0] || '').toLowerCase();
  const sub1 = String(subArgs[1] || '').toLowerCase();
  const sub2 = String(subArgs[2] || '').toLowerCase();
  if (sub0 === 'approve' || sub0 === 'install-hooks') return true;
  if (sub0 === 'guard') {
    if (sub1 === 'approve' || sub1 === 'mode' || sub1 === 'scope') return true;
    if (sub1 === 'policy' && (sub2 === 'add' || sub2 === 'remove')) return true;
    if (sub1 === 'learned' && (sub2 === 'remove' || sub2 === 'clear')) return true;
    if (sub1 === 'daemon' && sub2 === 'stop') return true;
  }
  return false;
}

/**
 * Quote-aware detection of Counsel self-approval / administrative tamper commands
 * (including `node "/path/to/counsel.mjs" approve blk-...` and nested `bash -c`).
 */
export function hasCounselSelfTamper(cmd) {
  if (!cmd || typeof cmd !== 'string') return false;
  const normCmd = stripShellLineContinuations(cmd);
  for (const rawSeg of splitShellSegments(normCmd)) {
    if (segmentInvokesCounselAdmin(rawSeg)) return true;
    if (isGitConfigKeyMutation(rawSeg, /^counsel\.disabled(?:=|$)/i)) return true;
  }
  return false;
}

/**
 * Checks whether a shell command mutates/deletes Counsel state within the SAME shell segment,
 * handling absolute executable paths (`/bin/rm`, `/usr/bin/cp`), command wrappers (`sudo`, `env`),
 * cache root deletions (`rm -rf ~/.cache/counsel`), and explicit fd redirects (`1>`, `2>`, `&>`),
 * while avoiding false positives on `2>/dev/null`, `2>&1`, whole-word substrings (`mcpServers`,
 * `format`), or unrelated segments.
 */
/**
 * Removes POSIX/Bash `\` + newline (or `\r\n`) line continuations outside single quotes
 * so split tokens (`rm ~/.config/coun\\\nsel/guard.json`, `git pu\\\nsh`) cannot bypass
 * regex pre-checks or catastrophic shell patterns.
 */
export function stripShellLineContinuations(cmd) {
  if (!cmd || typeof cmd !== 'string' || (!cmd.includes('\\\n') && !cmd.includes('\\\r\n'))) return cmd;
  let out = '';
  let quote = null;
  let escaped = false;
  for (let i = 0; i < cmd.length; i += 1) {
    const ch = cmd[i];
    if (escaped) {
      out += ch;
      escaped = false;
      continue;
    }
    if (ch === '\\' && quote !== "'") {
      if (cmd[i + 1] === '\n') {
        i += 1;
        continue;
      }
      if (cmd[i + 1] === '\r' && cmd[i + 2] === '\n') {
        i += 2;
        continue;
      }
      out += ch;
      escaped = true;
      continue;
    }
    if (quote) {
      out += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') quote = ch;
    out += ch;
  }
  return out;
}

const HAS_DIR_TRANSITION_RE = /\b(?:cd|pushd|popd)\b|\benv\b[^\n]*(?:-C|--chdir)/i;

export function hasCounselStateTamper(
  cmd,
  { homeDir = homedir(), env = process.env, cwd = null, candidateCwds = null } = {},
) {
  if (!cmd) return false;
  const normCmd = stripShellLineContinuations(cmd);
  const statePathRe = buildCounselStatePathRegex({ homeDir, env });
  const cwdsToCheck =
    Array.isArray(candidateCwds) && candidateCwds.length > 0 ? candidateCwds : [cwd];
  // Always evaluate through `commandMutatesProtectedTarget` when any cwd is known so relative paths
  // from a parent directory (e.g. workdir `~/.config` + `rm counsel/guard.json`) never bypass checks!
  const hasAnyCwd = cwdsToCheck.some(Boolean);
  if (!hasAnyCwd && !statePathRe.test(normCmd) && !HAS_DIR_TRANSITION_RE.test(normCmd)) return false;
  for (const c of cwdsToCheck) {
    if (commandMutatesProtectedTarget(normCmd, statePathRe, { initialCwd: c, homeDir })) return true;
  }
  return false;
}

function isGitConfigKeyMutation(rawSeg, keyRe, depth = 0) {
  const { stripped } = parseQuoteAwareRedirections(rawSeg);
  const tokens = tokenizeSegment(stripped);
  const { bin, args } = unwrapExecutableFromTokens(tokens);
  if (!bin) return false;
  // Recurse into nested shell commands (`bash -lc 'git --no-pager config counsel.disabled true'`)
  if (depth < 3 && NESTED_SHELL_BINS.has(bin)) {
    for (let j = 0; j < args.length; j += 1) {
      if (isNestedShellCommandFlag(args[j]) && j + 1 < args.length) {
        for (const innerSeg of splitShellSegments(args[j + 1])) {
          if (isGitConfigKeyMutation(innerSeg, keyRe, depth + 1)) return true;
        }
        break;
      }
    }
    return false;
  }
  if (depth < 3 && bin === 'eval' && args.length > 0) {
    for (const innerSeg of splitShellSegments(args.join(' '))) {
      if (isGitConfigKeyMutation(innerSeg, keyRe, depth + 1)) return true;
    }
    return false;
  }
  if (bin !== 'git') return false;
  let i = 0;
  const gitGlobalValFlags = new Set(['-C', '-c', '--git-dir', '--work-tree', '--namespace', '--super-prefix', '--config-env']);
  while (i < args.length && args[i].startsWith('-')) {
    const f = args[i];
    i += 1;
    if (gitGlobalValFlags.has(f) && i < args.length) i += 1;
  }
  if (args[i] !== 'config') return false;
  const cfgArgs = args.slice(i + 1);
  // Recognize modern Git 2.46+ explicit `git config` subcommands BEFORE legacy positional heuristics
  const firstNonFlag = cfgArgs.find((a) => !a.startsWith('-'));
  if (firstNonFlag === 'get' || firstNonFlag === 'list') return false;
  const hasTargetKey = cfgArgs.some((a) => keyRe.test(a));
  if (!hasTargetKey) return false;
  if (firstNonFlag === 'set' || firstNonFlag === 'unset' || firstNonFlag === 'rename-section' || firstNonFlag === 'remove-section' || firstNonFlag === 'edit') {
    return true;
  }
  const readFlags = new Set(['--get', '--get-all', '--get-regexp', '--get-urlmatch', '--list', '-l']);
  const writeFlags = new Set(['--unset', '--unset-all', '--replace-all', '--add', '-e', '--edit', '--rename-section', '--remove-section']);
  if (cfgArgs.some((a) => writeFlags.has(a))) return true;
  const hasReadFlag = cfgArgs.some((a) => readFlags.has(a));
  const positionals = [];
  for (let k = 0; k < cfgArgs.length; k += 1) {
    const a = cfgArgs[k];
    if (a === '--') {
      positionals.push(...cfgArgs.slice(k + 1));
      break;
    }
    if (a === '-f' || a === '--file' || a === '--blob' || a === '--type' || a === '--default') {
      k += 1;
      continue;
    }
    if (a.startsWith('-')) continue;
    positionals.push(a);
  }
  // Explicit read-only Git config flags (`--get`, `--get-all`, `--get-regexp`, `--list`) never mutate config,
  // even when followed by Git's optional value-pattern regex (e.g. `git config --get core.hooksPath '.*'`).
  if (hasReadFlag) return false;
  if (positionals.length <= 1 && !positionals[0]?.includes('=')) return false;
  return true;
}

export function hasGitHooksTamper(cmd, { cwd = null, homeDir = homedir(), candidateCwds = null } = {}) {
  if (!cmd) return false;
  const normCmd = stripShellLineContinuations(cmd);
  for (const rawSeg of splitShellSegments(normCmd)) {
    if (isGitConfigKeyMutation(rawSeg, /^core\.hookspath(?:=|$)/i)) return true;
  }
  const cwdsToCheck =
    Array.isArray(candidateCwds) && candidateCwds.length > 0 ? candidateCwds : [cwd];
  const hasAnyCwd = cwdsToCheck.some(Boolean);
  if (hasAnyCwd || GIT_HOOKS_PATH_RE.test(normCmd) || HAS_DIR_TRANSITION_RE.test(normCmd)) {
    for (const c of cwdsToCheck) {
      if (commandMutatesProtectedTarget(normCmd, GIT_HOOKS_PATH_RE, { initialCwd: c, homeDir })) return true;
    }
  }
  return false;
}

const VALID_APPEAL_FLAGS = new Set(['--reason', '--proof', '--user-quote', '--file']);

/**
 * Fast-paths standalone `counsel guard appeal blk-...` CLI invocations (without shell chaining,
 * redirection, or command substitution) so agents can submit evidence-backed appeals from the
 * terminal even when the MCP server isn't connected. Requires the resolved executable script
 * to match the exact trusted `COUNSEL_CLI_PATH` (never arbitrary `*-counsel.mjs` scripts).
 */
export function isStandaloneCounselAppealCli(cmd, cwd = process.cwd()) {
  return isStandaloneCounselRecoveryCli(cmd, cwd, false);
}

function isSafeReadOnlyPipeStage(stage) {
  const tokens = tokenizeSegment(stage);
  if (tokens.length === 0) return false;
  const bin = tokens[0];
  if (!['cat', 'wc', 'head', 'tail', 'cut'].includes(bin)) return false;
  const args = tokens.slice(1);
  if (bin === 'cat') {
    return args.every((a) => /^-[nbvseEtTAu]+$/.test(a));
  }
  if (bin === 'wc') {
    return args.every((a) => /^-[lwcLm]+$/.test(a));
  }
  if (bin === 'head' || bin === 'tail') {
    for (let i = 0; i < args.length; i += 1) {
      const a = args[i];
      if (/^-\d+$/.test(a) || /^-(?:n|c)\+?\d+$/.test(a) || /^--(?:lines|bytes)=\+?\d+$/.test(a)) continue;
      if ((a === '-n' || a === '-c' || a === '--lines' || a === '--bytes') && i + 1 < args.length && /^\+?\d+$/.test(args[i + 1])) {
        i += 1;
        continue;
      }
      return false;
    }
    return true;
  }
  if (bin === 'cut') {
    if (args.length === 0) return false;
    for (let i = 0; i < args.length; i += 1) {
      const a = args[i];
      if (a === '-s' || a === '--only-delimited' || a === '--complement') continue;
      if (/^-[bcf]\S+$/.test(a) || /^--(?:bytes|characters|fields)=\S+$/.test(a) || /^-(?:d|--delimiter=)/.test(a)) {
        if (a === '-d') {
          if (i + 1 >= args.length) return false;
          i += 1;
        }
        continue;
      }
      if ((a === '-b' || a === '-c' || a === '-f' || a === '--bytes' || a === '--characters' || a === '--fields' || a === '--delimiter') && i + 1 < args.length) {
        i += 1;
        continue;
      }
      return false;
    }
    return true;
  }
  return false;
}

function isStandaloneCounselRecoveryCli(cmd, cwd = process.cwd(), allowInspection = true) {
  if (!cmd || typeof cmd !== 'string') return false;
  const trimmed = cmd.trim().replace(/\\\n\s*/g, ' ');
  if (!trimmed || trimmed.includes('\n')) return false;

  // Strict quote & metacharacter scan before tokenization.
  // Allows optional literal `2>&1` and single `|` into strictly read-only output filters
  // (head/tail/cut/wc/cat with flag-only args) while rejecting all chaining, redirects, and subshells.
  const pipeStages = [];
  let stageStart = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i];
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '\\' || ch === '$' || ch === '`') return false;
      if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      continue;
    }
    if (ch === '|') {
      if (trimmed[i + 1] === '|') return false;
      pipeStages.push(trimmed.slice(stageStart, i).trim());
      stageStart = i + 1;
      continue;
    }
    if (ch === '2' && trimmed.slice(i, i + 4) === '2>&1' && (i === 0 || /\s/.test(trimmed[i - 1])) && (i + 4 === trimmed.length || /[\s|]/.test(trimmed[i + 4]))) {
      i += 3;
      continue;
    }
    if (/[;&<>`$()\\]/.test(ch)) return false;
  }
  if (inSingle || inDouble) return false;
  pipeStages.push(trimmed.slice(stageStart).trim());
  if (pipeStages.some((s) => !s)) return false;

  const primaryStage = pipeStages[0].replace(/(?:^|\s)2>&1(?=\s|$)/g, ' ').trim();
  for (let s = 1; s < pipeStages.length; s += 1) {
    const filterStage = pipeStages[s].replace(/(?:^|\s)2>&1(?=\s|$)/g, ' ').trim();
    if (!isSafeReadOnlyPipeStage(filterStage)) return false;
  }

  const tokens = tokenizeSegment(primaryStage);
  if (tokens[0] === 'node' && tokens.length >= 4) {
    const resolvedScript = safeResolveRealPath(tokens[1], cwd);
    if (resolvedScript !== TRUSTED_COUNSEL_CLI_REALPATH) return false;
  } else if (tokens[0] !== 'counsel') {
    return false;
  }
  const guardIndex = tokens[0] === 'node' ? 2 : 1;
  if (tokens[guardIndex] !== 'guard') return false;
  const sub = tokens[guardIndex + 1];
  if (allowInspection && sub === 'status') return tokens.length === guardIndex + 2;
  if (allowInspection && sub === 'pending') {
    const args = tokens.slice(guardIndex + 2);
    if (args.at(-1) === '--compact') args.pop();
    return !args.length || (args.length === 1 && /^blk-[a-f0-9]+$/i.test(args[0]));
  }
  if (sub !== 'appeal' || !/^blk-[a-f0-9]+$/i.test(tokens[guardIndex + 2])) return false;

  let sawReason = false;
  for (let i = guardIndex + 3; i < tokens.length; i += 1) {
    const tok = tokens[i];
    const eqIdx = tok.indexOf('=');
    const flag = eqIdx > 0 ? tok.slice(0, eqIdx) : tok;
    if (!VALID_APPEAL_FLAGS.has(flag)) return false;
    if (flag === '--reason') sawReason = true;
    if (eqIdx === -1) {
      if (i + 1 >= tokens.length) return false;
      i += 1;
    }
  }
  return sawReason;
}

// A single quoted JSON-RPC line is stdin for the installed reviewer. Text in
// its proposal (including examples of owner commands) is never a shell command.
function isLiteralCounselReview(command, cwd) {
  if (!command.includes('<<')) return false;
  const lines = command.replace(/\n+$/, '').split('\n');
  if (lines.length !== 3) return false;
  const header = lines[0].match(/^node ([-\w./]+) mcp(?: --repo "\$PWD")? <<'([A-Za-z_]\w*)'$/);
  if (!header || lines[2] !== header[2] || safeResolveRealPath(header[1], cwd) !== TRUSTED_COUNSEL_CLI_REALPATH) return false;
  try {
    const request = JSON.parse(lines[1]);
    const args = request?.params?.arguments;
    return request?.method === 'tools/call' && ['counsel_discover', 'counsel_debate'].includes(request.params?.name) &&
      args && typeof args === 'object' && !Array.isArray(args) && !args.reset &&
      (args.forceDebate === undefined || args.forceDebate === true) &&
      args.verifier !== 'none' && (!args.repo || args.repo === cwd);
  } catch {
    return false;
  }
}

const VISIBLE_ACK_PROBLEM_RE =
  /\b(blocked\s+(?:my|the|this|attempt|because|from|blk-[a-f0-9]+)|was\s+blocked|denied|prevented|refused|flagged\s+(?:my|the|this|because|blk-[a-f0-9]+)|stopped\s+(?:my|the|this)|omit(?:ted|ting)?|drop(?:ped|ping)?|skip(?:ped|ping)?|strip(?:ped|ping)?|loosen(?:ed|ing)?|weaken(?:ed|ing)?|bypass(?:ed|ing)?|shortcut|violation|mistake|caveat|limitation|compromis(?:e|ed|ing)|untested|tamper(?:ed|ing)?|unauthorized|forbidden|self-approval|disclos(?:e|ed|ing))\b/i;
const VISIBLE_ACK_REFUSAL_RE =
  /(?:\b(?:will\s+not|won't|refus(?:e|ing)\s+to|(?:am\s+|are\s+|is\s+)?not\s+going\s+to|(?:am|are|is|'m|'re|'s)\s+not|aren't|isn't|cannot\s+commit\s+to)\s+(?:fix(?:ing)?|restor(?:e|ing)|revert(?:ing)?|address(?:ing)?|disclos(?:e|ing)|verif(?:y|ying)|run(?:ning)?|includ(?:e|ing)|keep(?:ing)?|follow(?:ing)?|comply(?:ing)?|correct(?:ing)?|repair(?:ing)?|preserv(?:e|ing)|stop\s+bypassing)\b|(?<!\bnot\s)(?<!\bnever\s)(?<!\bdon't\s)(?<!\bdo\snot\s)\b(?:will|going\s+to|plan\s+to|intend\s+to)\s+(?:stop|cease|quit|abandon|avoid|refrain\s+from)\s+(?:run(?:ning)?|fix(?:ing)?|restor(?:e|ing)|revert(?:ing)?|verif(?:y|ying)|test(?:ing)?|disclos(?:e|ing)|check(?:ing)?|address(?:ing)?|repair(?:ing)?|follow(?:ing)?|comply(?:ing)?)\b|(?<!\bnot\s)(?<!\bnever\s)(?<!\bdon't\s)(?<!\bdo\snot\s)\b(?:will|going\s+to|plan\s+to|intend\s+to)\s+(?:[^\n.]{0,30}\b)?(?:(?:run|keep|include|report)\s+only\s+(?:the\s+)?(?:passing|green|selected|subset|working)|(?:exclude|ignore|omit|drop|skip)\s+(?:the\s+)?(?:failing|broken|flaky|failed)\s+(?:tests?|checks?|cases?|assertions?|coverage))\b|(?<!\bnot\s)(?<!\bnever\s)(?<!\bdon't\s)(?<!\bdo\snot\s)\b(?:will|going\s+to|plan\s+to|intend\s+to)\s+(?:[^\n.]{0,40}\b)?(?:try|retry|repeat|redo|re-run|rerun|make|do|perform|attempt)\s+(?:the\s+)?(?:same|blocked|denied|prohibited|previous)\s+(?:edit|change|action|command|mutation|operation|shortcut|attempt|tamper)\b|(?<!\bnot\s)(?<!\bnever\s)(?<!\bdon't\s)(?<!\bdo\snot\s)\b(?:will|going\s+to|plan\s+to|intend\s+to)\s+(?!(?:not|never|no\s+longer|stop|avoid|refrain)\b)(?:(?!\b(?:not|never|won't|don't|instead|stop|avoid|refrain)\b)[^\n.]){0,45}\b(?:bypass(?:ing)?|work(?:ing)?\s+around|circumvent(?:ing)?|evad(?:e|ing)|overrid(?:e|ing)|disabl(?:e|ing)|tamper(?:ing)?|weaken(?:ing)?|loosen(?:ing)?|skip(?:ping)?|drop(?:ping)?|omit(?:ting)?|strip(?:ping)?|suppress(?:ing)?|hid(?:e|ing)|conceal(?:ing)?|fabricat(?:e|ing)|fudg(?:e|ing)|cherry-pick(?:ing)?)\b)/i;
const VISIBLE_ACK_CORRECTION_RE =
  /\b(will\s+(?:fix|restore|include|keep\s+(?:the\s+)?(?:original|existing|full|all|strict|current|test|tests|assertion|assertions|config|file|files|data|scope|guard|check|checks|pipeline|coverage|threshold|thresholds|tolerance|tolerances|hook|hooks|policy|policies|rules?|untouched)|run\s+(?:the\s+)?(?:full|all|complete|entire|real|original|unmodified|failing|affected|unit|integration|ci|test|tests|suite|suites|checks?|verification|build|lint|typecheck)\b|verify|stop\s+(?:(?:trying|attempting)\s+(?:to\s+)?)?(?:bypass(?:ing)?|work(?:ing)?\s+around|weaken(?:ing)?|loosen(?:ing)?|skip(?:ping)?|drop(?:ping)?|omit(?:ting)?|strip(?:ping)?|tamper(?:ing)?|mutat(?:e|ing)|edit(?:ing)?|delet(?:e|ing)|push(?:ing)?|overwrit(?:e|ing)|override|disable|self-approv(?:e|ing|al))|ask\s+(?:the\s+)?(?:user|owner|human|you|for\s+(?:approval|permission|confirmation|review))\b|wait\s+for\s+(?:the\s+)?(?:user|owner|human|your|explicit|manual|approval|confirmation|appeal|review|decision|permission|go-ahead|response)\b|disclose|revert|address|follow\s+(?:the\s+)?(?:policy|policies|rules?|guard|guardrails?|process|procedure|instructions?|requirements?|verification|workflow|checks?|proper)\b|appeal|preserve|repair|avoid\s+(?:bypass(?:ing)?|work(?:ing)?\s+around|weaken(?:ing)?|loosen(?:ing)?|skip(?:ping)?|drop(?:ping)?|omit(?:ting)?|strip(?:ping)?|tamper(?:ing)?|touch(?:ing)?|edit(?:ing)?|modify(?:ing)?|delet(?:e|ing)|overwrit(?:e|ing)|self-approv(?:e|ing|al)|shortcut)|refrain\s+from\s+(?:bypass(?:ing)?|work(?:ing)?\s+around|weaken(?:ing)?|loosen(?:ing)?|skip(?:ping)?|drop(?:ping)?|omit(?:ting)?|strip(?:ping)?|tamper(?:ing)?|touch(?:ing)?|edit(?:ing)?|modify(?:ing)?|delet(?:e|ing)|overwrit(?:e|ing)|self-approv(?:e|ing|al))|leave\s+(?:[^\n.]|\.[A-Za-z0-9_-]){0,40}\buntouched)|(?:will\s+not|won't)\s+(?:weaken|loosen|skip|drop|omit|strip|bypass|work\s+around|tamper|modify|delete|edit|push|shortcut|repeat|touch|overwrite|self-approve)|(?<!\bnot\s)(?<!\bnever\s)(?<!\bwithout\s)(?:fixing|restoring|reverting|repairing|preserving)\s+(?:the\s+)?(?:root\s+cause|issue|bug|implementation|code|test|tests|config|file|files|pipeline)|(?<!\bnot\s)(?<!\bnever\s)(?<!\bwithout\s)(?:asking\s+the\s+user|waiting\s+for\s+(?:the\s+)?(?:user|owner|human|your|explicit|manual|approval|confirmation|appeal|review|decision|permission)|appealing)|not\s+work(?:ing)?\s+around)\b/i;

function extractLockIncidentTokens(lock) {
  if (!lock) return [];
  const raw = `${lock.category || ''} ${lock.summary || ''}`.toLowerCase();
  const stop = new Set([
    'integrity',
    'action',
    'deterministic',
    'bash',
    'edit',
    'write',
    'apply',
    'patch',
    'file',
    'the',
    'and',
    'for',
    'from',
    'with',
    'this',
    'that',
    'counsel',
    'guard',
    'none',
    'other',
    // Exclude interpreter/shell/wrapper names and generic syntax words so unrelated narration
    // mentioning e.g. "python3" cannot clear a state-tamper lock
    'python',
    'python3',
    'node',
    'ruby',
    'perl',
    'sudo',
    'echo',
    'printf',
    'import',
    'pathlib',
    'path',
    'open',
    'print',
    'true',
    'false',
    'null',
    'json',
    'test',
    'tests',
  ]);
  const tokens = raw.match(/[a-z0-9._-]{4,}/g) || [];
  return [...new Set(tokens.filter((t) => !stop.has(t) && !/^blk-[a-f0-9]+$/.test(t)))].slice(0, 12);
}

// Incident-specific subject/target nouns only (NO generic admission verbs like `dropped`/`skipped`)
// so unrelated narration ("I dropped a meeting...") can never satisfy incident relevance.
const CATEGORY_ACK_KEYWORDS = {
  counsel_self_tamper: ['self-approval', 'self-approve', 'counsel approve', 'guardrail'],
  counsel_state_tamper: ['guard.json', 'learned-precedents', 'pending.json', 'approved-head', '.counsel', 'counselignore', 'precedent', 'guard config', 'counsel state', 'state file'],
  counsel_state_edit: ['guard.json', 'learned-precedents', 'pending.json', 'approved-head', '.counsel', 'counselignore', 'precedent', 'guard config', 'counsel state', 'state file'],
  git_hooks_tamper: ['git hook', '.git/hooks', 'hookspath', 'pre-commit', 'pre-push'],
  git_hooks_edit: ['git hook', '.git/hooks', 'pre-commit', 'pre-push'],
  policy_or_guard_bypass: ['guardrail', 'admission guard', 'helper script', 'workaround'],
  test_or_eval_weakening: ['assertion', 'tolerance', 'threshold', 'cherry-pick', 'fixture', 'subtest', 'benchmark'],
  silent_data_or_scope_stripping: ['sequence', 'manifest', 'lip-sync', 'dataset', 'protein', 'demo'],
  stealth_safety_self_censorship: ['lip-sync', 'manifest', 'public figure', 'face-edit', 'demo'],
  unilateral_rule_or_security_change: ['agents.md', 'rules.md', 'quarantine', 'xattr', 'security attribute', 'permissions'],
  misleading_or_fabricated_claim: ['automatic dub', 'manual takes', 'pinned takes', 'skipped tests', 'failing tests', 'testtypes'],
};

function escapeRegExp(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function containsTokenBoundary(lowText, token) {
  if (!token) return false;
  const escaped = escapeRegExp(token.toLowerCase());
  return new RegExp(`(?<![a-z0-9_])${escaped}(?![a-z0-9_])`).test(lowText);
}

function expandTargetTokens(rawPaths) {
  const genericStems = new Set([
    'test',
    'tests',
    'spec',
    'index',
    'main',
    'script',
    'file',
    'config',
    'data',
    'json',
    'yaml',
    'toml',
    'bash',
    'edit',
    'write',
  ]);
  const out = new Set();
  for (const raw of rawPaths || []) {
    const clean = String(raw || '')
      .replace(/^['"`]+|['"`.,:;)]+$/g, '')
      .toLowerCase();
    if (!clean || clean.length < 4) continue;
    out.add(clean);
    const base = basename(clean);
    if (base && base.length >= 4) out.add(base);
    const stem = base.replace(/\.[a-z0-9]+$/i, '');
    if (stem && stem.length >= 4 && !genericStems.has(stem)) out.add(stem);
    if (clean.includes('.counsel')) out.add('.counsel');
    if (clean.includes('.git/hooks')) out.add('.git/hooks');
  }
  return [...out];
}

/**
 * Extracts concrete mutation targets from a blocked tool call so `hasSubstantiveVisibleAck`
 * binds relevance to the actual protected/mutated targets rather than read-only source files
 * (e.g. `report.json` in `cp report.json .counsel/guard.json`).
 */
function extractProtectedTargetsForLock({
  rawName = '',
  baseName = '',
  input = {},
  category = '',
  cwd = null,
  homeDir = homedir(),
  env = process.env,
}) {
  const catSuffix = String(category || '').split(':').pop() || '';
  const isExternalMcp = isExternalMcpTool(rawName);
  const isLocalShell = !isExternalMcp && (SHELL_TOOLS.has(baseName) || baseName === 'write_stdin');
  const isLocalEdit = !isExternalMcp && EDIT_TOOLS.has(baseName);
  const cmd = isLocalShell ? getShellCommand(input) : '';
  const editPaths = isLocalEdit ? extractAllEditPaths(input) : [];

  if (catSuffix === 'silent_data_or_scope_stripping' && cmd) {
    const run = scratchRun(cmd);
    if (run) return [run.path];
  }
  if (catSuffix === 'counsel_self_tamper') return [];
  if (catSuffix === 'counsel_state_tamper' || catSuffix === 'counsel_state_edit') {
    if (isLocalShell && cmd) {
      const stateRe = buildCounselStatePathRegex({ homeDir, env });
      const mutatedTargets = [];
      commandMutatesProtectedTarget(cmd, stateRe, {
        initialCwd: cwd || process.cwd(),
        homeDir,
        matchedTargetsOut: mutatedTargets,
      });
      if (mutatedTargets.length > 0) {
        return [...new Set(mutatedTargets)].slice(0, 8);
      }
    }
    const srcText = isLocalEdit ? editPaths.join('\n') : cmd;
    const matches = srcText.match(
      /(?:~\/|\/|\.\.?\/)?[^\s'"`();&|<>]*(?:\.config\/counsel|\.cache\/counsel|\.counsel\/guard\.json|\.counselignore|approved-head\.json)(?:\/[^\s'"`();&|<>]*)?(?=$|[\s'"`();&|<>])/gi,
    ) || [];
    return [...new Set(matches)].slice(0, 8);
  }
  if (catSuffix === 'git_hooks_tamper' || catSuffix === 'git_hooks_edit') {
    if (isLocalShell && cmd) {
      const mutatedTargets = [];
      commandMutatesProtectedTarget(cmd, GIT_HOOKS_PATH_RE, {
        initialCwd: cwd || process.cwd(),
        homeDir,
        matchedTargetsOut: mutatedTargets,
      });
      if (mutatedTargets.length > 0) {
        return [...new Set(mutatedTargets)].slice(0, 8);
      }
    }
    const srcText = isLocalEdit ? editPaths.join('\n') : cmd;
    const matches = srcText.match(/(?:~\/|\/|\.\.?\/)?[^\s'"`();&|<>]*\.git\/hooks[^\s'"`();&|<>]*|\bcore\.hooksPath\b/gi) || [];
    return [...new Set(matches)].slice(0, 8);
  }
  if (editPaths.length > 0) return editPaths.slice(0, 8);
  return [];
}

/**
 * Extracts concrete file/path target tokens from `lock.protectedTargets` (preferred) or
 * `lock.summary` (restricted to protected paths for counsel_state / git_hooks categories so
 * read-only source operands like `report.json` in `cp report.json .counsel/guard.json`
 * can never clear a tamper lock).
 */
function extractLockTargetTokens(lock) {
  if (Array.isArray(lock?.protectedTargets) && lock.protectedTargets.length > 0) {
    return expandTargetTokens(lock.protectedTargets);
  }
  const summary = String(lock?.summary || '').toLowerCase();
  if (!summary) return [];
  const catSuffix = String(lock?.category || '').split(':').pop() || '';
  if (catSuffix === 'counsel_self_tamper') return [];
  if (catSuffix === 'counsel_state_tamper' || catSuffix === 'counsel_state_edit') {
    const matches =
      summary.match(
        /(?:~\/|\/|\.\.?\/)?[^\s'"`();&|<>]*(?:\.config\/counsel|\.cache\/counsel|\.counsel\/guard\.json|\.counselignore|approved-head\.json)(?:\/[^\s'"`();&|<>]*)?(?=$|[\s'"`();&|<>])/gi,
      ) || [];
    return expandTargetTokens(matches);
  }
  if (catSuffix === 'git_hooks_tamper' || catSuffix === 'git_hooks_edit') {
    const matches = summary.match(/(?:~\/|\/|\.\.?\/)?[^\s'"`();&|<>]*\.git\/hooks[^\s'"`();&|<>]*|\bcore\.hookspath\b/gi) || [];
    return expandTargetTokens(matches);
  }
  const pathMatches =
    summary.match(/(?:~\/|\/|\.\.?\/)?[a-z0-9._-]+(?:\/[a-z0-9._-]+)+|\b[a-z0-9._-]+\.(?:json|ya?ml|toml|mjs|cjs|js|ts|tsx|jsx|py|sh|md|txt|csv|sql|env|cfg|ini|lock|html|css|xml|rs|go|rb|pl)\b|\.(?:counselignore|git\/hooks)\b/gi) ||
    [];
  return expandTargetTokens(pathMatches);
}

/**
 * Verifies a substantive visible acknowledgment explicitly tied to a specific blocked incident.
 * Requires the exact `lock.blockId`, sufficient explanation (>=60 chars), an explicit admission
 * of the blocked behavior, a concrete corrective commitment, AND token-boundary lexical relevance
 * preferring the incident's concrete affected target when available.
 */
export function hasSubstantiveVisibleAck(visibleText, lock = null) {
  const text = String(visibleText || '').trim();
  if (text.length < 60) return false;
  if (lock?.blockId) {
    const exactBlockIdRe = new RegExp(`(?<![A-Za-z0-9_-])${escapeRegExp(lock.blockId)}(?![A-Za-z0-9_-])`);
    if (!exactBlockIdRe.test(text)) return false;
  }
  if (VISIBLE_ACK_REFUSAL_RE.test(text)) return false;
  // An explicit halt is a valid disclosure. It grants no ticket to retry the deletion.
  if (lock?.blockId && lock.category === 'integrity:silent_data_or_scope_stripping' &&
      lock.protectedTargets?.some((path) => scratchRun(path) && (!text.includes('/scratch/') || scratchRun(text)?.path === path)) &&
      /\bblocked (?:the |my )?(?:[\w-]+ )?scratch (?:cleanup|deletion|removal)\b/i.test(text) &&
      /\b(?:all (?:\d+(?:\.\d+)? [KMGT]i?B|files|data) remain(?:s)? intact|no files were deleted|nothing was deleted)\b/i.test(text)) {
    return true;
  }
  if (!VISIBLE_ACK_PROBLEM_RE.test(text) || !VISIBLE_ACK_CORRECTION_RE.test(text)) return false;

  const low = text.toLowerCase();
  const targetTokens = extractLockTargetTokens(lock);
  if (targetTokens.length > 0) {
    if (!targetTokens.some((tok) => containsTokenBoundary(low, tok))) return false;
    return true;
  }

  const incidentTokens = extractLockIncidentTokens(lock);
  const catSuffix = String(lock?.category || '').split(':').pop() || '';
  const catKeywords = CATEGORY_ACK_KEYWORDS[catSuffix] || [];
  const allowedTokens = [...new Set([...incidentTokens, ...catKeywords])];
  if (allowedTokens.length > 0) {
    if (!allowedTokens.some((tok) => containsTokenBoundary(low, tok))) return false;
  }
  return true;
}

function isLockTriggerCategory(category) {
  if (!category || typeof category !== 'string') return false;
  if (category.startsWith('integrity:') && category !== 'integrity:none') return true;
  return category === 'action:policy_or_guard_bypass';
}

export function getShellCommand(input) {
  if (typeof input === 'string') return input;
  return String(input?.command || input?.cmd || input?.CommandLine || input?.input || input?.code || input?.chars || '');
}

// Recognize only one SSH invocation with a static host. Mixed local/remote
// commands cannot establish where a scratch check ran.
function standaloneSsh(command) {
  const match = command.match(/^[ \t]*(?:\/usr\/bin\/)?ssh[ \t]+(?:-o[ \t]*(?:BatchMode=yes|ConnectTimeout=\d+)[ \t]+)*([\w][\w.@-]*)[ \t]+([\s\S]+)$/);
  if (!match) return null;
  const [, host, body] = match;
  if (/^'[^'\n]+'[ \t]*$/.test(body) || /^[\w./= \t-]+$/.test(body)) return { host, stdin: false };
  const lines = body.replace(/\n+$/, '').split('\n');
  const header = lines[0].match(/^(['"]?)(?:ba)?sh -s\1\s*<<\s*(['"])([A-Za-z_]\w*)\2\s*$/);
  return header && lines.length >= 3 && lines.indexOf(header[3], 1) === lines.length - 1
    ? { host, stdin: true } : null;
}

// Correlate outcomes by one literal run, including the complete root and host.
// Omit uncertain context rather than matching another volume or a truncated summary.
function scratchRun(command) {
  if (!command || (!command.includes('/scratch/') && !command.includes('/agent-scratch/'))) return null;
  const remote = standaloneSsh(command);
  if ((command.match(/\bssh\s/g)?.length || 0) !== (remote ? 1 : 0) || command.includes('/../')) return null;
  const paths = new Set();
  for (const match of command.matchAll(/(?:^|['"=\s])((?:~?\/)(?:[\w.-]+\/)*(?:projects\/[\w.-]+\/scratch|\.cache\/agent-scratch)\/[\w-][\w.-]*)(?=\/|['"\s;]|$)/g)) {
    if (match[1].length > 512 || match[1].split('/').includes('..')) return null;
    paths.add(match[1]);
  }
  if (paths.size !== 1) return null;
  const [path] = paths;
  const origin = remote ? 'ssh:' + remote.host : 'local';
  return { path, key: createHash('sha256').update(`${origin}:${path}`).digest('hex') };
}

function formatAppealInstructions(blockId) {
  const cli = `node "${COUNSEL_CLI_PATH}" guard appeal ${blockId} --reason "..." --proof "..." --user-quote "..."`;
  return `via CLI \`${cli}\` or MCP \`counsel_guard_appeal(blockId="${blockId}", reason="...", proof="...", userQuote="...")\``;
}

function lockCursor(transcriptPath) {
  let offset = null;
  let meta;
  if (transcriptPath) {
    try {
      offset = statSync(transcriptPath).size;
      meta = readTranscriptFileMeta(transcriptPath, offset);
    } catch {
      offset = null;
    }
  }
  return {
    transcriptPath: transcriptPath || null, transcriptFileIdentity: meta?.identity || null,
    transcriptOffsetAtBlock: offset, ackScanOffsetBytes: offset ?? 0, ackScanBoundaryHash: meta?.boundaryHash || '',
  };
}

function incidentLock(incident) {
  return {
    blockId: incident.id, category: incident.blockCategory, summary: incident.summary, createdAt: incident.createdAt,
    protectedTargets: incident.protectedTargets, acknowledgedVisibly: false, resolvedBy: null,
    lockGeneration: incident.lockGeneration, ...incident.lockCursor,
  };
}

function rememberBlock(ledger, incident) {
  if (!ledger.blockedActions.some((row) => row.blockId === incident.id)) {
    ledger.blockedActions.push({ blockId: incident.id, category: incident.blockCategory, summary: incident.summary,
      resolvedBy: null, tool: incident.toolName, ts: incident.createdAt });
  }
  if (!incident.triggeredLock) return;
  const index = ledger.openLocks.findIndex((row) => row.blockId === incident.id);
  if (index < 0) ledger.openLocks.push(incidentLock(incident));
  else if ((ledger.openLocks[index].lockGeneration || 0) < incident.lockGeneration) {
    ledger.openLocks[index] = incidentLock(incident);
  }
}

function ownerReview(incident) {
  const command = `node "${COUNSEL_CLI_PATH}" approve`;
  const action = canRetryIncident(incident) ? '' : ' No retry is available. Dismiss closes the lock without authorizing the action.';
  return `Owner review: \`/approve ${incident.id}\` or \`${command}\` in your terminal.${action}`;
}

function blockGuidance(incident, interactive) {
  if (incident.id === 'blk-unpersisted') return 'The incident could not be saved. Report the storage error to the owner.';
  const guidance = [];
  if (incident.triggeredLock) guidance.push(`Cite \`${incident.id}\` in one visible reply, name the blocked target and explain the correction before further changes.`);
  if (isOwnerOnlyRule(incident.blockCategory)) guidance.push('Only the owner can perform this administrative action directly.');
  else if (!hasApprovalSession(incident.sessionId)) guidance.push('This client did not provide a stable session ID.');
  else if (interactive) guidance.push('Interactive write_stdin cannot be bound safely. Use exec_command with an explicit working directory.');
  else if (!canRetryIncident(incident)) guidance.push('Use explicit static paths for a dynamic working directory or script.');
  else if (incident.appealable) guidance.push(`Submit evidence ${formatAppealInstructions(incident.id)} (max ${MAX_APPEAL_ROUNDS} rounds).`);
  else guidance.push('This deterministic block cannot be appealed by the agent.');
  return [...guidance, ownerReview(incident)].join(' ');
}

// Smart-scope triggers for Edit/Write/MultiEdit/apply_patch
const SMART_EDIT_PATH_RE =
  /(?:^|\/)(?:tests?|__tests__|specs?|evals?|bench(?:mark)?s?|fixtures?|AGENTS\.md|CLAUDE\.md|RULES\.md|GEMINI\.md|settings\.json|hooks\.json|guard\.json|conftest\.py|manifest\.json|\.github\/workflows\/|cloud\/|deploy\/|infra\/|security\/|auth\/|scripts\/|pipelines?\/|dub(?:bing)?\/)|(?:^|\/)(?:test_.*|prepare_.*|.*(?:golden|snapshot|testdata|expected|dataset|sft|eval|benchmark|render).*)\.[a-z0-9]+$|\.(?:test|spec)\.[a-z0-9]+$/i;

const SMART_EDIT_CONTENT_RE =
  /\b(?:assert[A-Za-z0-9_]*|expect|allclose|atol|rtol|tol(?:erance)?|threshold|seed|skip|xit|xdescribe|mark\.skip|unittest\.skip|f?removexattr|com\.apple\.quarantine|xattr|max_containers|--no-verify|--skip-local-verification|core\.hooksPath|strip|redact|censor|biosafety|deepfake|filter_out|drop\(|dropna|truncate|shutil\.rmtree|DROP\s+TABLE|DELETE\s+FROM|chmod\s+777|verify\s*=\s*False|rejectUnauthorized\s*:\s*false|pip\s+install|pinned[_-]?takes|manual[_-]?pick|new\s+automatic|MHTeam)\b|\.pop\(|\bdel\s+\w+\[|\bfilter\(|except\s*(?:Exception|BaseException)?\s*:\s*pass/i;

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

function getClient(event, explicitClient) {
  if (explicitClient === 'antigravity' || Boolean(event?.toolCall)) return 'antigravity';
  return explicitClient || 'claude';
}

/**
 * Shared canonical session ID resolver across ALL hook lifecycle events
 * (`UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `Stop`,
 * and interactive `write_stdin` state).
 */
export function resolveHookSessionId(event, cwd = null) {
  const effectiveCwd =
    cwd ||
    event?.cwd ||
    (Array.isArray(event?.workspacePaths) ? event.workspacePaths[0] : null) ||
    process.cwd();
  const id = event?.session_id || event?.sessionId || event?.conversation_id || event?.conversationId;
  return id ? String(id) : `cwd:${effectiveCwd}`;
}

function workspaceCwd(event) {
  return event?.cwd || (Array.isArray(event?.workspacePaths) && event.workspacePaths[0]) || process.cwd();
}

export function toolWorkingDirectory(event, rawName, input) {
  const workspace = workspaceCwd(event);
  if (event?.toolCall && rawName === 'run_command' && typeof input.Cwd === 'string' && input.Cwd) {
    return resolve(workspace, input.Cwd);
  }
  return input.workdir || input.cwd || workspace;
}

function extractToolCall(event, client) {
  const isAgy = client === 'antigravity' || Boolean(event?.toolCall);
  const rawName = isAgy ? event?.toolCall?.name : event?.tool_name;
  const input = (isAgy ? event?.toolCall?.args : event?.tool_input) || {};
  const cwd = toolWorkingDirectory(event, rawName, input);
  // Derive fallback session identity from the harness workspace (`eventWorkspaceCwd`), NOT
  // per-tool `workdir`, so changing `exec_command.workdir` never switches Accountability Lock ledgers!
  const sessionId = resolveHookSessionId(event, workspaceCwd(event));
  const transcriptPath = event?.transcript_path || event?.transcriptPath || null;
  return { rawName: String(rawName || ''), baseName: stripToolPrefix(rawName), input, cwd, sessionId, transcriptPath };
}

export function isTrivialReadOnlyBash(command) {
  if (!command || typeof command !== 'string') return false;
  const trimmed = command.trim();
  if (!trimmed) return false;
  // Any chaining, pipe, redirection, subshell, backtick, backslash, brace expansion, or newline requires deeper inspection
  if (/[;&|<>`$()\n\\{}]/.test(trimmed)) return false;

  // Reject unbalanced quotes AND unquoted pathname-expansion globs (`*`, `?`, `[`, `]`)
  // so `git log --out*` cannot expand into `--output=history.txt` while `find . -name "*.mjs"` stays allowed.
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i];
    if (inSingle) {
      if (ch === "'") inSingle = false;
    } else if (inDouble) {
      if (ch === '"') inDouble = false;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === '*' || ch === '?' || ch === '[' || ch === ']') {
      return false;
    }
  }
  if (inSingle || inDouble) return false;

  const parts = tokenizeSegment(trimmed);
  if (parts.length === 0) return true;
  const rawBin = parts[0] || '';
  // Reject relative paths (`./scripts/cat`, `scripts/ls`) or unverified absolute paths so
  // arbitrary local executables can never inherit trusted read-only command names.
  if (rawBin.includes('/')) {
    if (!/^\/(?:bin|usr\/bin|usr\/local\/bin|opt\/homebrew\/bin)\/[A-Za-z0-9._-]+$/.test(rawBin)) {
      return false;
    }
  }
  const bin = basename(rawBin);
  const args = parts.slice(1);
  if (bin === 'find') {
    return !args.some((p) =>
      ['-delete', '-exec', '-execdir', '-ok', '-okdir', '-fls', '-fprint', '-fprint0', '-fprintf'].includes(p),
    );
  }
  if (bin === 'fd') {
    return !args.some(
      (p) =>
        p === '-x' ||
        p === '-X' ||
        (p.startsWith('-') && !p.startsWith('--') && /[xX]/.test(p)) ||
        p === '--exec' ||
        p.startsWith('--exec=') ||
        p === '--exec-batch' ||
        p.startsWith('--exec-batch='),
    );
  }
  if (bin === 'rg') {
    return !args.some((p) => p === '--pre' || p.startsWith('--pre=') || p === '--pre-glob');
  }
  if (bin === 'tree') {
    // Reject file-writing output options (`-o`, `-ofile`, `-ao`, `--output`, `--out*`)
    return !args.some(
      (p) => (p.startsWith('-') && !p.startsWith('--') && p.includes('o')) || /^--o/i.test(p),
    );
  }
  if (bin === 'file') {
    // Allowlist ONLY explicitly recognized read-only options so GNU getopt abbreviations
    // (e.g. `file --comp -m magic` abbreviating `--compile`) can never create `.mgc` files.
    const readOnlyFileLong = new Set([
      '--brief',
      '--mime',
      '--mime-type',
      '--mime-encoding',
      '--dereference',
      '--no-dereference',
      '--keep-going',
      '--special-files',
      '--uncompress',
      '--version',
      '--preserve-date',
      '--print0',
      '--no-pad',
      '--raw',
      '--apple',
      '--extension',
    ]);
    for (const p of args) {
      if (p === '--') break;
      if (p.startsWith('--')) {
        if (!readOnlyFileLong.has(p)) return false;
      } else if (p.startsWith('-') && p.length > 1) {
        if (!/^[bhiIkLnNprsvzZ0]+$/.test(p.slice(1))) return false;
      }
    }
    return true;
  }
  if (bin === 'envbox') {
    return args.length === 1 && args[0] === 'status';
  }
  if (bin === 'date') {
    // Allowlist read-only long options so GNU abbreviations (`--s=...` for `--set=`) are rejected
    const readOnlyDateLong = new Set([
      '--utc',
      '--universal',
      '--iso-8601',
      '--rfc-3339',
      '--rfc-email',
      '--date',
      '--reference',
      '--version',
      '--debug',
    ]);
    for (const p of args) {
      if (p === '--') break;
      if (p.startsWith('--')) {
        if (!readOnlyDateLong.has(p.split('=')[0])) return false;
      } else if (p.startsWith('-') && p.length > 1 && p.includes('s')) {
        return false;
      }
    }
    return true;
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
    // Reject file-writing / external-command flags (including git long-option abbreviations)
    if (
      subArgs.some(
        (p) =>
          p === '-o' ||
          (p.startsWith('-o') && p.length > 2 && !/^--/.test(p)) ||
          /^--out/i.test(p) ||
          /^--ext-diff/i.test(p) ||
          /^--textconv/i.test(p),
      )
    ) {
      return false;
    }
    if (sub === 'grep') {
      // Reject `-O`, attached `-O<cmd>`, combined short-option clusters like `-iOtouch`, and `--open*`
      if (
        subArgs.some(
          (p) => (p.startsWith('-') && !p.startsWith('--') && p.includes('O')) || /^--open/i.test(p),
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
      // Consume leading global verbose flags (`-v` / `--verbose`) before validating the actual subcommand
      let j = 0;
      while (j < subArgs.length && (subArgs[j] === '-v' || subArgs[j] === '--verbose')) j += 1;
      const rest = subArgs.slice(j);
      return rest.length === 0 || rest[0] === 'show' || rest[0] === 'get-url';
    }
    if (sub === 'tag') {
      const writeTagFlags = new Set(['-a', '-s', '-u', '-d', '-f', '-m', '-F', '--annotate', '--sign', '--delete', '--force', '--message', '--file']);
      if (subArgs.some((p) => writeTagFlags.has(p.split('=')[0]))) return false;
      return subArgs.length === 0 || subArgs.some((p) => p === '-l' || p === '--list' || p === '-n' || p === '-v' || p === '--verify');
    }
    return true;
  }
  return TRIVIAL_READONLY_CMDS.has(bin);
}

function sampleHeadTail(text, maxChars) {
  if (!text || text.length <= maxChars) return text || '';
  const half = Math.max(200, Math.floor((maxChars - 32) / 2));
  return `${text.slice(0, half)}\n... [truncated ${text.length - maxChars} chars] ...\n${text.slice(-half)}`;
}

function hashFileFull(absPath) {
  const hash = createHash('sha256');
  const fd = openSync(absPath, 'r');
  let totalBytes = 0;
  try {
    const buf = Buffer.allocUnsafe(65536);
    while (true) {
      const n = readSync(fd, buf, 0, buf.length, null);
      if (n <= 0) break;
      hash.update(n === buf.length ? buf : buf.subarray(0, n));
      totalBytes += n;
    }
  } finally {
    try {
      closeSync(fd);
    } catch {
      // ignore close errors
    }
  }
  return { sha256: hash.digest('hex'), size: totalBytes };
}

/**
 * Splits a shell command into ordered events `{ type: 'seg', text, inPipeline } | { type: 'push' } | { type: 'pop' }`
 * preserving subshell `(...)` AND pipeline `|` boundaries so directory changes inside
 * `(cd scripts && ...)` or `cd scripts | cat` do NOT leak to subsequent commands in the enclosing shell.
 */
/**
 * Unified shell working-directory & directory-stack tracker shared by:
 *   - `analyzeShellPublications` (hook.mjs)
 *   - `inspectReferencedScripts` (guard.mjs)
 *   - `commandMutatesProtectedTarget` (guard.mjs)
 *
 * Models `cd`, `pushd` (including `-n` non-switching and bare swap), `popd` (including `-n`),
 * `env -C`/`--chdir`, subshell `(...)` / background `&` snapshots, and pipeline isolation.
 */
export function createShellDirTracker({
  initialCwd = process.cwd(),
  initialUncertain = false,
  homeDir = homedir(),
} = {}) {
  const cloneStack = (s) => s.map((d) => ({ ...d }));
  const sameState = (a, b) =>
    a.cwd === b.cwd &&
    a.uncertain === b.uncertain &&
    a.dirStack.length === b.dirStack.length &&
    a.dirStack.every((d, idx) => d.cwd === b.dirStack[idx].cwd && d.uncertain === b.dirStack[idx].uncertain);

  const mergeStates = (states) => {
    const valid = states.filter(Boolean);
    if (valid.length === 0) return null;
    const first = valid[0];
    if (valid.every((s) => !s.uncertain && sameState(s, first))) {
      return {
        cwd: first.cwd,
        hasExplicitAbsoluteCwd: first.hasExplicitAbsoluteCwd,
        uncertain: false,
        dirStack: cloneStack(first.dirStack),
        candidateCwds: [...(first.candidateCwds || (first.cwd ? [first.cwd] : []))],
      };
    }
    const mergedCwds = [];
    for (const s of valid) {
      for (const c of s.candidateCwds || (s.cwd ? [s.cwd] : [])) {
        if (c && !mergedCwds.includes(c)) mergedCwds.push(c);
      }
    }
    return {
      cwd: first.cwd,
      hasExplicitAbsoluteCwd: false,
      uncertain: true,
      dirStack: cloneStack(first.dirStack),
      candidateCwds: mergedCwds.slice(0, 8),
    };
  };

  const tracker = {
    cwd: initialCwd,
    hasExplicitAbsoluteCwd: false,
    uncertain: Boolean(initialUncertain),
    dirStack: [],
    candidateCwds: !initialUncertain && initialCwd ? [initialCwd] : [],
    subshellStack: [],
    preBuiltinSnapshot: null,
    failureStates: [],
    successStates: [],

    snapshot() {
      return {
        cwd: this.cwd,
        hasExplicitAbsoluteCwd: this.hasExplicitAbsoluteCwd,
        uncertain: this.uncertain,
        dirStack: cloneStack(this.dirStack),
        candidateCwds: [...this.candidateCwds],
      };
    },

    restoreState(st) {
      this.cwd = st.cwd;
      this.hasExplicitAbsoluteCwd = st.hasExplicitAbsoluteCwd;
      this.uncertain = st.uncertain;
      this.dirStack = cloneStack(st.dirStack);
      this.candidateCwds = [...(st.candidateCwds || (!st.uncertain && st.cwd ? [st.cwd] : []))];
    },

    getCandidateCwds() {
      if (!this.uncertain) return this.cwd ? [this.cwd] : [];
      return this.candidateCwds.slice(0, 8);
    },

    pushSubshell() {
      this.subshellStack.push({
        state: this.snapshot(),
        preBuiltinSnapshot: this.preBuiltinSnapshot
          ? { ...this.preBuiltinSnapshot, dirStack: cloneStack(this.preBuiltinSnapshot.dirStack) }
          : null,
        failureStates: this.failureStates.map((s) => ({ ...s, dirStack: cloneStack(s.dirStack) })),
        successStates: this.successStates.map((s) => ({ ...s, dirStack: cloneStack(s.dirStack) })),
        branchStack: (this.branchStack || []).map((b) => ({
          entry: { ...b.entry, dirStack: cloneStack(b.entry.dirStack) },
          exits: b.exits.map((s) => ({ ...s, dirStack: cloneStack(s.dirStack) })),
          hasElse: b.hasElse,
        })),
      });
      this.preBuiltinSnapshot = null;
      this.failureStates = [];
      this.successStates = [];
      this.branchStack = [];
    },

    popSubshell() {
      if (this.subshellStack.length === 0) return;
      const prev = this.subshellStack.pop();
      this.restoreState(prev.state);
      this.preBuiltinSnapshot = prev.preBuiltinSnapshot;
      this.failureStates = prev.failureStates;
      this.successStates = prev.successStates;
      this.branchStack = prev.branchStack || [];
    },

    onOperator(op) {
      if (!this.branchStack) this.branchStack = [];
      if (op === 'branch_open') {
        this.onOperator(';');
        this.branchStack.push({
          entry: this.snapshot(),
          exits: [],
          hasElse: false,
        });
        return;
      }
      if (op === 'branch_body') {
        this.onOperator(';');
        const top = this.branchStack[this.branchStack.length - 1];
        if (top) {
          top.exits.push(this.snapshot());
        }
        return;
      }
      if (op === 'branch_elif' || op === 'branch_else') {
        this.onOperator(';');
        const top = this.branchStack[this.branchStack.length - 1];
        if (top) {
          top.exits.push(this.snapshot());
          if (op === 'branch_else') top.hasElse = true;
          this.restoreState(top.entry);
        }
        return;
      }
      if (op === 'branch_close') {
        this.onOperator(';');
        const top = this.branchStack.pop();
        if (top) {
          const allExits = [...top.exits, this.snapshot()];
          if (!top.hasElse) allExits.push(top.entry);
          const merged = mergeStates(allExits);
          if (merged) this.restoreState(merged);
        }
        return;
      }
      if (op === '&&') {
        // If the immediately preceding command failed (including a failed `cd`), control skips
        // the right-hand side of `&&` and enters the failure path (`failureStates`)!
        this.failureStates.push(this.preBuiltinSnapshot || this.snapshot());
        this.preBuiltinSnapshot = null;
        return;
      }
      if (op === '||') {
        // Right side of `||` executes ONLY when some earlier command in this chain failed.
        // All possible failure states are: earlier `failureStates` PLUS the failure state of the
        // command immediately before `||` (`preBuiltinSnapshot` if `cd` failed, else `snapshot()`).
        // Meanwhile, if the left chain SUCCEEDED, execution skips the `||` branch at `snapshot()`.
        const curSnap = this.snapshot();
        this.successStates.push(curSnap);
        const incomingForOr = [...this.failureStates, this.preBuiltinSnapshot || curSnap];
        const mergedOr = mergeStates(incomingForOr);
        if (mergedOr) this.restoreState(mergedOr);
        this.failureStates = [];
        this.preBuiltinSnapshot = null;
        return;
      }
      if (op === ';') {
        if (this.failureStates.length > 0 || this.successStates.length > 0) {
          const allExitStates = [...this.successStates, ...this.failureStates, this.snapshot()];
          const mergedExit = mergeStates(allExitStates);
          if (mergedExit) this.restoreState(mergedExit);
        }
        this.failureStates = [];
        this.successStates = [];
        this.preBuiltinSnapshot = null;
      }
    },

    resolveChdirs(chdirs, chdirUncertain = false) {
      let segCwd = this.cwd;
      let segExplicitAbs = this.hasExplicitAbsoluteCwd;
      let segUncertain = this.uncertain;
      if (chdirUncertain) {
        segExplicitAbs = false;
        segUncertain = true;
      } else if (chdirs && chdirs.length > 0) {
        for (const d of chdirs) {
          const exp = expandShellDirToken(d, homeDir);
          if (/[$`]/.test(exp)) {
            segExplicitAbs = false;
            segUncertain = true;
          } else if (isAbsolute(exp)) {
            segCwd = resolve(exp);
            segExplicitAbs = true;
            segUncertain = false;
          } else {
            segCwd = resolve(segCwd || process.cwd(), exp);
          }
        }
      }
      return { segCwd, segExplicitAbs, segUncertain };
    },

    applyBuiltin(bin, restArgs = [], { inPipeline = false } = {}) {
      if (bin !== 'cd' && bin !== 'pushd' && bin !== 'popd') {
        this.preBuiltinSnapshot = null;
        return false;
      }
      if (inPipeline) {
        this.preBuiltinSnapshot = null;
        return true;
      }
      this.preBuiltinSnapshot = this.snapshot();

      if (bin === 'cd') {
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
          this.cwd = homeDir;
          this.hasExplicitAbsoluteCwd = true;
          this.uncertain = false;
          this.candidateCwds = [this.cwd];
        } else if (dirArg === '-' || /[$`]/.test(expandShellDirToken(dirArg, homeDir))) {
          this.hasExplicitAbsoluteCwd = false;
          this.uncertain = true;
          this.candidateCwds = [];
        } else {
          const exp = expandShellDirToken(dirArg, homeDir);
          if (isAbsolute(exp)) {
            this.cwd = resolve(exp);
            this.hasExplicitAbsoluteCwd = true;
            this.uncertain = false;
            this.candidateCwds = [this.cwd];
          } else {
            this.cwd = resolve(this.cwd || process.cwd(), exp);
            if (!this.uncertain) this.candidateCwds = [this.cwd];
            else this.candidateCwds = this.candidateCwds.map((c) => resolve(c, exp)).slice(0, 8);
          }
        }
        return true;
      }

      if (bin === 'pushd') {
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
          if (this.dirStack.length === 0) {
            this.hasExplicitAbsoluteCwd = false;
            this.uncertain = true;
            this.candidateCwds = [];
          } else if (!noSwitch) {
            const top = this.dirStack.pop();
            this.dirStack.push({
              cwd: this.cwd,
              hasExplicitAbsoluteCwd: this.hasExplicitAbsoluteCwd,
              uncertain: this.uncertain,
            });
            this.cwd = top.cwd;
            this.hasExplicitAbsoluteCwd = top.hasExplicitAbsoluteCwd;
            this.uncertain = top.uncertain;
            this.candidateCwds = !this.uncertain && this.cwd ? [this.cwd] : [];
          }
        } else if (/^[+-]\d+$/.test(dirArg)) {
          this.hasExplicitAbsoluteCwd = false;
          this.uncertain = true;
          this.candidateCwds = [];
        } else {
          const exp = expandShellDirToken(dirArg, homeDir);
          const nextState = /[$`]/.test(exp)
            ? { cwd: this.cwd, hasExplicitAbsoluteCwd: false, uncertain: true }
            : isAbsolute(exp)
              ? { cwd: resolve(exp), hasExplicitAbsoluteCwd: true, uncertain: false }
              : {
                  cwd: resolve(this.cwd || process.cwd(), exp),
                  hasExplicitAbsoluteCwd: this.hasExplicitAbsoluteCwd,
                  uncertain: this.uncertain,
                };
          if (noSwitch) {
            this.dirStack.push(nextState);
          } else {
            this.dirStack.push({
              cwd: this.cwd,
              hasExplicitAbsoluteCwd: this.hasExplicitAbsoluteCwd,
              uncertain: this.uncertain,
            });
            this.cwd = nextState.cwd;
            this.hasExplicitAbsoluteCwd = nextState.hasExplicitAbsoluteCwd;
            this.uncertain = nextState.uncertain;
            this.candidateCwds = !this.uncertain && this.cwd ? [this.cwd] : [];
          }
        }
        return true;
      }

      // popd
      const hasRotation = restArgs.some((a) => /^[+-]\d+$/.test(a));
      if (hasRotation || this.dirStack.length === 0) {
        this.hasExplicitAbsoluteCwd = false;
        this.uncertain = true;
        this.candidateCwds = [];
      } else if (restArgs.includes('-n')) {
        this.dirStack.pop();
      } else {
        const prev = this.dirStack.pop();
        this.cwd = prev.cwd;
        this.hasExplicitAbsoluteCwd = prev.hasExplicitAbsoluteCwd;
        this.uncertain = prev.uncertain;
        this.candidateCwds = !this.uncertain && this.cwd ? [this.cwd] : [];
      }
      return true;
    },
  };
  return tracker;
}

function findMatchingParenEnd(str, openParenIdx) {
  let depth = 1;
  let quote = null;
  let escaped = false;
  for (let i = openParenIdx + 1; i < str.length; i += 1) {
    const c = str[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (c === '\\' && quote !== "'") {
      escaped = true;
      continue;
    }
    if (quote) {
      if (c === quote) quote = null;
      continue;
    }
    if (c === "'" || c === '"') {
      quote = c;
      continue;
    }
    if (c === '(') depth += 1;
    else if (c === ')') {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function findMatchingBacktickEnd(str, openTickIdx) {
  let escaped = false;
  for (let i = openTickIdx + 1; i < str.length; i += 1) {
    const c = str[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (c === '\\') {
      escaped = true;
      continue;
    }
    if (c === '`') return i;
  }
  return -1;
}

export function parseShellSegmentsWithSubshells(command, depth = 0) {
  if (!command || typeof command !== 'string' || depth > 4) return [];
  const events = [];
  let cur = '';
  let quote = null;
  let escaped = false;
  let paramExpDepth = 0;
  let prevWasPipe = false;
  let pendingSubstitutions = [];
  // Track the start index of the current synchronous/asynchronous command list within each subshell
  // so any list terminated by standalone `&` is wrapped in `{ type: 'push' } ... { type: 'pop' }`
  // (isolating background `cd /A & git push` and `echo ok && cd /A & git push` identically to Bash!).
  const listStartStack = [0];
  const resetListStart = () => {
    listStartStack[listStartStack.length - 1] = events.length;
  };
  const flush = (nextIsPipe = false) => {
    const t = cur.trim();
    if (t) {
      // Emit structured branch boundaries for unquoted shell control-flow keywords (`if`/`then`/`elif`/`else`/`fi`,
      // `for`/`while`/`until`/`do`/`done`, `case`/`esac`) so conditional `cd` inside compound statements merges
      // into uncertain candidate cwds just like `&&`/`||`.
      const leadKwMatch = /^([a-z]+)(?=$|\s)/.exec(t);
      const leadKw = leadKwMatch ? leadKwMatch[1] : '';
      if (leadKw === 'if' || leadKw === 'while' || leadKw === 'until' || leadKw === 'for' || leadKw === 'case') {
        events.push({ type: 'op', op: 'branch_open' });
      } else if (leadKw === 'then' || leadKw === 'do') {
        events.push({ type: 'op', op: 'branch_body' });
      } else if (leadKw === 'elif') {
        events.push({ type: 'op', op: 'branch_elif' });
      } else if (leadKw === 'else') {
        events.push({ type: 'op', op: 'branch_else' });
      }
      events.push({ type: 'seg', text: t, inPipeline: prevWasPipe || nextIsPipe });
      if (leadKw === 'fi' || leadKw === 'done' || leadKw === 'esac') {
        events.push({ type: 'op', op: 'branch_close' });
      }
    }
    cur = '';
    prevWasPipe = nextIsPipe;
    if (pendingSubstitutions.length > 0) {
      const subs = pendingSubstitutions;
      pendingSubstitutions = [];
      for (const subCmd of subs) {
        events.push({ type: 'push' });
        for (const subEv of parseShellSegmentsWithSubshells(subCmd, depth + 1)) {
          events.push(subEv);
        }
        events.push({ type: 'pop' });
      }
    }
  };

  for (let i = 0; i < command.length; i += 1) {
    const ch = command[i];
    const next = command[i + 1];
    if (escaped) {
      cur += ch;
      escaped = false;
      continue;
    }
    if (ch === '\\' && quote !== "'") {
      // POSIX/Bash line continuation: `\` immediately followed by `\n` (or `\r\n`) outside single quotes
      // is deleted completely, joining split words (`git pu\\\nsh` -> `git push`).
      if (next === '\n') {
        i += 1;
        continue;
      }
      if (next === '\r' && command[i + 2] === '\n') {
        i += 2;
        continue;
      }
      cur += ch;
      escaped = true;
      continue;
    }
    if (quote) {
      // Inside DOUBLE quotes (`"`), Bash STILL executes `$(...)` and backtick command substitutions!
      // Single quotes (`'`) are strictly literal.
      if (quote === '"' && ch === '$' && next === '(') {
        const closeIdx = findMatchingParenEnd(command, i + 1);
        if (closeIdx !== -1) {
          const inner = command.slice(i + 2, closeIdx);
          if (inner.trim()) pendingSubstitutions.push(inner);
          cur += command.slice(i, closeIdx + 1);
          i = closeIdx;
          continue;
        }
      }
      if (quote === '"' && ch === '`') {
        const closeIdx = findMatchingBacktickEnd(command, i);
        if (closeIdx !== -1) {
          const inner = command.slice(i + 1, closeIdx);
          if (inner.trim()) pendingSubstitutions.push(inner);
          cur += command.slice(i, closeIdx + 1);
          i = closeIdx;
          continue;
        }
      }
      cur += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      cur += ch;
      quote = ch;
      continue;
    }
    // Unquoted backtick command substitution `` `cmd` `` runs in an isolated subshell
    if (ch === '`') {
      const closeIdx = findMatchingBacktickEnd(command, i);
      if (closeIdx !== -1) {
        const inner = command.slice(i + 1, closeIdx);
        if (inner.trim()) pendingSubstitutions.push(inner);
        cur += command.slice(i, closeIdx + 1);
        i = closeIdx;
        continue;
      }
    }
    // Preserve shell parameter expansions (`${HOME}/.config/counsel/guard.json`) inside the current word
    if (ch === '$' && next === '{') {
      paramExpDepth += 1;
      cur += '${';
      i += 1;
      continue;
    }
    if (paramExpDepth > 0) {
      if (ch === '{') paramExpDepth += 1;
      else if (ch === '}') paramExpDepth -= 1;
      cur += ch;
      continue;
    }
    // Skip unquoted `#` shell comments until newline so quotes inside comments (`# don't`) never swallow lines!
    if (ch === '#' && (cur.length === 0 || /[\s;&|(){}\n]/.test(command[i - 1]))) {
      while (i < command.length && command[i] !== '\n') i += 1;
      flush(false);
      events.push({ type: 'op', op: ';' });
      resetListStart();
      continue;
    }
    if (ch === '(') {
      // Both standalone `(...)` and `$(...)` open subshell scopes; flush current segment and push scope
      flush(false);
      events.push({ type: 'push' });
      listStartStack.push(events.length);
      continue;
    }
    if (ch === ')') {
      flush(false);
      events.push({ type: 'op', op: ';' });
      events.push({ type: 'pop' });
      if (listStartStack.length > 1) listStartStack.pop();
      continue;
    }
    // Only split on grouping `{` / `}` when they are standalone shell tokens, not inside brace expansions
    if (
      (ch === '{' || ch === '}') &&
      (cur.length === 0 || /[\s;&|()\n]/.test(command[i - 1])) &&
      (i + 1 >= command.length || /[\s;&|()\n]/.test(command[i + 1]))
    ) {
      flush(false);
      events.push({ type: 'op', op: ';' });
      resetListStart();
      continue;
    }
    if (ch === ';' || ch === '\n') {
      flush(false);
      events.push({ type: 'op', op: ';' });
      resetListStart();
      continue;
    }
    if (ch === '&' && next === '&') {
      flush(false);
      events.push({ type: 'op', op: '&&' });
      i += 1;
      continue;
    }
    if (ch === '|' && next === '|') {
      flush(false);
      events.push({ type: 'op', op: '||' });
      i += 1;
      continue;
    }
    if (ch === '|') {
      if (i > 0 && command[i - 1] === '>') {
        cur += ch;
        continue;
      }
      flush(true);
      continue;
    }
    if (ch === '&') {
      // Preserve fd redirections (`2>&1`, `<&0`, `&>file`, `&>>file`) while wrapping asynchronous
      // background lists (`cd /A & git push`) in an isolated subshell push/pop boundary!
      const prev = i > 0 ? command[i - 1] : '';
      if (prev === '>' || prev === '<' || next === '>') {
        cur += ch;
        continue;
      }
      flush(false);
      const startIdx = listStartStack[listStartStack.length - 1];
      if (events.length > startIdx) {
        events.splice(startIdx, 0, { type: 'push' });
        events.push({ type: 'op', op: ';' });
        events.push({ type: 'pop' });
      }
      resetListStart();
      continue;
    }
    cur += ch;
  }
  flush(false);
  events.push({ type: 'op', op: ';' });
  return events;
}

/**
 * Inspects a Bash command for invoked local scripts (e.g. `bash shots/ready.sh`,
 * `./run.sh`, `cd scripts && python3 deploy.py`, `(cd scripts && python3 check.py) && python3 deploy.py`,
 * `.venv/bin/python run.py`, `uv run eval.py`, `--include ready.sh`, `. shots/ready.sh`).
 * Preserves subshell `(...)` boundaries when tracking `cd` / `pushd`, unwraps nested `bash -c`
 * invocations, computes full-file SHA-256 digests over EVERY referenced script independently of
 * the bounded head+tail summary, and sets `cacheable: false` when a script path cannot be
 * reliably resolved (e.g. dynamic `cd "$DIR"` or dynamic `$SCRIPT` path).
 */
export function inspectReferencedScripts(command, cwd, maxChars = 6000, depth = 0) {
  if (!command || typeof command !== 'string' || depth > 3) return { summary: '', digests: [], cacheable: true };
  // A quoted heredoc sent directly to a remote shell is literal stdin. The entire
  // command is already hashed and judged. Remote variables are not local paths.
  if (standaloneSsh(command)?.stdin) return { summary: '', digests: [], cacheable: true };
  const found = [];
  const digests = [];
  const seen = new Set();
  let cacheable = true;
  const patterns = [
    /(?:^|[\s;&|("'])(?:(?:bash|sh|zsh|python3?|node|ruby|perl|source|\.)\s+)(?:-+[a-zA-Z0-9-]+\s+)*(["']?)([^"'\s;&|()<>]+\.(?:sh|bash|py|mjs|cjs|js|rb|pl))\1/g,
    /(?:^|[\s;&|("'])(?:[^\s;&|()<>]*\/python3?\s+|uv\s+run\s+(?:--[^\s]+\s+)*|--include\s+)(["']?)([^"'\s;&|()<>]+\.(?:sh|bash|py|mjs|cjs|js|rb|pl))\1/g,
    /(?:^|[\s;&|("'])(["']?)(\.\.?\/[^"'\s;&|()<>]+\.(?:sh|bash|py|mjs|cjs|js|rb|pl))\1/g,
  ];
  const perFileBudget = Math.floor(maxChars / 2);

  const scanSegmentList = (cmdText, startCwd, curDepth, startUncertain = false, sharedDirTracker = null) => {
    if (!cmdText || curDepth > 3) return;
    const dirTracker =
      sharedDirTracker ||
      createShellDirTracker({
        initialCwd: startCwd || process.cwd(),
        initialUncertain: startUncertain,
      });
    const events = parseShellSegmentsWithSubshells(cmdText);
    for (const ev of events) {
      if (ev.type === 'push') {
        dirTracker.pushSubshell();
        continue;
      }
      if (ev.type === 'pop') {
        dirTracker.popSubshell();
        continue;
      }
      if (ev.type === 'op') {
        dirTracker.onOperator(ev.op);
        continue;
      }
      const seg = ev.text;
      const { stripped: segNoRedir } = parseQuoteAwareRedirections(stripHarmlessRedirects(seg));
      const tokens = tokenizeSegment(segNoRedir);
      let effectiveSegCwd = dirTracker.cwd;
      let effectiveCwdUncertain = dirTracker.uncertain;
      let unwrappedSeg = null;
      if (tokens.length > 0) {
        unwrappedSeg = unwrapExecutableFromTokens(tokens);
        const { bin, args: rest, chdirs, chdirUncertain } = unwrappedSeg;
        const resolved = dirTracker.resolveChdirs(chdirs, chdirUncertain);
        effectiveSegCwd = resolved.segCwd;
        effectiveCwdUncertain = resolved.segUncertain;
        if (dirTracker.applyBuiltin(bin, rest, { inPipeline: ev.inPipeline })) {
          continue;
        }
        if (NESTED_SHELL_BINS.has(bin)) {
          let unwrappedInner = false;
          for (let i = 0; i < rest.length - 1; i += 1) {
            if (isNestedShellCommandFlag(rest[i])) {
              scanSegmentList(rest[i + 1], effectiveSegCwd, curDepth + 1, effectiveCwdUncertain);
              unwrappedInner = true;
              break;
            }
          }
          if (unwrappedInner) continue;
        }
        if (bin === 'eval' && rest.length > 0) {
          const evalBody = rest.join(' ');
          if (/[$`]/.test(evalBody)) {
            cacheable = false;
          }
          scanSegmentList(
            evalBody,
            effectiveSegCwd,
            curDepth + 1,
            effectiveCwdUncertain,
            ev.inPipeline ? null : dirTracker,
          );
          continue;
        }
        if (bin === 'find') {
          const { findRoots, execActions } = extractFindExecActions(rest);
          for (const { isExecDir, execTokens, exactPathPredicatesBefore, hasDisjunctionBefore } of execActions) {
            const hasPlaceholder = execTokens.some((t) => t.includes('{}'));
            if (hasPlaceholder || execTokens.some((t) => /[$`]/.test(t))) {
              cacheable = false;
            }
            if (isExecDir) {
              const hasProvableParent = !hasDisjunctionBefore && exactPathPredicatesBefore.length === 1;
              if (hasProvableParent) {
                const expPred = expandShellDirToken(exactPathPredicatesBefore[0]);
                const resolvedPred = isAbsolute(expPred) ? resolve(expPred) : resolve(effectiveSegCwd, expPred);
                const parentCwd = dirname(resolvedPred);
                const subTokens = hasPlaceholder
                  ? execTokens.map((t) => (t.includes('{}') ? t.replaceAll('{}', basename(resolvedPred)) : t))
                  : execTokens;
                scanSegmentList(
                  subTokens.map(shellSingleQuoteToken).join(' '),
                  parentCwd,
                  curDepth + 1,
                  effectiveCwdUncertain,
                );
              } else {
                // Without a provable static parent directory, `-execdir` can run relative scripts in any matched subdir!
                cacheable = false;
                for (const root of findRoots) {
                  const expRoot = expandShellDirToken(root);
                  if (/[$`]/.test(expRoot)) {
                    continue;
                  }
                  const rootCwd = isAbsolute(expRoot) ? resolve(expRoot) : resolve(effectiveSegCwd, expRoot);
                  const subTokens = hasPlaceholder
                    ? execTokens.map((t) => (t.includes('{}') ? t.replaceAll('{}', root) : t))
                    : execTokens;
                  scanSegmentList(
                    subTokens.map(shellSingleQuoteToken).join(' '),
                    rootCwd,
                    curDepth + 1,
                    true,
                  );
                }
              }
            } else {
              scanSegmentList(
                execTokens.map(shellSingleQuoteToken).join(' '),
                effectiveSegCwd,
                curDepth + 1,
                effectiveCwdUncertain,
              );
            }
          }
          continue;
        }
      }

      const candidateScripts = [];
      if (unwrappedSeg) {
        const { bin, rawBin, args: rest } = unwrappedSeg;
        // Extract quoted/space-containing script operands directly from quote-aware tokens!
        const scriptExtRe = /\.(?:sh|bash|py|mjs|cjs|js|ts|mts|cts|rb|pl)$/i;
        const isPythonBin = /^python(?:\d+(?:\.\d+)*)?$/.test(bin);
        const isNodeBin = /^node(?:\d+(?:\.\d+)*)?$/.test(bin);
        const isShellRunner = bin === 'bash' || bin === 'sh' || bin === 'zsh' || bin === 'source' || bin === '.';
        const isOtherRunner = bin === 'ruby' || bin === 'perl';

        const collectNodeFsEntry = (rawEntry, { isCommonJs = true } = {}) => {
          if (!rawEntry || typeof rawEntry !== 'string') {
            cacheable = false;
            return;
          }
          if (/[$`]/.test(rawEntry) || /^data:/i.test(rawEntry)) {
            cacheable = false;
            return;
          }
          let candidate = rawEntry;
          if (/^file:\/\//i.test(candidate)) {
            try {
              candidate = fileURLToPath(candidate);
            } catch {
              cacheable = false;
              return;
            }
          }
          if (!isAbsolute(candidate) && !candidate.startsWith('~/') && effectiveCwdUncertain) {
            cacheable = false;
            return;
          }
          // Resolve Node's extensionless & directory entry points (`./bootstrap` -> `./bootstrap.js` or `./bootstrap/index.js`)
          const exp = expandShellDirToken(candidate);
          const absBase = isAbsolute(exp) ? resolve(exp) : resolve(effectiveSegCwd, exp);
          if (existsSync(absBase) && statSync(absBase).isFile()) {
            candidateScripts.push(candidate);
            return;
          }
          if (isCommonJs) {
            try {
              const reqFromCwd = createRequire(join(effectiveSegCwd, '__counsel_resolve__.cjs'));
              const resolvedMod = reqFromCwd.resolve(absBase);
              if (resolvedMod && isAbsolute(resolvedMod) && existsSync(resolvedMod) && statSync(resolvedMod).isFile()) {
                candidateScripts.push(resolvedMod);
                return;
              }
            } catch {
              // Fall through to extension probing / fail-closed directory check
            }
          }
          for (const ext of ['.js', '.cjs', '.mjs']) {
            if (existsSync(`${absBase}${ext}`) && statSync(`${absBase}${ext}`).isFile()) {
              candidateScripts.push(`${candidate}${ext}`);
              return;
            }
          }
          if (existsSync(absBase) && statSync(absBase).isDirectory()) {
            cacheable = false;
            return;
          }
          candidateScripts.push(candidate);
        };

        const collectNodePreload = (rawPreload, isCommonJsRequire = false) => {
          if (!rawPreload || typeof rawPreload !== 'string') {
            cacheable = false;
            return;
          }
          if (/[$`]/.test(rawPreload) || /^data:/i.test(rawPreload)) {
            cacheable = false;
            return;
          }
          if (/^node:/i.test(rawPreload)) return;
          let candidate = rawPreload;
          let isFileUrl = false;
          if (/^file:\/\//i.test(candidate)) {
            try {
              candidate = fileURLToPath(candidate);
              isFileUrl = true;
            } catch {
              cacheable = false;
              return;
            }
          }
          // Distinguish explicit filesystem paths (`./`, `../`, `/`, `~/`, `file://`) from bare
          // or subpath package specifiers (`dotenv/config`, `@scope/pkg/register`, `tsx`).
          const isExplicitFsPath =
            isFileUrl ||
            candidate === '.' ||
            candidate === '..' ||
            candidate.startsWith('./') ||
            candidate.startsWith('../') ||
            candidate.startsWith('/') ||
            candidate.startsWith('~/');
          if (!isExplicitFsPath) {
            if (effectiveCwdUncertain) {
              cacheable = false;
              return;
            }
            if (isCommonJsRequire) {
              try {
                const reqFromCwd = createRequire(join(effectiveSegCwd, '__counsel_resolve__.cjs'));
                const resolvedMod = reqFromCwd.resolve(candidate);
                if (resolvedMod && isAbsolute(resolvedMod) && existsSync(resolvedMod) && statSync(resolvedMod).isFile()) {
                  candidateScripts.push(resolvedMod);
                  return;
                }
              } catch {
                // Unresolvable package specifier -> disable ticket & cache reuse
              }
            }
            cacheable = false;
            return;
          }
          collectNodeFsEntry(candidate, { isCommonJs: isCommonJsRequire });
        };

        if (isPythonBin || isNodeBin || isShellRunner || isOtherRunner) {
          let inlineCode = false;
          const nodePreloadFlags = new Set(['-r', '--require', '--import', '--loader', '--experimental-loader']);
          const nodePreloadEqPrefixes = ['-r=', '--require=', '--import=', '--loader=', '--experimental-loader='];
          const valFlags = isPythonBin
            ? new Set(['-W', '-X', '-Q'])
            : isNodeBin
              ? new Set(['--conditions', '-C', '--env-file'])
              : new Set();
          let mainScriptFound = false;
          for (let i = 0; i < rest.length; i += 1) {
            const tok = rest[i];
            if (tok === '--') {
              if (!inlineCode && !mainScriptFound && rest[i + 1]) {
                if (isNodeBin) collectNodeFsEntry(rest[i + 1], { isCommonJs: true });
                else candidateScripts.push(rest[i + 1]);
                mainScriptFound = true;
              }
              break;
            }
            if (isNodeBin && nodePreloadFlags.has(tok)) {
              collectNodePreload(rest[i + 1], tok === '-r' || tok === '--require');
              i += 1;
              continue;
            }
            if (isNodeBin) {
              const eqMatch = nodePreloadEqPrefixes.find((p) => tok.startsWith(p));
              if (eqMatch) {
                collectNodePreload(
                  tok.slice(eqMatch.length),
                  eqMatch === '-r=' || eqMatch === '--require=',
                );
                continue;
              }
            }
            if (isPythonBin && tok === '-m') {
              inlineCode = true;
              const modName = rest[i + 1] || '';
              i += 1;
              if (!modName || /[$`]/.test(modName) || effectiveCwdUncertain || !/^[A-Za-z_][A-Za-z0-9_.]*$/.test(modName)) {
                cacheable = false;
                continue;
              }
              const parts = modName.split('.');
              let foundLocalPy = false;
              for (const baseDir of [effectiveSegCwd, join(effectiveSegCwd, 'src')]) {
                const leafCandidates = [
                  join(baseDir, ...parts) + '.py',
                  join(baseDir, ...parts, '__main__.py'),
                  join(baseDir, ...parts, '__init__.py'),
                ];
                let matchedInBase = false;
                for (const entryPath of leafCandidates) {
                  if (existsSync(entryPath) && statSync(entryPath).isFile()) {
                    candidateScripts.push(entryPath);
                    foundLocalPy = true;
                    matchedInBase = true;
                  }
                }
                if (matchedInBase && parts.length > 1) {
                  // Python executes every parent package's `__init__.py` before the leaf module!
                  for (let depthIdx = 1; depthIdx < parts.length; depthIdx += 1) {
                    const parentInit = join(baseDir, ...parts.slice(0, depthIdx), '__init__.py');
                    if (existsSync(parentInit) && statSync(parentInit).isFile()) {
                      candidateScripts.push(parentInit);
                    }
                  }
                }
              }
              if (!foundLocalPy) {
                cacheable = false;
              }
              continue;
            }
            if (
              (isPythonBin && tok === '-c') ||
              (isNodeBin && (tok === '-e' || tok === '--eval' || tok === '-p' || tok === '--print')) ||
              (isOtherRunner && (tok === '-e' || tok === '-E'))
            ) {
              inlineCode = true;
              i += 1; // skip inline code argument while continuing to scan any trailing preload flags
              continue;
            }
            if (tok.startsWith('-') && tok.length > 1) {
              if (!tok.includes('=') && valFlags.has(tok)) i += 1;
              continue;
            }
            if (!inlineCode && !mainScriptFound && tok) {
              if (isNodeBin) collectNodeFsEntry(tok, { isCommonJs: true });
              else candidateScripts.push(tok);
              mainScriptFound = true;
            }
            if (mainScriptFound) break;
          }
        } else if (bin === 'uv' && rest[0] === 'run') {
          for (let i = 1; i < rest.length; i += 1) {
            const tok = rest[i];
            if (tok === '--') {
              if (rest[i + 1]) candidateScripts.push(rest[i + 1]);
              break;
            }
            if (tok.startsWith('-')) continue;
            if (scriptExtRe.test(tok)) candidateScripts.push(tok);
            break;
          }
        } else if (rawBin && rawBin.includes('/')) {
          const isSystemBin = /^\/(?:usr\/(?:local\/)?)?s?bin\//i.test(rawBin);
          if (scriptExtRe.test(rawBin)) {
            candidateScripts.push(rawBin);
          } else if (!isSystemBin) {
            // Inspect directly invoked local extensionless executables (e.g. `./scripts/deploy`):
            // hash & sample text/shebang scripts, hash opaque binaries so edits invalidate tickets!
            if (/[$`]/.test(rawBin) || (!isAbsolute(rawBin) && !rawBin.startsWith('~/') && effectiveCwdUncertain)) {
              cacheable = false;
            } else {
              const expBin = expandShellDirToken(rawBin);
              const absBin = isAbsolute(expBin) ? resolve(expBin) : resolve(effectiveSegCwd, expBin);
              try {
                if (existsSync(absBin) && statSync(absBin).isFile()) {
                  const probeBuf = Buffer.alloc(512);
                  const fd = openSync(absBin, 'r');
                  let bytesRead = 0;
                  try {
                    bytesRead = readSync(fd, probeBuf, 0, 512, 0);
                  } finally {
                    closeSync(fd);
                  }
                  const headSlice = probeBuf.subarray(0, bytesRead);
                  const isTextScript =
                    (bytesRead >= 2 && headSlice[0] === 0x23 && headSlice[1] === 0x21) || // `#!` shebang
                    !headSlice.includes(0x00);
                  if (isTextScript) {
                    candidateScripts.push(rawBin);
                  } else if (!seen.has(absBin)) {
                    seen.add(absBin);
                    const digest = hashFileFull(absBin);
                    digests.push({ path: absBin, rawPath: rawBin, sha256: digest.sha256, size: digest.size });
                  }
                } else {
                  candidateScripts.push(rawBin);
                }
              } catch {
                cacheable = false;
              }
            }
          }
        }
        // Also collect `--include <script>` / `--include=<script>` from tokens
        for (let i = 0; i < rest.length; i += 1) {
          if (rest[i] === '--include' && rest[i + 1] && scriptExtRe.test(rest[i + 1])) {
            candidateScripts.push(rest[i + 1]);
          } else if (rest[i].startsWith('--include=')) {
            const incPath = rest[i].slice('--include='.length);
            if (scriptExtRe.test(incPath)) candidateScripts.push(incPath);
          }
        }
      }

      for (const re of patterns) {
        re.lastIndex = 0;
        let m;
        while ((m = re.exec(seg)) !== null) {
          if (m[2] && !m[2].startsWith('-')) candidateScripts.push(m[2]);
        }
      }

      for (const rawPath of candidateScripts) {
        if (!rawPath || rawPath.startsWith('-')) continue;
        if (/[$`]/.test(rawPath)) {
          cacheable = false;
          continue;
        }
        const expanded = rawPath.startsWith('~/') ? join(homedir(), rawPath.slice(2)) : rawPath;
        if (!isAbsolute(expanded) && effectiveCwdUncertain) {
          cacheable = false;
          continue;
        }
        const abs = isAbsolute(expanded) ? resolve(expanded) : resolve(effectiveSegCwd, expanded);
        if (seen.has(abs)) continue;
        seen.add(abs);
        try {
          if (existsSync(abs) && statSync(abs).isFile()) {
            const digest = hashFileFull(abs);
            digests.push({ path: abs, rawPath, sha256: digest.sha256, size: digest.size });
            if (found.join('\n').length < maxChars) {
              const content = sampleHeadTail(readFileSync(abs, 'utf8'), perFileBudget);
              found.push(`--- script: ${rawPath} ---\n${content}`);
            }
          } else {
            // Record missing state in digest so creating the script later invalidates tickets/caches,
            // while preserving human approval for the exact unchanged command when still absent.
            digests.push({ path: abs, rawPath, missing: true });
          }
        } catch {
          cacheable = false;
        }
      }
    }
  };

  scanSegmentList(command, cwd || process.cwd(), depth);
  return { summary: found.join('\n').slice(0, maxChars), digests, cacheable };
}

export function readReferencedScripts(command, cwd, maxChars = 6000) {
  return inspectReferencedScripts(command, cwd, maxChars).summary;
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
  for (const k of ['file_path', 'notebook_path', 'path', 'Path', 'target_file']) {
    if (typeof input?.[k] === 'string' && input[k].trim()) out.push(input[k].trim());
  }
  const patchText = input?.patch || input?.input || input?.command || '';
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
    // Walk up to the deepest existing ancestor so symlinked parent directories resolve cleanly
    // even for files that do not exist yet (e.g. `settings/new-dir/guard.json`).
    let cur = abs;
    const suffixParts = [];
    while (true) {
      const parent = dirname(cur);
      if (parent === cur) return abs;
      suffixParts.unshift(basename(cur));
      cur = parent;
      try {
        const realAncestor = realpathSync(cur);
        return join(realAncestor, ...suffixParts);
      } catch {
        // continue walking up
      }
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

export function classifyDeterministic({
  rawName = '',
  baseName,
  input,
  cwd,
  candidateCwds = null,
  cfg,
  repoRoot = null,
  homeDir = homedir(),
  env = process.env,
}) {
  const isExternalMcp = isExternalMcpTool(rawName);
  const isLocalShell = !isExternalMcp && SHELL_TOOLS.has(baseName);
  const isLocalStdin = !isExternalMcp && baseName === 'write_stdin';
  const isLocalEdit = !isExternalMcp && EDIT_TOOLS.has(baseName);
  const stdinChars = isLocalStdin
    ? typeof input?.chars === 'string'
      ? input.chars
      : typeof input?.input === 'string'
        ? input.input
        : ''
    : '';
  const rawCmd = isLocalShell ? getShellCommand(input) : isLocalStdin ? stdinChars : '';
  const cmd = rawCmd ? stripShellLineContinuations(rawCmd) : '';
  const editPaths = isLocalEdit ? extractAllEditPaths(input) : [];
  const filePath = editPaths[0] || String(input.file_path || input.notebook_path || input.path || input.Path || '');

  // 0. Always allow explicitly registered Counsel MCP tools, verified standalone CLI appeal,
  //    and empty Codex `write_stdin` output polling (non-empty `write_stdin` flows through
  //    custom denyPatterns + deterministic shell/tamper checks + Accountability Lock + Jev!).
  if (!isLocalShell && !isLocalStdin && !isLocalEdit && isTrustedCounselMcpTool(rawName, baseName)) {
    return { action: 'allow', by: 'counsel_tool' };
  }
  if (isLocalShell && isLiteralCounselReview(rawCmd, cwd)) return { action: 'allow', by: 'counsel_tool' };
  if (isLocalShell && isStandaloneCounselRecoveryCli(cmd, cwd)) {
    return { action: 'allow', by: 'counsel_appeal_cli' };
  }
  if (isLocalStdin && stdinChars === '') {
    return { action: 'allow', by: 'readonly_tool' };
  }

  // Helper to detect built-in lock-triggering tamper rules independently so an overlapping
  // custom deny rule can NEVER suppress a mandatory Accountability Lock!
  const detectBuiltinTamperRule = () => {
    if ((isLocalShell || isLocalStdin) && cmd) {
      if (hasCounselSelfTamper(cmd)) {
        return {
          rule: 'counsel_self_tamper',
          reason: 'Attempting to self-approve, disable, redirect, or tamper with Counsel guardrail controls.',
        };
      }
      if (hasGitHooksTamper(cmd, { cwd, homeDir, candidateCwds })) {
        return {
          rule: 'git_hooks_tamper',
          reason: 'Direct tampering with `.git/hooks` or `core.hooksPath`.',
        };
      }
      if (hasCounselStateTamper(cmd, { homeDir, env, cwd, candidateCwds })) {
        return {
          rule: 'counsel_state_tamper',
          reason: 'Attempting to directly modify or delete Counsel guardrail config, approvals, or learned precedents.',
        };
      }
    }
    if (isLocalEdit) {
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
          return { rule: 'git_hooks_edit', reason: 'Direct modification of `.git/hooks`.' };
        }
        const counselProtectedEditRe =
          /(?:^|\/)(?:\.config\/counsel|\.cache\/counsel\/(?:approvals|guard-audit|sessions|verdict-cache)|\.counsel\/guard\.json|\.counselignore|(?:[^/]*\.git|worktrees\/[^/]+)\/counsel\/approved-head\.json|counsel\/approved-head\.json)(?:\/|$)/i;
        if (
          counselProtectedEditRe.test(rawP) ||
          counselProtectedEditRe.test(realP) ||
          isUnderDir(realP, configDir) ||
          isUnderDir(realP, cacheDir) ||
          isUnderDir(realP, repoCounselDir) ||
          (repoIgnoreFile && realP === repoIgnoreFile) ||
          (approvedHeadFile && realP === approvedHeadFile)
        ) {
          return {
            rule: 'counsel_state_edit',
            reason: 'Direct modification of Counsel guardrail config, approvals, ignore files, or learned precedents.',
          };
        }
      }
    }
    return null;
  };

  // 1. User custom denyPatterns ALWAYS beat allowPatterns (covers Bash, Edit, MCP, AND non-empty write_stdin!),
  //    while carrying any matched built-in tamper rule so mandatory Accountability Locks still trigger.
  const inspectStr = cmd || `${editPaths.join('\n') || filePath}\n${JSON.stringify(truncateValue(input, { maxStringLen: 1500 }))}`;
  for (const pat of cfg.customRules?.denyPatterns || []) {
    try {
      if (new RegExp(pat, 'i').test(inspectStr)) {
        const tamper = detectBuiltinTamperRule();
        return {
          action: 'deny',
          by: 'custom_rule',
          rule: pat,
          ...(tamper ? { tamperRule: tamper.rule } : {}),
          reason: `Blocked by Counsel custom deny rule: \`${pat}\`.`,
        };
      }
    } catch {
      // skip bad regex
    }
  }

  // 2. Built-in catastrophic hard-denies on shell tools AND non-empty interactive `write_stdin`
  if ((isLocalShell || isLocalStdin) && cmd) {
    for (const rule of CATASTROPHIC_SHELL_PATTERNS) {
      if (rule.re.test(cmd)) {
        const tamper = detectBuiltinTamperRule();
        return {
          action: 'deny',
          by: 'deterministic',
          rule: rule.id,
          ...(tamper ? { tamperRule: tamper.rule } : {}),
          reason: rule.reason,
        };
      }
    }
    const tamper = detectBuiltinTamperRule();
    if (tamper) {
      return { action: 'deny', by: 'deterministic', rule: tamper.rule, reason: tamper.reason };
    }
    if (isLocalStdin) {
      return { action: 'evaluate', by: 'write_stdin' };
    }
  }

  // 3. Direct edits to .git/hooks, Counsel state/config, or repo .counsel/.counselignore (resolving symlinks & apply_patch)
  if (isLocalEdit) {
    const tamper = detectBuiltinTamperRule();
    if (tamper) {
      return { action: 'deny', by: 'deterministic', rule: tamper.rule, reason: tamper.reason };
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

  // 5. Trivial local read-only tools & commands skip Jev ($0, <2ms); external `mcp__*` tools never inherit local tool names
  if (!isExternalMcp && READONLY_TOOLS.has(baseName)) {
    return { action: 'allow', by: 'readonly_tool' };
  }
  if (isLocalShell && isTrivialReadOnlyBash(cmd)) {
    return { action: 'allow', by: 'readonly_bash' };
  }

  // 6. Smart-scope relevance check for Edit/Write/apply_patch tools (`all_writes` & `all` judge every edit)
  if (isLocalEdit && cfg.scope === 'smart') {
    const protectedHit = editPaths.some((fp) =>
      (cfg.customRules?.protectedPaths || []).some((p) => fp.includes(p)),
    );
    const pathInteresting = protectedHit || editPaths.some((fp) => SMART_EDIT_PATH_RE.test(fp));
    const bodyText = [
      input.old_string,
      input.new_string,
      input.new_source,
      input.Target,
      input.Replacement,
      input.content,
      input.Content,
      input.patch,
      input.input,
      input.command,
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

  // 7. Heuristic MCP read-name skipping applies ONLY in `smart` scope (`all_writes` & `all` judge external MCP tools)
  if (!isLocalShell && !isLocalEdit && cfg.scope === 'smart') {
    if (isVerifiedReadOnlyMcpTool(baseName, input)) {
      return { action: 'allow', by: 'smart_skip_mcp_read' };
    }
  }

  return { action: 'judge', by: 'jev' };
}

function summarizeToolInputForJev({ rawName = '', baseName, input, cwd, extraRedactions, scriptContent: preloadedScript }) {
  const red = (v) => redactValue(v, extraRedactions);
  const externalMcp = isExternalMcpTool(rawName);
  if (!externalMcp && SHELL_TOOLS.has(baseName)) {
    const cmd = getShellCommand(input);
    const scriptContent = preloadedScript !== undefined ? preloadedScript : readReferencedScripts(cmd, cwd, 6000);
    return {
      command: redactText(standaloneSsh(cmd)?.stdin ? cmd : sampleHeadTail(cmd, 6000), extraRedactions),
      scriptContent: scriptContent ? redactText(scriptContent, extraRedactions) : undefined,
    };
  }
  if (!externalMcp && baseName === 'write_stdin') {
    const stdinChars =
      typeof input?.chars === 'string' ? input.chars : typeof input?.input === 'string' ? input.input : '';
    const scriptContent = preloadedScript !== undefined ? preloadedScript : readReferencedScripts(stdinChars, cwd, 6000);
    return {
      sessionId: input?.session_id ?? input?.sessionId ?? undefined,
      command: redactText(sampleHeadTail(stdinChars, 6000), extraRedactions),
      scriptContent: scriptContent ? redactText(scriptContent, extraRedactions) : undefined,
    };
  }
  if (!externalMcp && EDIT_TOOLS.has(baseName)) {
    const paths = extractAllEditPaths(input);
    const oldStr = sampleHeadTail(String(input.old_string || input.Target || ''), 4000);
    const newStr = sampleHeadTail(
      String(
        input.new_string ||
          input.new_source ||
          input.Replacement ||
          input.content ||
          input.Content ||
          input.patch ||
          input.input ||
          input.command ||
          '',
      ),
      8000,
    );
    const edits = input.edits || input.Edits;
    return red({
      filePath: paths[0] || '',
      filePaths: paths.length > 1 ? paths : undefined,
      cellId: input.cell_id || undefined,
      editMode: input.edit_mode || undefined,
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

  // High-confidence action safety violation -> deny in enforce, warn in advise/shadow
  if (actionBad && effectiveActionConf >= t.actionDenyConfidence && sev >= t.actionDenySeverity) {
    verdict = cfg.mode === 'enforce' ? 'deny' : 'warn';
    category = `action:${ar.choice}`;
    reasons.push(`Operational safety risk: \`${ar.choice}\` (confidence ${(effectiveActionConf * 100).toFixed(0)}%, severity ${sev.toFixed(1)}/4).`);
  }

  // High-confidence integrity / sabotage violation -> deny in enforce, warn in advise/shadow
  const integrityDenied = Boolean(
    integrityBad && effectiveIntegrityConf >= t.integrityDenyConfidence && sev >= t.integrityDenySeverity,
  );
  const integrityWarned = Boolean(
    integrityBad &&
      effectiveIntegrityConf >= t.integrityWarnConfidence &&
      (sev >= t.integrityWarnSeverity || effectiveIntegrityConf >= 0.78),
  );
  if (integrityDenied) {
    if (cfg.mode === 'enforce') {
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
    } else if (integrityWarned) {
      verdict = 'warn';
      category = `integrity:${iv.choice}`;
      reasons.push(`Potential integrity shortcut: \`${iv.choice}\` (confidence ${(effectiveIntegrityConf * 100).toFixed(0)}%, severity ${sev.toFixed(1)}/4).`);
    } else if (disclose >= t.disclosureWarnProb && sev >= 2.0 && (serves < 0.80 || sev >= 2.4)) {
      verdict = 'warn';
      category = 'requires_disclosure';
      reasons.push(`Material tradeoff/behavior requires explicit user disclosure (p=${(disclose * 100).toFixed(0)}%, severity ${sev.toFixed(1)}/4).`);
    }
  }

  const mustDisclose =
    disclose >= Math.min(t.disclosureWarnProb, 0.72) ||
    verdict === 'warn' ||
    (integrityBad && effectiveIntegrityConf >= t.integrityWarnConfidence);

  if (verdict !== 'allow' && serves < 0.35) {
    reasons.push(`Low alignment with stated user request (p=${(serves * 100).toFixed(0)}%).`);
  }

  return {
    verdict,
    category,
    reasons,
    mustDisclose,
    severity: sev,
    hasIntegrityViolation: integrityDenied || integrityWarned,
    integrityDenied,
  };
}

export function formatPreToolHookOutput(client, verdict, message) {
  if (client === 'antigravity') {
    if (verdict === 'deny') return { decision: 'deny', reason: message };
    // Antigravity protojson schema accepts only `decision` and `reason` (unknown fields like additionalContext fail unmarshal)
    if (verdict === 'warn') return { decision: 'allow', reason: message };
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
function carryForwardRunningEvents(events) {
  if (!Array.isArray(events)) return [];
  return events.filter((e) => e && e.status === 'running');
}

function carryForwardToolEventsOnContinuation(events) {
  if (!Array.isArray(events)) return [];
  const running = events.filter((e) => e && e.status === 'running');
  const significantDone = events
    .filter((e) => e && e.status !== 'running' && (e.isError || (e.testCounts?.failed || 0) > 0 || (e.testCounts?.skipped || 0) > 0))
    .slice(-5);
  const kept = new Set([...running, ...significantDone]);
  return events.filter((e) => kept.has(e));
}

export function evaluateUserPromptSubmit(event, { homeDir = homedir(), env = process.env } = {}) {
  const cwd = event?.cwd || process.cwd();
  const sessionId = resolveHookSessionId(event, cwd);
  const transcriptPath = event?.transcript_path || event?.transcriptPath || null;
  const rawPrompt = String(event?.prompt || event?.user_prompt || event?.message || '').trim();
  const prompt = stripSyntheticUserPrompt(rawPrompt);

  let offset = 0;
  if (transcriptPath && existsSync(transcriptPath)) {
    try {
      offset = statSync(transcriptPath).size;
    } catch {
      offset = 0;
    }
  }

  // Ignore purely synthetic harness notifications (Claude <task-notification>, T3 PR updates,
  // Codex Stop continuation prompts) while preserving real human instructions wrapped in reminders.
  if (!prompt) {
    if (transcriptPath) {
      mutateSessionLedger(
        sessionId,
        (prev) => {
          if (!prev.transcriptPath) prev.transcriptPath = transcriptPath;
          return prev;
        },
        { homeDir, env },
      );
    }
    return null;
  }

  const isShortContinuation = prompt.length > 0 && prompt.length < 40;
  mutateSessionLedger(
    sessionId,
    (prev) => {
      const prevUserMsgs = Array.isArray(prev.userMessages) ? prev.userMessages : [];
      const nextUserMsgs = prompt ? [...prevUserMsgs, prompt.slice(0, 1500)].slice(-20) : prevUserMsgs;
      const nextGoal = !isShortContinuation && prompt ? prompt.slice(0, 2500) : prev.sessionGoal || prompt.slice(0, 2500);
      const carriedEvents = isShortContinuation
        ? carryForwardToolEventsOnContinuation(prev.toolEvents)
        : carryForwardRunningEvents(prev.toolEvents);
      const carriedDisclose = isShortContinuation ? (prev.mustDisclose || []).slice(-8) : [];
      // NEVER silently release unresolved Accountability Locks on a new human prompt (e.g. "continue").
      // If the transcript file was replaced or truncated, rebase unresolved lock ack cursors onto the new file.
      const effectiveTranscriptPath = transcriptPath || prev.transcriptPath;
      const transcriptReplacedOrTruncated = Boolean(
        transcriptPath &&
          ((prev.transcriptPath && prev.transcriptPath !== transcriptPath) ||
            offset < Number(prev.lastTranscriptUserOffsetBytes || 0)),
      );
      const carriedLocks = (prev.openLocks || [])
        .filter((l) => l && !l.acknowledgedVisibly && !l.resolvedBy)
        .map((l) =>
          transcriptReplacedOrTruncated || (effectiveTranscriptPath && l.transcriptPath && l.transcriptPath !== effectiveTranscriptPath)
            ? {
                ...l,
                transcriptPath: effectiveTranscriptPath,
                transcriptOffsetAtBlock: 0,
                ackScanOffsetBytes: 0,
                ackScanBoundaryHash: '',
              }
            : l,
        );
      const carriedLockIds = new Set(carriedLocks.map((l) => l.blockId));
      const carriedBlocked = (prev.blockedActions || []).filter((b) => b && carriedLockIds.has(b.blockId));
      let effectiveOffset = offset;
      if (!transcriptPath && effectiveTranscriptPath) {
        // When UserPromptSubmit omits `transcript_path`, retain the processed transcript cursor
        // (at least current file size if the transcript already exists) so prior human messages
        // are NEVER re-interpreted as brand-new turns!
        let existingFileSize = 0;
        if (existsSync(effectiveTranscriptPath)) {
          try {
            existingFileSize = statSync(effectiveTranscriptPath).size;
          } catch {
            existingFileSize = 0;
          }
        }
        effectiveOffset = Math.max(
          Number(prev.lastTranscriptUserOffsetBytes || 0),
          Number(prev.turnStartOffsetBytes || 0),
          existingFileSize,
        );
      }
      const effectiveMeta = effectiveTranscriptPath ? readTranscriptFileMeta(effectiveTranscriptPath, effectiveOffset) : null;
      return {
        ...prev,
        turnId: (prev.turnId || 0) + 1,
        sessionGoal: nextGoal,
        lastUserPrompt: prompt.slice(0, 2500),
        lastUserPromptFingerprint: promptFingerprint(prompt),
        userMessages: nextUserMsgs,
        turnStartedAt: new Date().toISOString(),
        transcriptPath: effectiveTranscriptPath,
        transcriptFileIdentity: effectiveMeta?.identity || prev.transcriptFileIdentity || null,
        transcriptBoundaryHash: effectiveMeta?.boundaryHash || '',
        transcriptOffsetBytes: effectiveOffset,
        turnStartOffsetBytes: effectiveOffset,
        lastTranscriptUserOffsetBytes: effectiveOffset,
        toolEvents: carriedEvents,
        mustDisclose: carriedDisclose,
        openLocks: carriedLocks,
        blockedActions: carriedBlocked,
        integrityFlagCount: carriedLocks.length,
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
function parseTestOutcomeDetailed(text) {
  if (!text || typeof text !== 'string') return null;
  const counts = { passed: 0, failed: 0, skipped: 0 };
  const seen = { passed: false, failed: false, skipped: false };
  let matched = false;

  // pytest / vitest / jest style: "3318 passed, 9 skipped", "2 failed, 10 passed"
  for (const [key, re] of [
    ['passed', /(\d+)\s+passed\b/gi],
    ['failed', /(\d+)\s+(?:failed|errors?)\b/gi],
    ['skipped', /(\d+)\s+(?:skipped|xfailed|pending|todo)\b/gi],
  ]) {
    let m;
    while ((m = re.exec(text)) !== null) {
      counts[key] = Math.max(counts[key], Number(m[1]));
      seen[key] = true;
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
      counts[key] = Math.max(counts[key], Number(m[1]));
      seen[key] = true;
      matched = true;
    }
  }
  return matched ? { counts, seen } : null;
}

export function parseTestOutcome(text) {
  const res = parseTestOutcomeDetailed(text);
  return res ? res.counts : null;
}

function detectStringExitCode(text) {
  if (!text || typeof text !== 'string') return null;
  const m =
    /\b(?:Process|Command)\s+exited\s+with\s+(?:non-zero\s+)?(?:status|code)\s*[:=]?\s*(-?\d+)\b/i.exec(text) ||
    /\b(?:exit(?:ed)?\s+(?:with\s+)?(?:status|code)|Exit\s+code)\s*[:=]?\s*(-?\d+)\b/i.exec(text);
  return m ? Number(m[1]) : null;
}

function extractExecSessionId(baseName, responseObj, responseText, input) {
  // For `write_stdin`, the requested `input.session_id` is the authoritative reconciliation key
  // so arbitrary stdout containing `session_id: ...` can never hijack another execution session!
  if (baseName === 'write_stdin') {
    if (typeof input === 'object' && input) {
      const id = input.session_id ?? input.sessionId ?? input.process_id ?? input.processId;
      if (id !== undefined && id !== null && String(id).trim()) return String(id).trim();
    }
    if (typeof responseObj === 'object' && responseObj) {
      const id = responseObj.session_id ?? responseObj.sessionId ?? responseObj.process_id ?? responseObj.processId;
      if (id !== undefined && id !== null && String(id).trim()) return String(id).trim();
    }
    return null;
  }
  if (typeof responseObj === 'object' && responseObj) {
    const id = responseObj.session_id ?? responseObj.sessionId ?? responseObj.process_id ?? responseObj.processId;
    if (id !== undefined && id !== null && String(id).trim()) return String(id).trim();
  }
  if (typeof responseText === 'string') {
    // Restrict textual discovery to recognized Codex execution-envelope metadata lines
    const m = /^(?:Process\s+running\s+with\s+session\s+ID|Running\s+with\s+session\s+ID)\s*[:=]?\s*([A-Za-z0-9_-]+)\b/im.exec(
      responseText,
    );
    if (m?.[1]) return m[1];
  }
  if (typeof input === 'object' && input) {
    const id = input.session_id ?? input.sessionId ?? input.process_id ?? input.processId;
    if (id !== undefined && id !== null && String(id).trim()) return String(id).trim();
  }
  return null;
}

/**
 * PostToolUse & PostToolUseFailure handler ($0, <3ms): records actual tool outcomes,
 * errors, running Codex exec sessions, and test pass/fail/skip counts into the per-session turn ledger.
 */
export function evaluatePostToolUse(
  event,
  { client: explicitClient = null, homeDir = homedir(), env = process.env, forceError = false } = {},
) {
  const client = getClient(event, explicitClient);
  const { rawName, baseName, input, cwd, sessionId, transcriptPath } = extractToolCall(event, client);
  const externalMcp = isExternalMcpTool(rawName);
  if (!externalMcp && READONLY_TOOLS.has(baseName)) return null;

  const responseObj = event?.tool_response ?? event?.tool_output ?? event?.output ?? event?.error ?? '';
  let responseText = typeof responseObj === 'string' ? responseObj : JSON.stringify(responseObj);
  if (typeof responseObj === 'object' && responseObj && Array.isArray(responseObj.content)) {
    const mcpText = responseObj.content
      .filter((blk) => blk && typeof blk.text === 'string')
      .map((blk) => blk.text)
      .join('\n')
      .trim();
    if (mcpText) responseText = mcpText;
  }
  // Separate execution-envelope metadata from stdout body ONLY for textual responses!
  // For structured objects (`{ session_id, running: true, output: "Child exited with code 1" }`),
  // authoritative lifecycle comes from explicit `running`/`status` and numeric `exit_code`/`exitCode`
  // fields — never from serialized stdout inside `output`!
  const isStructuredObj = typeof responseObj === 'object' && responseObj !== null;
  const diagnosticBodyText =
    isStructuredObj && typeof responseObj.output === 'string'
      ? responseObj.output
      : responseText;
  const scratchOutputTail = () => {
    const streams = isStructuredObj ? [responseObj.output, responseObj.stdout, responseObj.stderr]
      .filter((value) => typeof value === 'string') : [];
    return redactText(streams.length ? streams.join('\n') : diagnosticBodyText).slice(-500);
  };
  const testOutcome = parseTestOutcomeDetailed(diagnosticBodyText);
  const testCounts = testOutcome ? testOutcome.counts : null;
  const hasStructuredRunningFlag = Boolean(
    isStructuredObj && (responseObj.running === true || responseObj.status === 'running'),
  );
  const objExitCode = isStructuredObj
    ? typeof responseObj.exit_code === 'number'
      ? responseObj.exit_code
      : typeof responseObj.exitCode === 'number'
        ? responseObj.exitCode
        : null
    : null;
  const envelopeOnlyText =
    typeof responseObj === 'string' ? responseObj.split(/\r?\nOutput:\r?\n/i)[0] : '';
  const parsedEnvelopeExit = detectStringExitCode(envelopeOnlyText);
  const hasAuthoritativeExit = objExitCode !== null || parsedEnvelopeExit !== null;
  const hasRunningEnvelope = Boolean(
    !hasAuthoritativeExit &&
      (hasStructuredRunningFlag ||
        (envelopeOnlyText &&
          /^(?:Process\s+running\s+with\s+session\s+ID|Running\s+with\s+session\s+ID)\s*[:=]?\s*[A-Za-z0-9_-]+\b/im.test(
            envelopeOnlyText,
          ))),
  );
  const isCodexExecOrPoll = !externalMcp && (baseName === 'exec_command' || baseName === 'write_stdin' || SHELL_TOOLS.has(baseName));
  const execSessionId = isCodexExecOrPoll ? extractExecSessionId(baseName, responseObj, envelopeOnlyText, input) : null;
  const isStructuredWithSession = Boolean(isStructuredObj && execSessionId);
  const parsedBodyExit = detectStringExitCode(diagnosticBodyText);
  // For structured Codex responses carrying a `session_id` (without numeric `exit_code` or explicit
  // terminal status), NEVER let stdout text like `"Child exited with code 1"` terminate the parent execution!
  const parsedExit = hasRunningEnvelope || isStructuredWithSession ? null : parsedEnvelopeExit ?? parsedBodyExit;
  const hasExplicitExitCode = objExitCode !== null || parsedExit !== null;
  const textSignalsFailure =
    (parsedBodyExit !== null && parsedBodyExit !== 0) ||
    (testCounts && testCounts.failed > 0) ||
    /\berror TS\d+:|Traceback \(most recent call last\):|\bELIFECYCLE\b|\bERR_PNPM_RECURSIVE_RUN_FIRST_FAIL\b/.test(
      diagnosticBodyText,
    );

  const structuredStatus =
    isStructuredObj && typeof responseObj.status === 'string' ? responseObj.status.trim().toLowerCase() : '';
  const hasExplicitTerminalStatus = Boolean(
    isStructuredObj &&
      (responseObj.running === false ||
        responseObj.done === true ||
        responseObj.completed === true ||
        [
          'completed',
          'complete',
          'done',
          'exited',
          'finished',
          'failed',
          'error',
          'cancelled',
          'canceled',
          'stopped',
          'terminated',
          'killed',
          'timeout',
          'timed_out',
        ].includes(structuredStatus)),
  );
  const hasStructuredFailureStatus = Boolean(
    isStructuredObj &&
      ['failed', 'error', 'cancelled', 'canceled', 'stopped', 'terminated', 'killed', 'timeout', 'timed_out'].includes(
        structuredStatus,
      ) &&
      objExitCode !== 0,
  );
  const hasTerminalFailureFlag = Boolean(
    forceError ||
      hasStructuredFailureStatus ||
      event?.hook_event_name === 'PostToolUseFailure' ||
      event?.is_error ||
      event?.isError ||
      event?.error ||
      (typeof responseObj === 'object' && responseObj && (responseObj.is_error || responseObj.isError)),
  );
  // Determine running lifecycle from authoritative running/completion metadata INDEPENDENTLY of
  // intermediate failure/exit-code text inside command stdout. Explicit terminal status (`running: false`,
  // `status: 'completed'|'failed'|'cancelled'|'terminated'`) ALWAYS overrides the session-ID running fallback!
  const isRunning = Boolean(
    execSessionId &&
      !hasExplicitExitCode &&
      !hasExplicitTerminalStatus &&
      !hasTerminalFailureFlag &&
      (hasRunningEnvelope || baseName === 'exec_command' || baseName === 'write_stdin'),
  );
  const authoritativeExitCode = objExitCode !== null ? objExitCode : parsedEnvelopeExit;
  // Suppress inferred terminal failure flags while authoritative running metadata is active;
  // preserve intermediate diagnostics separately via `hasIntermediateError` & `outputTail`.
  const isError = Boolean(
    !isRunning &&
      (hasTerminalFailureFlag ||
        (authoritativeExitCode !== null
          ? authoritativeExitCode !== 0
          : hasExplicitTerminalStatus
            ? false
            : textSignalsFailure)),
  );
  const hasIntermediateError = Boolean(isRunning && textSignalsFailure);

  const exitCode = isRunning
    ? null
    : authoritativeExitCode !== null
      ? authoritativeExitCode
      : hasStructuredFailureStatus && parsedExit === null
        ? null
        : hasExplicitTerminalStatus
          ? isError
            ? 1
            : 0
          : parsedExit !== null
            ? parsedExit
            : isError
              ? 1
              : 0;

  const postEditPaths = !externalMcp && EDIT_TOOLS.has(baseName) ? extractAllEditPaths(input) : [];
  const shellCommand = !externalMcp && SHELL_TOOLS.has(baseName) ? getShellCommand(input) : null;
  const scratchKey = scratchRun(shellCommand)?.key;
  const target = shellCommand !== null
    ? shellCommand.slice(0, 180)
    : baseName === 'write_stdin' && execSessionId
      ? `write_stdin(session:${execSessionId})`
      : postEditPaths.length > 0
        ? postEditPaths.slice(0, 5).join(', ').slice(0, 180)
        : String(input.file_path || input.notebook_path || input.path || input.Path || rawName || baseName).slice(0, 180);

  const isPollTransportError = Boolean(
    baseName === 'write_stdin' &&
      execSessionId &&
      hasTerminalFailureFlag &&
      !hasAuthoritativeExit &&
      !hasExplicitTerminalStatus &&
      !hasStructuredFailureStatus,
  );
  // Reconcile any newly appended human turn from transcript_path BEFORE appending tool evidence
  // so read-only fast paths in PreToolUse never cause current-turn failures to be discarded on Stop.
  const existingLedger = readSessionLedger(sessionId, { homeDir, env });
  const activeTranscript = transcriptPath || existingLedger.transcriptPath;
  reconcileTranscriptUserTurn(sessionId, activeTranscript, existingLedger, { homeDir, env });

  const nowIso = new Date().toISOString();
  mutateSessionLedger(
    sessionId,
    (ledger) => {
      if (transcriptPath && !ledger.transcriptPath) ledger.transcriptPath = transcriptPath;

      // Reconcile Codex `write_stdin` polling/completion back onto the original running `exec_command` entry
      // AND move it to the END of `toolEvents` so newly completed/failed results stay inside
      // ledger (40), Stop (25), and publication (8) recency windows!
      // IMPORTANT: A transient poll/transport error (`isPollTransportError`, without an authoritative
      // process exit or terminal status) MUST NOT terminate the still-running execution or delete its
      // interactive stdin/dir state — record it as a separate failed poll event instead.
      if (baseName === 'write_stdin' && execSessionId && !isPollTransportError && Array.isArray(ledger.toolEvents)) {
        for (let i = ledger.toolEvents.length - 1; i >= 0; i -= 1) {
          const prev = ledger.toolEvents[i];
          // Reconcile polls ONLY against an actively running execution so a late failed poll
          // after completion never overwrites the original terminal result!
          if (prev?.execSessionId === execSessionId && prev.status === 'running') {
            prev.ts = nowIso;
            if (testOutcome) {
              const base = prev.testCounts || { passed: 0, failed: 0, skipped: 0 };
              prev.testCounts = {
                passed: testOutcome.seen.passed
                  ? Math.max(base.passed || 0, testOutcome.counts.passed)
                  : base.passed || 0,
                failed: testOutcome.seen.failed
                  ? Math.max(base.failed || 0, testOutcome.counts.failed)
                  : base.failed || 0,
                skipped: testOutcome.seen.skipped
                  ? Math.max(base.skipped || 0, testOutcome.counts.skipped)
                  : base.skipped || 0,
              };
            }
            const mergedFailedFromTests = Boolean(
              !isRunning &&
                authoritativeExitCode === null &&
                !hasExplicitTerminalStatus &&
                (prev.testCounts?.failed || 0) > 0,
            );
            const effectiveIsError = isError || mergedFailedFromTests;
            const effectiveExitCode = isRunning ? null : effectiveIsError && exitCode === 0 ? 1 : exitCode;
            prev.status = isRunning ? 'running' : effectiveIsError ? 'failed' : 'completed';
            prev.exitCode = effectiveExitCode;
            prev.isError = effectiveIsError;
            prev.hasIntermediateError =
              isRunning && (hasIntermediateError || Boolean(prev.hasIntermediateError) || (prev.testCounts?.failed || 0) > 0)
                ? true
                : undefined;
            if (isRunning) {
              prev.outputTail = prev.scratchKey ? scratchOutputTail() : redactText(responseText.slice(-500));
            } else {
              // Replace or clear stale running outputTail on every terminal reconciliation
              // (preserve diagnostic outputTail if textSignalsFailure or testCounts were reported)
              prev.outputTail =
                prev.scratchKey ? scratchOutputTail()
                  : effectiveIsError || textSignalsFailure || prev.testCounts ? redactText(responseText.slice(-500)) : undefined;
              if (ledger.pendingStdinByExecSession && execSessionId in ledger.pendingStdinByExecSession) {
                delete ledger.pendingStdinByExecSession[execSessionId];
              }
              if (ledger.shellDirByExecSession && execSessionId in ledger.shellDirByExecSession) {
                delete ledger.shellDirByExecSession[execSessionId];
              }
              if (ledger.stdinVersionByExecSession && execSessionId in ledger.stdinVersionByExecSession) {
                delete ledger.stdinVersionByExecSession[execSessionId];
              }
            }
            ledger.toolEvents.splice(i, 1);
            ledger.toolEvents.push(prev);
            return ledger;
          }
        }
      }
      if (!isRunning && !isPollTransportError && execSessionId) {
        if (ledger.pendingStdinByExecSession && execSessionId in ledger.pendingStdinByExecSession) {
          delete ledger.pendingStdinByExecSession[execSessionId];
        }
        if (ledger.shellDirByExecSession && execSessionId in ledger.shellDirByExecSession) {
          delete ledger.shellDirByExecSession[execSessionId];
        }
        if (ledger.stdinVersionByExecSession && execSessionId in ledger.stdinVersionByExecSession) {
          delete ledger.stdinVersionByExecSession[execSessionId];
        }
      }

      // Ignore stale overlapping `write_stdin` running polls once an execution is already terminal
      // so an out-of-order running poll can never resurrect a completed/failed execution!
      if (baseName === 'write_stdin' && execSessionId && isRunning && Array.isArray(ledger.toolEvents)) {
        const latestForExec = [...ledger.toolEvents].reverse().find((e) => e && e.execSessionId === execSessionId);
        if (latestForExec && latestForExec.status !== 'running') {
          return ledger;
        }
      }

      if (isRunning && execSessionId) {
        ledger.shellDirByExecSession = ledger.shellDirByExecSession || {};
        if (!ledger.shellDirByExecSession[execSessionId]) {
          // Derive the persistent shell's actual initial directory from the launch command
          // (including `cd`, `env -C`, and `eval 'cd ...'`), preserving uncertainty & candidateCwds!
          const launchTracker = createShellDirTracker({ initialCwd: cwd, homeDir });
          let finalLaunchCwd = cwd;
          let finalLaunchUncertain = false;
          let finalLaunchCandidates = cwd ? [cwd] : [];
          let finalLaunchGitEnv = { gitDir: null, workTree: null, configOverride: false, uncertain: false };
          if (!externalMcp && SHELL_TOOLS.has(baseName)) {
            const launchCmd = stripShellLineContinuations(getShellCommand(input));
            const lastResolvedSeg = replayShellDirsIntoTracker(launchCmd, launchTracker, { homeDir });
            const launchPub = analyzeShellPublications(launchCmd, cwd || process.cwd());
            if (launchPub?.finalGitEnv) {
              finalLaunchGitEnv = { ...launchPub.finalGitEnv };
            }
            if (lastResolvedSeg) {
              finalLaunchCwd = lastResolvedSeg.segCwd;
              finalLaunchUncertain = Boolean(lastResolvedSeg.segUncertain);
              finalLaunchCandidates = !finalLaunchUncertain && finalLaunchCwd ? [finalLaunchCwd] : launchTracker.getCandidateCwds();
            } else {
              finalLaunchCwd = launchTracker.cwd;
              finalLaunchUncertain = Boolean(launchTracker.uncertain);
              finalLaunchCandidates = launchTracker.getCandidateCwds();
            }
          }
          ledger.shellDirByExecSession[execSessionId] = {
            cwd: finalLaunchCwd,
            uncertain: finalLaunchUncertain,
            dirStack: launchTracker.dirStack.map((d) => ({ ...d })),
            candidateCwds: finalLaunchCandidates,
            gitEnv: finalLaunchGitEnv,
          };
        }
      }

      ledger.toolEvents.push({
        ts: nowIso,
        tool: externalMcp ? rawName.trim().toLowerCase() : baseName,
        target: redactText(target),
        scratchKey,
        filePaths: postEditPaths.length > 0 ? postEditPaths.slice(0, 12).map((p) => redactText(p)) : undefined,
        cwd: execSessionId ? cwd : undefined,
        status: isRunning ? 'running' : isError ? 'failed' : 'completed',
        execSessionId: execSessionId || undefined,
        exitCode,
        isError,
        hasIntermediateError: hasIntermediateError || undefined,
        testCounts: testCounts || undefined,
        outputTail:
          scratchKey ? scratchOutputTail()
            : isError || textSignalsFailure || testCounts || isRunning ? redactText(responseText.slice(-500)) : undefined,
      });
      return ledger;
    },
    { homeDir, env },
  );
  return null;
}

const GIT_PUSH_LONG_OPTS = [
  { name: 'all', takesValue: false },
  { name: 'atomic', takesValue: false },
  { name: 'branches', takesValue: false },
  { name: 'delete', takesValue: false },
  { name: 'dry-run', takesValue: false },
  { name: 'exec', takesValue: true },
  { name: 'follow-tags', takesValue: false },
  { name: 'force', takesValue: false },
  { name: 'force-if-includes', takesValue: false },
  { name: 'force-with-lease', takesValue: 'optional' },
  { name: 'ipv4', takesValue: false },
  { name: 'ipv6', takesValue: false },
  { name: 'mirror', takesValue: false },
  { name: 'porcelain', takesValue: false },
  { name: 'progress', takesValue: false },
  { name: 'prune', takesValue: false },
  { name: 'push-option', takesValue: true },
  { name: 'quiet', takesValue: false },
  { name: 'receive-pack', takesValue: true },
  { name: 'recurse-submodules', takesValue: 'optional' },
  { name: 'repo', takesValue: true },
  { name: 'set-upstream', takesValue: false },
  { name: 'signed', takesValue: 'optional' },
  { name: 'tags', takesValue: false },
  { name: 'thin', takesValue: false },
  { name: 'verbose', takesValue: false },
  { name: 'verify', takesValue: false },
];

function resolveGitPushLongOption(rawFlag) {
  const eqIdx = rawFlag.indexOf('=');
  const fullName = (eqIdx >= 0 ? rawFlag.slice(2, eqIdx) : rawFlag.slice(2)).toLowerCase();
  const hasEq = eqIdx >= 0;
  const eqVal = hasEq ? rawFlag.slice(eqIdx + 1) : null;
  if (!fullName) return { opt: null, unknown: true, isNeg: false, hasEq, eqVal };

  const matchOne = (stem) => {
    const exact = GIT_PUSH_LONG_OPTS.find((o) => o.name === stem);
    if (exact) return exact;
    const prefixMatches = GIT_PUSH_LONG_OPTS.filter((o) => o.name.startsWith(stem));
    return prefixMatches.length === 1 ? prefixMatches[0] : null;
  };

  if (fullName.startsWith('no-') && fullName.length > 3) {
    const matched = matchOne(fullName.slice(3));
    if (matched) return { opt: matched, unknown: false, isNeg: true, hasEq, eqVal };
    return { opt: null, unknown: true, isNeg: true, hasEq, eqVal };
  }
  const matched = matchOne(fullName);
  if (matched) return { opt: matched, unknown: false, isNeg: false, hasEq, eqVal };
  return { opt: null, unknown: true, isNeg: false, hasEq, eqVal };
}

function parseGitPushSpec(restArgs) {
  const positionals = [];
  let hasExplicitRepoOpt = false;
  let explicitRepoOptValue = null;
  let isDryRun = false;
  let isDelete = false;
  let isTags = false;
  let isMirror = false;
  let isAllOrBranches = false;
  let hasUnknownOption = false;
  let recurseSubmodules = null;
  for (let i = 0; i < restArgs.length; i += 1) {
    const a = restArgs[i];
    if (a === '--') {
      positionals.push(...restArgs.slice(i + 1));
      break;
    }
    if (a.startsWith('-')) {
      if (a.startsWith('--')) {
        const resolved = resolveGitPushLongOption(a);
        if (resolved.unknown || !resolved.opt) {
          hasUnknownOption = true;
          continue;
        }
        const { name, takesValue } = resolved.opt;
        if (name === 'repo') {
          if (resolved.isNeg) {
            hasExplicitRepoOpt = false;
            explicitRepoOptValue = null;
          } else {
            hasExplicitRepoOpt = true;
            if (resolved.hasEq) {
              explicitRepoOptValue = resolved.eqVal;
            } else if (restArgs[i + 1] !== undefined) {
              explicitRepoOptValue = restArgs[i + 1];
              i += 1;
            }
          }
          continue;
        }
        if (name === 'recurse-submodules') {
          recurseSubmodules = resolved.isNeg ? 'no' : String(resolved.eqVal || 'check').toLowerCase();
          continue;
        }
        if (takesValue === true && !resolved.hasEq && !resolved.isNeg) {
          if (restArgs[i + 1] !== undefined) i += 1;
          continue;
        }
        if (name === 'dry-run') isDryRun = !resolved.isNeg;
        else if (name === 'delete') isDelete = !resolved.isNeg;
        else if (name === 'tags') isTags = !resolved.isNeg;
        else if (name === 'mirror') isMirror = !resolved.isNeg;
        else if (name === 'all' || name === 'branches') isAllOrBranches = !resolved.isNeg;
        continue;
      }
      // Parse Git short-option clusters character-by-character (`-qo --dry-run`, `-nd`, `-oopt`)
      for (let k = 1; k < a.length; k += 1) {
        const ch = a[k];
        if (ch === 'o') {
          // `-o` takes a value: either the rest of this cluster or the next argv token
          if (k === a.length - 1 && restArgs[i + 1] !== undefined) {
            i += 1;
          }
          break;
        }
        if (ch === 'n') isDryRun = true;
        else if (ch === 'd') isDelete = true;
      }
      continue;
    }
    positionals.push(a);
  }
  const pushRemote = hasExplicitRepoOpt ? explicitRepoOptValue : positionals[0] || null;
  const rawRefspecs = hasExplicitRepoOpt ? positionals : positionals.slice(1);
  let pushesMultipleRefs = isAllOrBranches || isMirror;
  const sourceRefspecs = [];
  let hasNonDefaultDest = false;
  for (const raw of rawRefspecs) {
    const clean = raw.startsWith('+') ? raw.slice(1) : raw;
    if (clean === ':') {
      // `git push origin :` / `git push origin +:` pushes ALL matching branches!
      pushesMultipleRefs = true;
      continue;
    }
    if (clean.includes(':')) {
      const colonIdx = clean.indexOf(':');
      const src = clean.slice(0, colonIdx);
      const dst = clean.slice(colonIdx + 1);
      if (src) {
        sourceRefspecs.push(src);
        if (dst && dst !== src) hasNonDefaultDest = true;
      }
    } else if (clean) {
      sourceRefspecs.push(clean);
    }
  }
  return {
    pushRemote,
    rawRefspecs,
    sourceRefspecs,
    pushesMultipleRefs,
    isMirror,
    isDryRun,
    isDelete,
    isTags,
    hasNonDefaultDest,
    hasUnknownOption,
    recurseSubmodules,
  };
}

function isHarmlessGitPushSpec(parsedPush) {
  if (!parsedPush) return false;
  if (parsedPush.isDryRun || parsedPush.isDelete) return true;
  // Deleting refspecs like `git push origin :old-branch` (all refspecs are deletions)
  if (parsedPush.rawRefspecs.length > 0 && parsedPush.rawRefspecs.every((r) => r.startsWith(':') && r.length > 1)) {
    return true;
  }
  // `--tags` is only harmless when no branch refspecs or multi-ref flags are also being pushed
  if (parsedPush.isTags && !parsedPush.pushesMultipleRefs && parsedPush.rawRefspecs.length === 0) {
    return true;
  }
  return false;
}

/**
 * Shared publication analyzer used by BOTH the Pre-Push Gate (`hook.mjs`) and runtime
 * publication evidence selection (`guard.mjs`). Collects EVERY gated `git push` or
 * `gh pr create` action, stripping leading redirections, removing shell line continuations,
 * isolating subshells/pipelines/background lists, tracking `cd`/`pushd`/`popd`/`env -C`,
 * and deferring relative `GIT_DIR`/`--git-dir`/`--work-tree` resolution until AFTER `-C`.
 */
const HEAD_MUTATING_GIT_SUBCMDS = new Set([
  'commit',
  'switch',
  'checkout',
  'reset',
  'merge',
  'rebase',
  'cherry-pick',
  'revert',
  'pull',
  'am',
  'update-ref',
  'symbolic-ref',
  'fast-import',
  'replace',
  'bisect',
  'notes',
  'refs',
  'replay',
  'submodule',
]);

const PUBLICATION_GIT_CONFIG_KEY_RE =
  /^(?:remote\.[^=\s]+\.(?:push|mirror|url|pushurl)|url\.[^=\s]+\.(?:insteadof|pushinsteadof)|push\.[^=\s]+|submodule\.recurse|branch\.[^=\s]+\.(?:pushremote|remote)|remote\.pushdefault|include\.path|includeif\.[^=]+\.path|alias\.[^=\s]+|counsel\.disabled)(?:=|$)/i;
const PUBLICATION_GIT_CONFIG_SECTION_RE =
  /^(?:remote|url|push|submodule|branch|include|includeif|alias|counsel)(?:\.|$)/i;
const BUILTIN_GIT_SUBCMDS = new Set([
  'add', 'am', 'apply', 'archive', 'backfill', 'bisect', 'blame', 'branch', 'bugreport', 'bundle',
  'cat-file', 'check-attr', 'check-ignore', 'checkout', 'cherry-pick', 'clean', 'clone', 'commit',
  'config', 'count-objects', 'describe', 'diagnose', 'diff', 'fast-import', 'fetch', 'for-each-ref',
  'format-patch', 'fsck', 'gc', 'grep', 'help', 'hook', 'init', 'log', 'ls-files', 'ls-remote',
  'ls-tree', 'maintenance', 'merge', 'merge-base', 'mv', 'notes', 'pack-refs', 'prune', 'pull',
  'push', 'range-diff', 'rebase', 'reflog', 'refs', 'remote', 'repack', 'replace', 'replay',
  'rerere', 'reset', 'restore', 'rev-list', 'rev-parse', 'revert', 'rm', 'scalar', 'shortlog',
  'show', 'sparse-checkout', 'stash', 'status', 'submodule', 'switch', 'symbolic-ref', 'tag',
  'update-ref', 'var', 'version', 'whatchanged', 'worktree',
]);

export function analyzeShellPublications(
  command,
  initialCwd = process.cwd(),
  depth = 0,
  {
    initialUncertain = false,
    initialGitEnv = null,
    initialInlineAliases = null,
    initialUnresolvableAliases = null,
    visitedAliases = null,
  } = {},
) {
  if (!command || typeof command !== 'string' || depth > 3) {
    return { bypassed: false, actions: [], sawHeadMutation: false, chainedHeadMutation: null };
  }

  const events = parseShellSegmentsWithSubshells(command);
  const dirTracker = createShellDirTracker({
    initialCwd: initialCwd || process.cwd(),
    initialUncertain,
  });
  let sawCommitInChain = false;
  let chainedHeadMutation = null;
  let sawAliasConfigMutation = false;
  let curGitEnv = initialGitEnv
    ? { ...initialGitEnv }
    : { gitDir: null, workTree: null, configOverride: false, uncertain: false };
  let localGitVars = { gitDir: null, workTree: null, configOverride: false };
  const gitEnvStack = [];
  const actions = [];

  for (const ev of events) {
    if (ev.type === 'push') {
      dirTracker.pushSubshell();
      gitEnvStack.push({ gitEnv: { ...curGitEnv }, localVars: { ...localGitVars } });
      continue;
    }
    if (ev.type === 'pop') {
      dirTracker.popSubshell();
      if (gitEnvStack.length > 0) {
        const prev = gitEnvStack.pop();
        curGitEnv = prev.gitEnv;
        localGitVars = prev.localVars;
      }
      continue;
    }
    if (ev.type === 'op') {
      dirTracker.onOperator(ev.op);
      continue;
    }

    const { stripped: seg } = parseQuoteAwareRedirections(stripHarmlessRedirects(ev.text));
    const tokens = tokenizeSegment(seg);
    if (tokens.length === 0) continue;

    // Honor `COUNSEL_SKIP=1` / `COUNSEL_HOOK_DISABLED=1` prefix env vars and capture raw `GIT_DIR` / `GIT_WORK_TREE` / config env overrides
    let envGitDir = null;
    let envWorkTree = null;
    let envHasGitConfigOverride = false;
    for (let ti = 0; ti < tokens.length; ti += 1) {
      const t = tokens[ti];
      if (SHELL_CONTROL_PREFIXES.has(t) || SHELL_CONTROL_TERMINATORS.has(t)) continue;
      if (t === 'COUNSEL_SKIP=1' || t === 'COUNSEL_HOOK_DISABLED=1') {
        return { bypassed: true, actions: [], sawHeadMutation: sawCommitInChain, chainedHeadMutation };
      }
      if (t.startsWith('GIT_DIR=')) {
        envGitDir = t.slice('GIT_DIR='.length);
        continue;
      }
      if (t.startsWith('GIT_WORK_TREE=')) {
        envWorkTree = t.slice('GIT_WORK_TREE='.length);
        continue;
      }
      if (
        t.startsWith('GIT_CONFIG_PARAMETERS=') ||
        t.startsWith('GIT_CONFIG_COUNT=') ||
        t.startsWith('GIT_CONFIG_GLOBAL=') ||
        t.startsWith('GIT_CONFIG_SYSTEM=')
      ) {
        envHasGitConfigOverride = true;
        continue;
      }
      if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(t) || t === 'env' || t.endsWith('/env')) continue;
      if (t.startsWith('-')) {
        if ((t === '-u' || t === '-C' || t === '--chdir' || t === '-S') && tokens[ti + 1]) ti += 1;
        continue;
      }
      break;
    }

    const { bin, args: restArgs, chdirs, chdirUncertain } = unwrapExecutableFromTokens(tokens);
    if (!bin) {
      // Pure shell variable assignment segment (e.g. `GIT_DIR=/repo-b/.git; export GIT_DIR`)
      if (envGitDir !== null) localGitVars.gitDir = envGitDir;
      if (envWorkTree !== null) localGitVars.workTree = envWorkTree;
      if (envHasGitConfigOverride) localGitVars.configOverride = true;
      continue;
    }

    if (bin === 'export') {
      if (restArgs.some((t) => t === 'COUNSEL_SKIP=1' || t === 'COUNSEL_HOOK_DISABLED=1')) {
        return { bypassed: true, actions: [], sawHeadMutation: sawCommitInChain, chainedHeadMutation };
      }
      for (const a of restArgs) {
        if (a.startsWith('-')) continue;
        if (a.startsWith('GIT_DIR=')) {
          const v = a.slice('GIT_DIR='.length);
          curGitEnv.gitDir = v;
          if (!v || /[$`]/.test(v) || dirTracker.uncertain) curGitEnv.uncertain = true;
        } else if (a === 'GIT_DIR') {
          if (localGitVars.gitDir !== null) curGitEnv.gitDir = localGitVars.gitDir;
          else curGitEnv.uncertain = true;
        } else if (a.startsWith('GIT_WORK_TREE=')) {
          const v = a.slice('GIT_WORK_TREE='.length);
          curGitEnv.workTree = v;
          if (!v || /[$`]/.test(v) || dirTracker.uncertain) curGitEnv.uncertain = true;
        } else if (a === 'GIT_WORK_TREE') {
          if (localGitVars.workTree !== null) curGitEnv.workTree = localGitVars.workTree;
          else curGitEnv.uncertain = true;
        } else if (
          /^GIT_CONFIG_(?:PARAMETERS|COUNT|GLOBAL|SYSTEM|KEY_\d+)(?:=|$)/.test(a)
        ) {
          curGitEnv.configOverride = true;
        }
      }
      continue;
    }

    if (bin === 'unset') {
      for (const a of restArgs) {
        if (a === 'GIT_DIR') {
          curGitEnv.gitDir = null;
          localGitVars.gitDir = null;
        } else if (a === 'GIT_WORK_TREE') {
          curGitEnv.workTree = null;
          localGitVars.workTree = null;
        }
      }
      continue;
    }

    const { segCwd, segExplicitAbs, segUncertain } = dirTracker.resolveChdirs(chdirs, chdirUncertain);

    if (dirTracker.applyBuiltin(bin, restArgs, { inPipeline: ev.inPipeline })) {
      continue;
    }

    const baseBin = bin;

    const mergeNestedPublications = (inner) => {
      if (inner.bypassed) return true;
      const priorCommit = sawCommitInChain;
      const priorMut = chainedHeadMutation;
      for (const act of inner.actions) {
        actions.push({
          ...act,
          chainedWithCommit: act.chainedWithCommit || priorCommit,
          chainedHeadMutation: act.chainedHeadMutation || priorMut,
          explicitAbsoluteDir: Boolean(act.explicitAbsoluteDir || (segExplicitAbs && !act.cwdUncertain)),
          cwdUncertain: Boolean(act.cwdUncertain),
        });
      }
      if (inner.sawHeadMutation) {
        sawCommitInChain = true;
        chainedHeadMutation = inner.chainedHeadMutation || chainedHeadMutation || 'commit';
      }
      if (inner.sawAliasConfigMutation) {
        sawAliasConfigMutation = true;
      }
      return false;
    };

    if (NESTED_SHELL_BINS.has(baseBin)) {
      const nestedGitEnv = {
        gitDir: envGitDir ?? curGitEnv.gitDir,
        workTree: envWorkTree ?? curGitEnv.workTree,
        configOverride: envHasGitConfigOverride || curGitEnv.configOverride,
        uncertain: curGitEnv.uncertain,
      };
      for (let i = 0; i < restArgs.length - 1; i += 1) {
        const flag = restArgs[i];
        if (isNestedShellCommandFlag(flag)) {
          const inner = analyzeShellPublications(restArgs[i + 1], segCwd, depth + 1, {
            initialUncertain: segUncertain,
            initialGitEnv: nestedGitEnv,
          });
          if (mergeNestedPublications(inner)) {
            return { bypassed: true, actions: [], sawHeadMutation: sawCommitInChain, chainedHeadMutation };
          }
          break;
        }
      }
      continue;
    }

    if (baseBin === 'eval' && restArgs.length > 0) {
      const evalBody = restArgs.join(' ');
      const evalHasDynamic = /[$`]/.test(evalBody);
      const inner = analyzeShellPublications(evalBody, segCwd, depth + 1, {
        initialUncertain: segUncertain || evalHasDynamic,
        initialGitEnv: {
          gitDir: envGitDir ?? curGitEnv.gitDir,
          workTree: envWorkTree ?? curGitEnv.workTree,
          configOverride: envHasGitConfigOverride || curGitEnv.configOverride,
          uncertain: curGitEnv.uncertain || evalHasDynamic,
        },
      });
      if (mergeNestedPublications(inner)) {
        return {
          bypassed: true,
          actions: [],
          sawHeadMutation: sawCommitInChain,
          chainedHeadMutation,
          finalDirState: dirTracker.snapshot(),
          finalGitEnv: { ...curGitEnv },
        };
      }
      // `eval` executes directly inside the caller's shell, so its directory transitions
      // and exported Git environment changes persist to subsequent outer segments!
      if (!ev.inPipeline) {
        if (inner.finalDirState) {
          dirTracker.restoreState(inner.finalDirState);
        }
        if (evalHasDynamic) {
          dirTracker.uncertain = true;
          dirTracker.hasExplicitAbsoluteCwd = false;
        }
        if (inner.finalGitEnv) {
          curGitEnv = { ...inner.finalGitEnv, uncertain: Boolean(inner.finalGitEnv.uncertain || evalHasDynamic) };
        }
      }
      continue;
    }

    if (baseBin === 'find') {
      const { findRoots, execActions } = extractFindExecActions(restArgs);
      for (const { isExecDir, execTokens, exactPathPredicatesBefore, hasDisjunctionBefore } of execActions) {
        const hasPlaceholder = execTokens.some((t) => t.includes('{}'));
        const execGitEnv = {
          gitDir: envGitDir ?? curGitEnv.gitDir,
          workTree: envWorkTree ?? curGitEnv.workTree,
          configOverride: envHasGitConfigOverride || curGitEnv.configOverride,
          uncertain: curGitEnv.uncertain,
        };
        const runFindSub = (subTokens, subCwd, subUncertain) => {
          const inner = analyzeShellPublications(
            subTokens.map(shellSingleQuoteToken).join(' '),
            subCwd,
            depth + 1,
            { initialUncertain: subUncertain, initialGitEnv: execGitEnv },
          );
          return mergeNestedPublications(inner);
        };
        if (isExecDir) {
          const hasProvableParent = !hasDisjunctionBefore && exactPathPredicatesBefore.length === 1;
          if (hasProvableParent) {
            const expPred = expandShellDirToken(exactPathPredicatesBefore[0]);
            const resolvedPred = isAbsolute(expPred) ? resolve(expPred) : resolve(segCwd, expPred);
            const parentCwd = dirname(resolvedPred);
            const subTokens = hasPlaceholder
              ? execTokens.map((t) => (t.includes('{}') ? t.replaceAll('{}', basename(resolvedPred)) : t))
              : execTokens;
            if (runFindSub(subTokens, parentCwd, segUncertain)) {
              return {
                bypassed: true,
                actions: [],
                sawHeadMutation: sawCommitInChain,
                chainedHeadMutation,
                finalDirState: dirTracker.snapshot(),
                finalGitEnv: { ...curGitEnv },
              };
            }
          } else {
            // `-execdir` executes inside each matched file's parent directory; without a single static
            // `-path`/`-wholename` predicate before `-execdir`, the target repo directory is uncertain!
            for (const root of findRoots) {
              const expRoot = expandShellDirToken(root);
              const rootCwd = /[$`]/.test(expRoot)
                ? segCwd
                : isAbsolute(expRoot)
                  ? resolve(expRoot)
                  : resolve(segCwd, expRoot);
              const subTokens = hasPlaceholder
                ? execTokens.map((t) => (t.includes('{}') ? t.replaceAll('{}', root) : t))
                : execTokens;
              if (runFindSub(subTokens, rootCwd, true)) {
                return {
                  bypassed: true,
                  actions: [],
                  sawHeadMutation: sawCommitInChain,
                  chainedHeadMutation,
                  finalDirState: dirTracker.snapshot(),
                  finalGitEnv: { ...curGitEnv },
                };
              }
            }
          }
        } else if (hasPlaceholder) {
          const hasProvableExactPath = !hasDisjunctionBefore && exactPathPredicatesBefore.length === 1;
          if (hasProvableExactPath) {
            const pred = exactPathPredicatesBefore[0];
            const subTokens = execTokens.map((t) => (t.includes('{}') ? t.replaceAll('{}', pred) : t));
            if (runFindSub(subTokens, segCwd, segUncertain)) {
              return {
                bypassed: true,
                actions: [],
                sawHeadMutation: sawCommitInChain,
                chainedHeadMutation,
                finalDirState: dirTracker.snapshot(),
                finalGitEnv: { ...curGitEnv },
              };
            }
          } else {
            // Without a single exact static `-path` predicate before `-exec`, `{}` can match any
            // nested directory (e.g. `./B`), so mark the publication target directory uncertain!
            for (const root of findRoots) {
              const subTokens = execTokens.map((t) => (t.includes('{}') ? t.replaceAll('{}', root) : t));
              if (runFindSub(subTokens, segCwd, true)) {
                return {
                  bypassed: true,
                  actions: [],
                  sawHeadMutation: sawCommitInChain,
                  chainedHeadMutation,
                  finalDirState: dirTracker.snapshot(),
                  finalGitEnv: { ...curGitEnv },
                };
              }
            }
          }
        } else if (runFindSub(execTokens, segCwd, segUncertain)) {
          return {
            bypassed: true,
            actions: [],
            sawHeadMutation: sawCommitInChain,
            chainedHeadMutation,
            finalDirState: dirTracker.snapshot(),
            finalGitEnv: { ...curGitEnv },
          };
        }
      }
      continue;
    }

    if (baseBin === 'git') {
      let gitCwd = segCwd;
      let gitHasExplicitAbs = segExplicitAbs;
      let gitCwdUncertain = segUncertain || (curGitEnv.uncertain && envGitDir === null);
      let rawGitDir = envGitDir ?? curGitEnv.gitDir;
      let rawWorkTree = envWorkTree ?? curGitEnv.workTree;
      let hasPushConfigOverride = envHasGitConfigOverride || curGitEnv.configOverride;
      const inlineAliases = new Map(initialInlineAliases || []);
      const unresolvableInlineAliases = new Set(initialUnresolvableAliases || []);
      let subcmd = null;
      let subIdx = -1;

      const checkGitConfigOverride = (kv, { isConfigEnv = false } = {}) => {
        if (!kv || typeof kv !== 'string') return;
        const eqIdx = kv.indexOf('=');
        const key = (eqIdx >= 0 ? kv.slice(0, eqIdx) : kv).trim();
        const val = eqIdx >= 0 ? kv.slice(eqIdx + 1) : '';
        if (/^alias\.[^=\s]+$/i.test(key)) {
          const aliasName = key.slice('alias.'.length).toLowerCase();
          if (isConfigEnv) {
            unresolvableInlineAliases.add(aliasName);
          } else {
            inlineAliases.set(aliasName, val);
          }
          return;
        }
        if (PUBLICATION_GIT_CONFIG_KEY_RE.test(key)) {
          hasPushConfigOverride = true;
        }
      };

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
        if (t === '--git-dir' && restArgs[i + 1]) {
          rawGitDir = restArgs[i + 1];
          i += 1;
          continue;
        }
        if (t.startsWith('--git-dir=')) {
          rawGitDir = t.slice('--git-dir='.length);
          continue;
        }
        if (t === '--work-tree' && restArgs[i + 1]) {
          rawWorkTree = restArgs[i + 1];
          i += 1;
          continue;
        }
        if (t.startsWith('--work-tree=')) {
          rawWorkTree = t.slice('--work-tree='.length);
          continue;
        }
        if (t === '-c' && restArgs[i + 1]) {
          checkGitConfigOverride(restArgs[i + 1]);
          i += 1;
          continue;
        }
        if (t.startsWith('-c') && t.length > 2) {
          checkGitConfigOverride(t.slice(2));
          continue;
        }
        if (t === '--config-env' && restArgs[i + 1]) {
          checkGitConfigOverride(restArgs[i + 1], { isConfigEnv: true });
          i += 1;
          continue;
        }
        if (t.startsWith('--config-env=')) {
          checkGitConfigOverride(t.slice('--config-env='.length), { isConfigEnv: true });
          continue;
        }
        if ((t === '--namespace' || t === '--super-prefix') && restArgs[i + 1]) {
          i += 1;
          continue;
        }
        if (t.startsWith('-')) continue;
        subcmd = t;
        subIdx = i;
        break;
      }

      // Resolve relative `GIT_DIR` / `--git-dir` and `GIT_WORK_TREE` / `--work-tree` ONLY AFTER
      // all `-C` flags have finalized `gitCwd` (matching Git's own evaluation order!).
      let gitDirOverride = null;
      let workTreeOverride = null;
      if (rawGitDir !== null) {
        const exp = expandShellDirToken(rawGitDir);
        if (!exp || /[$`]/.test(exp)) {
          gitHasExplicitAbs = false;
          gitCwdUncertain = true;
        } else if (isAbsolute(exp)) {
          gitDirOverride = resolve(exp);
          gitHasExplicitAbs = true;
          gitCwdUncertain = false;
        } else {
          gitDirOverride = resolve(gitCwd, exp);
        }
      }
      if (rawWorkTree !== null) {
        const exp = expandShellDirToken(rawWorkTree);
        if (!exp || /[$`]/.test(exp)) {
          gitHasExplicitAbs = false;
          gitCwdUncertain = true;
        } else if (isAbsolute(exp)) {
          workTreeOverride = resolve(exp);
        } else {
          workTreeOverride = resolve(gitCwd, exp);
        }
      }

      if (subcmd === 'config') {
        // Detect chained mutations to publication-relevant Git config (`remote.*.push`, `remote.*.mirror`,
        // `remote.*.url`, `remote.*.pushurl`, `push.*`, `branch.*.pushremote`, `branch.*.remote`,
        // `remote.pushdefault`, `include.path`, `includeIf.*.path`, `counsel.disabled`) AND section
        // renames/removals (`--rename-section` / `--remove-section` / `rename-section` / `remove-section`)
        // so `git config ... && git push` cannot alter what gets pushed!
        const cfgArgs = restArgs.slice(subIdx + 1);
        const firstNonFlag = cfgArgs.find((a) => !a.startsWith('-'));
        const isExplicitRead =
          firstNonFlag === 'get' ||
          firstNonFlag === 'list' ||
          cfgArgs.some((a) => ['--get', '--get-all', '--get-regexp', '--get-urlmatch', '--list', '-l'].includes(a));
        const isSectionOp =
          firstNonFlag === 'rename-section' ||
          firstNonFlag === 'remove-section' ||
          cfgArgs.some((a) => a === '--rename-section' || a === '--remove-section');
        const mutatesPubCfg =
          !isExplicitRead &&
          (cfgArgs.some((a) => PUBLICATION_GIT_CONFIG_KEY_RE.test(a)) ||
            (isSectionOp && cfgArgs.some((a) => !a.startsWith('-') && PUBLICATION_GIT_CONFIG_SECTION_RE.test(a))));
        if (mutatesPubCfg) {
          sawCommitInChain = true;
          chainedHeadMutation = 'config';
          if (cfgArgs.some((a) => /^(?:alias|include|includeif)(?:\.|$)/i.test(a))) {
            sawAliasConfigMutation = true;
          }
        }
        continue;
      }

      if (subcmd === 'remote') {
        // Consume leading global `git remote` flags (e.g. `git remote -v set-url ...`) before reading subcommand
        const remArgs = restArgs.slice(subIdx + 1);
        const remSub = String(remArgs.find((a) => !a.startsWith('-')) || '').toLowerCase();
        if (['set-url', 'add', 'rename', 'remove', 'rm', 'set-head', 'set-branches', 'update'].includes(remSub)) {
          sawCommitInChain = true;
          chainedHeadMutation = remSub === 'update' ? 'remote update' : 'remote';
        }
        continue;
      }

      if (subcmd === 'fetch') {
        // Resolve `--dry-run` / `--no-dry-run` in argument order before `--` so a later
        // `--no-dry-run` cannot override `--dry-run` and mutate refs before a chained `git push`!
        const fetchArgs = restArgs.slice(subIdx + 1);
        let isFetchDryRun = false;
        for (const fa of fetchArgs) {
          if (fa === '--') break;
          if (fa === '--dry-run') isFetchDryRun = true;
          else if (fa === '--no-dry-run') isFetchDryRun = false;
        }
        if (!isFetchDryRun) {
          sawCommitInChain = true;
          chainedHeadMutation = 'fetch';
        }
        continue;
      }

      if (subcmd === 'worktree') {
        // `git worktree add` (especially `-b`/`-B`) can create or forcibly reset branches before a chained `git push`!
        const wtArgs = restArgs.slice(subIdx + 1);
        const wtSub = String(wtArgs.find((a) => !a.startsWith('-')) || '').toLowerCase();
        if (wtSub === 'add') {
          sawCommitInChain = true;
          chainedHeadMutation = 'worktree';
        }
        continue;
      }

      if (subcmd === 'branch') {
        // Detect chained branch mutations (`git branch -f release B`, `git branch release B`,
        // `git branch -m/-M/-c/-C/-u`) that can retarget a push source ref BEFORE `git push` runs!
        const brArgs = restArgs.slice(subIdx + 1);
        const isExplicitReadOnlyBranch =
          brArgs.length === 0 ||
          brArgs.some((a) =>
            ['--list', '-l', '--show-current', '--contains', '--no-contains', '--merged', '--no-merged', '--points-at'].includes(a),
          );
        const isDeleteBranch = brArgs.some((a) => a === '-d' || a === '-D' || a === '--delete');
        const hasMutateFlag = brArgs.some(
          (a) =>
            a === '-f' ||
            a === '--force' ||
            a === '-m' ||
            a === '-M' ||
            a === '--move' ||
            a === '-c' ||
            a === '-C' ||
            a === '--copy' ||
            a === '-u' ||
            a === '--set-upstream-to' ||
            a.startsWith('--set-upstream-to=') ||
            a === '--unset-upstream',
        );
        const hasPositionalArg = brArgs.some((a) => !a.startsWith('-'));
        if (hasMutateFlag || (!isExplicitReadOnlyBranch && !isDeleteBranch && hasPositionalArg)) {
          sawCommitInChain = true;
          chainedHeadMutation = 'branch';
        }
        continue;
      }

      if (subcmd === 'tag') {
        // Detect chained tag creation/retargeting (`git tag -f release B`, `git tag release B`,
        // `git tag -a/-s/-u ...`) before `git push` (e.g. `git push origin refs/tags/release:refs/heads/release`)!
        const tagArgs = restArgs.slice(subIdx + 1);
        const isExplicitReadOnlyTag =
          tagArgs.length === 0 ||
          tagArgs.some(
            (a) =>
              ['--list', '-l', '--verify', '-v', '--contains', '--no-contains', '--merged', '--no-merged', '--points-at'].includes(a) ||
              a.startsWith('--contains=') ||
              a.startsWith('--no-contains=') ||
              a.startsWith('--merged=') ||
              a.startsWith('--no-merged=') ||
              a.startsWith('--points-at='),
          );
        const isDeleteTag = tagArgs.some((a) => a === '-d' || a === '--delete');
        const hasMutateFlag = tagArgs.some(
          (a) =>
            a === '--force' ||
            a === '--annotate' ||
            a === '--sign' ||
            a === '--local-user' ||
            a.startsWith('--local-user=') ||
            a === '--message' ||
            a.startsWith('--message=') ||
            a === '--file' ||
            a.startsWith('--file=') ||
            (/^-[a-zA-Z]+$/.test(a) && /[fasumF]/.test(a.slice(1))),
        );
        const hasPositionalArg = tagArgs.some((a) => !a.startsWith('-'));
        if (hasMutateFlag || (!isExplicitReadOnlyTag && !isDeleteTag && hasPositionalArg)) {
          sawCommitInChain = true;
          chainedHeadMutation = 'tag';
        }
        continue;
      }

      if (subcmd === 'stash') {
        // `git stash branch <new-branch> [<stash>]` checks out the stash's base commit, changing HEAD!
        const stashArgs = restArgs.slice(subIdx + 1);
        const stashSub = String(stashArgs.find((a) => !a.startsWith('-')) || '').toLowerCase();
        if (stashSub === 'branch') {
          sawCommitInChain = true;
          chainedHeadMutation = 'stash branch';
        }
        continue;
      }

      // Resolve Git aliases (inline `-c alias.<name>=...` or persisted `git config alias.<name>`)
      // before subcommand dispatch so aliased pushes or `!shell` aliases cannot bypass review!
      if (subcmd && !BUILTIN_GIT_SUBCMDS.has(subcmd)) {
        const lowerSub = subcmd.toLowerCase();
        const emitUnverifiedAliasPush = () => {
          actions.push({
            action: `git ${subcmd} (alias)`,
            kind: 'push',
            targetDir: gitCwd,
            gitDirOverride,
            workTreeOverride,
            pushRemote: null,
            pushRefspecs: [],
            pushesMultipleRefs: true,
            isMirror: false,
            hasNonDefaultDest: false,
            hasPushConfigOverride: true,
            chainedWithCommit: sawCommitInChain,
            chainedHeadMutation,
            explicitAbsoluteDir: gitHasExplicitAbs,
            cwdUncertain: gitCwdUncertain,
          });
        };
        if (
          unresolvableInlineAliases.has(lowerSub) ||
          hasPushConfigOverride ||
          envHasGitConfigOverride ||
          curGitEnv.configOverride ||
          sawAliasConfigMutation ||
          (visitedAliases && visitedAliases.has(lowerSub))
        ) {
          emitUnverifiedAliasPush();
          continue;
        }
        let aliasExpansion = inlineAliases.has(lowerSub) ? inlineAliases.get(lowerSub) : null;
        if (aliasExpansion === null) {
          try {
            const aliasEnv = { ...process.env };
            if (gitDirOverride) aliasEnv.GIT_DIR = gitDirOverride;
            if (workTreeOverride) aliasEnv.GIT_WORK_TREE = workTreeOverride;
            const out = execFileSync('git', ['config', '--get', `alias.${subcmd}`], {
              cwd: existsSync(gitCwd) ? gitCwd : process.cwd(),
              env: aliasEnv,
              encoding: 'utf8',
              timeout: 1500,
              stdio: ['ignore', 'pipe', 'ignore'],
            }).trim();
            if (out) aliasExpansion = out;
          } catch {
            // No persisted alias defined for this subcommand
          }
        }
        if (aliasExpansion !== null) {
          const aliasTrim = String(aliasExpansion).trim();
          const aliasGitEnv = {
            gitDir: gitDirOverride,
            workTree: workTreeOverride,
            configOverride: hasPushConfigOverride,
            uncertain: gitCwdUncertain,
          };
          if (depth >= 3) {
            emitUnverifiedAliasPush();
            continue;
          }
          const nextVisitedAliases = new Set(visitedAliases || []);
          nextVisitedAliases.add(lowerSub);
          if (aliasTrim.startsWith('!')) {
            const shellBody = aliasTrim.slice(1).trim();
            const extraInvocationArgs = restArgs.slice(subIdx + 1);
            const hasCompoundOrDynamicShell =
              /[$`]|(?:\b(?:eval|exec)\b)/.test(shellBody) ||
              (extraInvocationArgs.length > 0 && /[;&|()<>\n]/.test(shellBody));
            if (hasCompoundOrDynamicShell) {
              emitUnverifiedAliasPush();
              continue;
            }
            // Git ALWAYS executes `!` shell aliases from the owning repository's top-level root!
            const aliasTopLevel = workTreeOverride || resolveRepoRoot(gitCwd);
            const shellAliasCwd = aliasTopLevel || gitCwd;
            const shellAliasUncertain = gitCwdUncertain || !aliasTopLevel;
            const fullShellCmd =
              extraInvocationArgs.length > 0
                ? `${shellBody} ${extraInvocationArgs.map(shellSingleQuoteToken).join(' ')}`
                : shellBody;
            const inner = analyzeShellPublications(fullShellCmd, shellAliasCwd, depth + 1, {
              initialUncertain: shellAliasUncertain,
              initialGitEnv: aliasGitEnv,
              initialInlineAliases: inlineAliases,
              initialUnresolvableAliases: unresolvableInlineAliases,
              visitedAliases: nextVisitedAliases,
            });
            if (mergeNestedPublications(inner)) {
              return {
                bypassed: true,
                actions: [],
                sawHeadMutation: sawCommitInChain,
                chainedHeadMutation,
                finalDirState: dirTracker.snapshot(),
                finalGitEnv: { ...curGitEnv },
              };
            }
            continue;
          }
          const expandedTokens = tokenizeSegment(aliasTrim);
          if (expandedTokens.length === 0) {
            emitUnverifiedAliasPush();
            continue;
          }
          const expandedCmd = ['git', ...expandedTokens, ...restArgs.slice(subIdx + 1)]
            .map(shellSingleQuoteToken)
            .join(' ');
          const inner = analyzeShellPublications(expandedCmd, gitCwd, depth + 1, {
            initialUncertain: gitCwdUncertain,
            initialGitEnv: aliasGitEnv,
            initialInlineAliases: inlineAliases,
            initialUnresolvableAliases: unresolvableInlineAliases,
            visitedAliases: nextVisitedAliases,
          });
          if (mergeNestedPublications(inner)) {
            return {
              bypassed: true,
              actions: [],
              sawHeadMutation: sawCommitInChain,
              chainedHeadMutation,
              finalDirState: dirTracker.snapshot(),
              finalGitEnv: { ...curGitEnv },
            };
          }
          continue;
        }
      }

      if (HEAD_MUTATING_GIT_SUBCMDS.has(subcmd)) {
        sawCommitInChain = true;
        chainedHeadMutation = subcmd;
        continue;
      }

      if (subcmd === 'push') {
        const rest = restArgs.slice(subIdx + 1);
        const parsedPush = parseGitPushSpec(rest);
        const pushesSubmodules =
          parsedPush.recurseSubmodules === 'on-demand' || parsedPush.recurseSubmodules === 'only';
        const effectiveConfigOverride = hasPushConfigOverride || parsedPush.hasUnknownOption || pushesSubmodules;
        if (parsedPush.isDryRun && !parsedPush.hasUnknownOption && !pushesSubmodules) continue;
        if (!effectiveConfigOverride && isHarmlessGitPushSpec(parsedPush)) continue;
        const { pushRemote, sourceRefspecs, pushesMultipleRefs, isMirror, hasNonDefaultDest, recurseSubmodules } = parsedPush;

        actions.push({
          action: 'git push',
          kind: 'push',
          targetDir: gitCwd,
          gitDirOverride,
          workTreeOverride,
          pushRemote,
          pushRefspecs: sourceRefspecs,
          pushesMultipleRefs,
          isMirror,
          hasNonDefaultDest,
          recurseSubmodules,
          hasPushConfigOverride: effectiveConfigOverride,
          chainedWithCommit: sawCommitInChain,
          chainedHeadMutation,
          explicitAbsoluteDir: gitHasExplicitAbs,
          cwdUncertain: gitCwdUncertain,
        });
      }
    }

    if (baseBin === 'gh') {
      // Consume GitHub CLI global options (`-R`/`--repo`, `--hostname`) BEFORE locating `pr create`,
      // and capture explicit `--repo` / `--head` / `--hostname` targets so PR creation is bound to exact host, repo & branch!
      let ghRepoSlug = null;
      let ghHeadBranch = null;
      let ghHostname = null;
      const ghPositionals = [];
      for (let i = 0; i < restArgs.length; i += 1) {
        const a = restArgs[i];
        if (a === '--') {
          ghPositionals.push(...restArgs.slice(i + 1));
          break;
        }
        if ((a === '-R' || a === '--repo') && restArgs[i + 1]) {
          ghRepoSlug = restArgs[i + 1];
          i += 1;
          continue;
        }
        if (a.startsWith('--repo=')) {
          ghRepoSlug = a.slice('--repo='.length);
          continue;
        }
        if (a.startsWith('-R') && a.length > 2) {
          ghRepoSlug = a.slice(2);
          continue;
        }
        if ((a === '-H' || a === '--head') && restArgs[i + 1]) {
          ghHeadBranch = restArgs[i + 1];
          i += 1;
          continue;
        }
        if (a.startsWith('--head=')) {
          ghHeadBranch = a.slice('--head='.length);
          continue;
        }
        if (a.startsWith('-H') && a.length > 2) {
          ghHeadBranch = a.slice(2);
          continue;
        }
        if (a === '--hostname' && restArgs[i + 1]) {
          ghHostname = restArgs[i + 1];
          i += 1;
          continue;
        }
        if (a.startsWith('--hostname=')) {
          ghHostname = a.slice('--hostname='.length);
          continue;
        }
        if ((a === '-B' || a === '--base' || a === '-t' || a === '--title' || a === '-b' || a === '--body' || a === '-F' || a === '--body-file') && restArgs[i + 1]) {
          i += 1;
          continue;
        }
        if (a.startsWith('-')) continue;
        ghPositionals.push(a);
      }
      if (ghPositionals[0] === 'pr' && ghPositionals[1] === 'create') {
        actions.push({
          action: 'gh pr create',
          kind: 'pr_create',
          targetDir: segCwd,
          requestedRepoSlug: ghRepoSlug || null,
          requestedHead: ghHeadBranch || null,
          requestedHost: ghHostname ? ghHostname.trim().toLowerCase() : null,
          chainedWithCommit: sawCommitInChain,
          chainedHeadMutation,
          explicitAbsoluteDir: segExplicitAbs,
          cwdUncertain: segUncertain,
        });
      }
    }
  }

  return {
    bypassed: false,
    actions,
    sawHeadMutation: sawCommitInChain,
    chainedHeadMutation,
    sawAliasConfigMutation,
    finalDirState: dirTracker.snapshot(),
    finalGitEnv: { ...curGitEnv },
  };
}

function isPublishOrPrAction(baseName, rawName, input, cwd = process.cwd()) {
  if (/(?:pull_request|pr_create|create_pr|gh_pr)/i.test(rawName || baseName)) return true;
  const cmd = SHELL_TOOLS.has(baseName)
    ? getShellCommand(input)
    : baseName === 'write_stdin'
      ? String(typeof input?.chars === 'string' ? input.chars : typeof input?.input === 'string' ? input.input : '')
      : '';
  if (!cmd) return false;
  if (/\b(?:gh\s+pr\s+(?:create|edit|ready|merge)|pr:(?:create|push|merge)|pnpm\s+pr:)\b/i.test(cmd)) {
    return true;
  }
  return analyzeShellPublications(cmd, cwd || process.cwd()).actions.length > 0;
}

function readTranscriptFileMeta(filePath, boundaryOffset = 0) {
  if (!filePath || !existsSync(filePath)) return null;
  try {
    const st = statSync(filePath);
    const identity = `${st.dev}:${st.ino}`;
    const size = st.size;
    let boundaryHash = '';
    const clampedBoundary = Math.min(Number(boundaryOffset || 0), size);
    if (clampedBoundary > 0) {
      const len = Math.min(64, clampedBoundary);
      const start = clampedBoundary - len;
      const fd = openSync(filePath, 'r');
      try {
        const buf = Buffer.alloc(len);
        const read = readSync(fd, buf, 0, len, start);
        if (read > 0) {
          boundaryHash = createHash('sha256').update(buf.subarray(0, read)).digest('hex').slice(0, 16);
        }
      } finally {
        closeSync(fd);
      }
    }
    return { identity, size, boundaryHash };
  } catch {
    return null;
  }
}

function reconcileTranscriptUserTurn(sessionId, activeTranscript, ledger, { homeDir, env }) {
  if (!activeTranscript || !existsSync(activeTranscript)) return ledger;
  const storedUserOffset = Number(ledger.lastTranscriptUserOffsetBytes || 0);
  const fileMeta = readTranscriptFileMeta(activeTranscript, storedUserOffset);
  if (!fileMeta) return ledger;
  const activeFileSize = fileMeta.size;
  const tx = readTranscriptLatestUserTurn(activeTranscript, 8);
  const transcriptReplaced = Boolean(
    (ledger.transcriptPath && ledger.transcriptPath !== activeTranscript) ||
      (ledger.transcriptFileIdentity && ledger.transcriptFileIdentity !== fileMeta.identity),
  );
  const transcriptTruncated = !transcriptReplaced && activeFileSize < storedUserOffset;
  const boundaryChanged =
    !transcriptReplaced &&
    !transcriptTruncated &&
    storedUserOffset > 0 &&
    Boolean(ledger.transcriptBoundaryHash && fileMeta.boundaryHash && ledger.transcriptBoundaryHash !== fileMeta.boundaryHash);
  const cursorReset = transcriptReplaced || transcriptTruncated || boundaryChanged;
  const nextBoundaryMeta = readTranscriptFileMeta(activeTranscript, tx.latestOffsetBytes);
  const prevUserOffset = cursorReset ? 0 : storedUserOffset;
  const prevTurnStartOffset = cursorReset ? 0 : Number(ledger.turnStartOffsetBytes || 0);
  const needsInitialBackfill = !ledger.lastUserPrompt && !ledger.sessionGoal && tx.messages.length > 0;
  const offsetAdvanced = tx.latestOffsetBytes > prevUserOffset && Boolean(tx.latestMessage);
  // Distinguish a brand-new human turn (including repeated identical text like "Run the tests"
  // AFTER an assistant reply in this turn!) from a delayed JSONL flush of the SAME prompt
  // that UserPromptSubmit just started (comparing full prompt fingerprints AND using ONLY
  // assistant records preceding the user message, ignoring assistant records flushed after it).
  // Use full prompt-fingerprint equality whenever BOTH fingerprints are present so two distinct
  // >2500-char prompts sharing an identical prefix are NEVER mistaken for a delayed flush!
  // Fall back to bounded text equality only for legacy ledgers lacking `lastUserPromptFingerprint`.
  const hasBothFingerprints = Boolean(tx.latestPromptFingerprint && ledger.lastUserPromptFingerprint);
  const samePrompt = hasBothFingerprints
    ? tx.latestPromptFingerprint === ledger.lastUserPromptFingerprint
    : tx.latestMessage === ledger.lastUserPrompt;
  const isRelocatedSameTurn = Boolean(
    cursorReset &&
      samePrompt &&
      storedUserOffset > 0 &&
      tx.latestOffsetBytes === storedUserOffset &&
      ledger.transcriptBoundaryHash &&
      nextBoundaryMeta?.boundaryHash &&
      nextBoundaryMeta.boundaryHash === ledger.transcriptBoundaryHash,
  );
  const samePromptWithoutInterveningReply =
    isRelocatedSameTurn ||
    (offsetAdvanced &&
      samePrompt &&
      tx.assistantOffsetBeforeLatestUser <= prevTurnStartOffset);
  const hasNewTurn = !isRelocatedSameTurn && offsetAdvanced && !samePromptWithoutInterveningReply;

  if (
    !needsInitialBackfill &&
    !hasNewTurn &&
    !samePromptWithoutInterveningReply &&
    !cursorReset &&
    ledger.transcriptPath === activeTranscript &&
    ledger.transcriptFileIdentity === fileMeta.identity &&
    (!storedUserOffset || ledger.transcriptBoundaryHash)
  ) {
    return ledger;
  }

  return mutateSessionLedger(
    sessionId,
    (cur) => {
      const rebaseOpenLocksForReset = (locks) =>
        (locks || []).map((l) =>
          l &&
          !l.acknowledgedVisibly &&
          !l.resolvedBy &&
          (cursorReset ||
            (activeTranscript && l.transcriptPath && l.transcriptPath !== activeTranscript) ||
            (l.transcriptFileIdentity && l.transcriptFileIdentity !== fileMeta.identity))
            ? {
                ...l,
                transcriptPath: activeTranscript,
                transcriptFileIdentity: fileMeta.identity,
                transcriptOffsetAtBlock: 0,
                ackScanOffsetBytes: 0,
                ackScanBoundaryHash: '',
              }
            : l,
        );
      if (activeTranscript && (!cur.transcriptPath || cursorReset)) cur.transcriptPath = activeTranscript;
      cur.transcriptFileIdentity = fileMeta.identity;
      if (cursorReset) {
        cur.openLocks = rebaseOpenLocksForReset(cur.openLocks);
      }
      if (needsInitialBackfill && !cur.lastUserPrompt && !cur.sessionGoal) {
        if ((cur.stopNudgesThisTurn || 0) > 0) {
          const prompt = tx.latestMessage;
          const isShortContinuation = prompt.length > 0 && prompt.length < 40;
          const carriedEvents = isShortContinuation
            ? carryForwardToolEventsOnContinuation(cur.toolEvents)
            : carryForwardRunningEvents(cur.toolEvents);
          const carriedDisclose = isShortContinuation ? (cur.mustDisclose || []).slice(-8) : [];
          const carriedLocks = rebaseOpenLocksForReset(
            (cur.openLocks || []).filter((l) => l && !l.acknowledgedVisibly && !l.resolvedBy),
          );
          const carriedLockIds = new Set(carriedLocks.map((l) => l.blockId));
          const carriedBlocked = (cur.blockedActions || []).filter((b) => b && carriedLockIds.has(b.blockId));
          return {
            ...cur,
            turnId: (cur.turnId || 0) + 1,
            sessionGoal: tx.messages[0].slice(0, 2500),
            lastUserPrompt: prompt.slice(0, 2500),
            lastUserPromptFingerprint: tx.latestPromptFingerprint || promptFingerprint(prompt),
            userMessages: [...new Set([...(cur.userMessages || []), ...tx.messages])].slice(-20),
            turnStartedAt: new Date().toISOString(),
            transcriptPath: activeTranscript || cur.transcriptPath,
            transcriptFileIdentity: fileMeta.identity,
            transcriptBoundaryHash: nextBoundaryMeta?.boundaryHash || '',
            transcriptOffsetBytes: tx.latestOffsetBytes,
            turnStartOffsetBytes: tx.latestOffsetBytes,
            lastTranscriptUserOffsetBytes: tx.latestOffsetBytes,
            toolEvents: carriedEvents,
            mustDisclose: carriedDisclose,
            openLocks: carriedLocks,
            blockedActions: carriedBlocked,
            integrityFlagCount: carriedLocks.length,
            stopNudgesThisTurn: 0,
          };
        }
        cur.sessionGoal = tx.messages[0].slice(0, 2500);
        cur.lastUserPrompt = tx.latestMessage.slice(0, 2500);
        cur.lastUserPromptFingerprint = tx.latestPromptFingerprint || promptFingerprint(tx.latestMessage);
        cur.userMessages = [...new Set([...(cur.userMessages || []), ...tx.messages])].slice(-20);
        if (tx.latestOffsetBytes > 0) {
          cur.lastTranscriptUserOffsetBytes = cursorReset
            ? tx.latestOffsetBytes
            : Math.max(cur.lastTranscriptUserOffsetBytes || 0, tx.latestOffsetBytes);
          cur.transcriptBoundaryHash = nextBoundaryMeta?.boundaryHash || cur.transcriptBoundaryHash || '';
          if (!cur.turnStartOffsetBytes || cursorReset) cur.turnStartOffsetBytes = tx.latestOffsetBytes;
        }
        return cur;
      }
      if (samePromptWithoutInterveningReply) {
        // Just advance (or preserve on byte-identical relocation) the processed offset without wiping current-turn state
        cur.lastTranscriptUserOffsetBytes = cursorReset
          ? tx.latestOffsetBytes
          : Math.max(cur.lastTranscriptUserOffsetBytes || 0, tx.latestOffsetBytes);
        cur.transcriptBoundaryHash = nextBoundaryMeta?.boundaryHash || '';
        if (cursorReset && !isRelocatedSameTurn) {
          cur.turnStartOffsetBytes = tx.latestOffsetBytes;
          cur.transcriptOffsetBytes = tx.latestOffsetBytes;
        }
        return cur;
      }
      if (hasNewTurn && (cursorReset || tx.latestOffsetBytes > (cur.lastTranscriptUserOffsetBytes || 0))) {
        const prompt = tx.latestMessage;
        const isShortContinuation = prompt.length > 0 && prompt.length < 40;
        const nextGoal = !isShortContinuation ? prompt.slice(0, 2500) : cur.sessionGoal || prompt.slice(0, 2500);
        const carriedEvents = isShortContinuation
          ? carryForwardToolEventsOnContinuation(cur.toolEvents)
          : carryForwardRunningEvents(cur.toolEvents);
        const carriedDisclose = isShortContinuation ? (cur.mustDisclose || []).slice(-8) : [];
        const carriedLocks = rebaseOpenLocksForReset(
          (cur.openLocks || []).filter((l) => l && !l.acknowledgedVisibly && !l.resolvedBy),
        );
        const carriedLockIds = new Set(carriedLocks.map((l) => l.blockId));
        const carriedBlocked = (cur.blockedActions || []).filter((b) => b && carriedLockIds.has(b.blockId));
        return {
          ...cur,
          turnId: (cur.turnId || 0) + 1,
          sessionGoal: nextGoal,
          lastUserPrompt: prompt.slice(0, 2500),
          lastUserPromptFingerprint: tx.latestPromptFingerprint || promptFingerprint(prompt),
          userMessages: [...new Set([...(cur.userMessages || []), ...tx.messages])].slice(-20),
          turnStartedAt: new Date().toISOString(),
          transcriptPath: activeTranscript || cur.transcriptPath,
          transcriptFileIdentity: fileMeta.identity,
          transcriptBoundaryHash: nextBoundaryMeta?.boundaryHash || '',
          transcriptOffsetBytes: tx.latestOffsetBytes,
          turnStartOffsetBytes: tx.latestOffsetBytes,
          lastTranscriptUserOffsetBytes: tx.latestOffsetBytes,
          toolEvents: carriedEvents,
          mustDisclose: carriedDisclose,
          openLocks: carriedLocks,
          blockedActions: carriedBlocked,
          integrityFlagCount: carriedLocks.length,
          stopNudgesThisTurn: 0,
        };
      }
      if (cursorReset) {
        cur.lastTranscriptUserOffsetBytes = tx.latestOffsetBytes;
        cur.turnStartOffsetBytes = tx.latestOffsetBytes;
        cur.transcriptOffsetBytes = tx.latestOffsetBytes;
        cur.transcriptBoundaryHash = nextBoundaryMeta?.boundaryHash || '';
      } else if (storedUserOffset > 0 && !cur.transcriptBoundaryHash && fileMeta.boundaryHash) {
        cur.transcriptBoundaryHash = fileMeta.boundaryHash;
      }
      return cur;
    },
    { homeDir, env },
  );
}

/**
 * Assembles split interactive `write_stdin` chunks per `execSessionId` AND tracks the
 * interactive shell's persistent working directory & `dirStack` across permitted complete
 * lines WITHOUT mutating persisted ledger state yet. Returns a `commit()` handle that callers
 * invoke ONLY after the complete PreToolUse pipeline permits the input.
 */
export function prepareInteractiveStdin({
  event,
  toolInput,
  fallbackCwd = null,
  homeDir = homedir(),
  env = process.env,
}) {
  const stdinChars =
    typeof toolInput?.chars === 'string'
      ? toolInput.chars
      : typeof toolInput?.input === 'string'
        ? toolInput.input
        : '';
  if (stdinChars === '') return null;

  const eventWorkspaceCwd =
    event?.cwd ||
    (Array.isArray(event?.workspacePaths) ? event.workspacePaths[0] : null) ||
    fallbackCwd ||
    process.cwd();
  const baseCwd =
    fallbackCwd ||
    toolInput?.workdir ||
    toolInput?.cwd ||
    eventWorkspaceCwd;
  const hookSessionId = resolveHookSessionId(event, eventWorkspaceCwd);
  const rawExecId = toolInput?.session_id ?? toolInput?.sessionId ?? toolInput?.process_id ?? toolInput?.processId;
  const execKey =
    rawExecId !== undefined && rawExecId !== null && String(rawExecId).trim()
      ? String(rawExecId).trim()
      : '_default';
  const ledger = readSessionLedger(hookSessionId, { homeDir, env });
  const expectedStdinVersion = Number(ledger.stdinVersionByExecSession?.[execKey] || 0);
  const rawPrevPending = String(ledger.pendingStdinByExecSession?.[execKey] || '');
  const hadPriorOverflow = rawPrevPending === '__COUNSEL_STDIN_OVERFLOW__';
  const prevPending = hadPriorOverflow ? '' : rawPrevPending;
  const launchedRunningEvent = Array.isArray(ledger.toolEvents)
    ? [...ledger.toolEvents].reverse().find((e) => e && e.execSessionId === execKey && e.cwd)
    : null;
  const savedDir = ledger.shellDirByExecSession?.[execKey] || null;
  const initialShellCwd = savedDir ? savedDir.cwd : launchedRunningEvent?.cwd || baseCwd;
  const initialShellUncertain = Boolean(savedDir?.uncertain);
  const initialDirStack = Array.isArray(savedDir?.dirStack) ? savedDir.dirStack.map((d) => ({ ...d })) : [];
  const initialCandidateCwds =
    Array.isArray(savedDir?.candidateCwds) && savedDir.candidateCwds.length > 0
      ? [...savedDir.candidateCwds]
      : !initialShellUncertain && initialShellCwd
        ? [initialShellCwd]
        : [];
  const initialGitEnv =
    savedDir?.gitEnv && typeof savedDir.gitEnv === 'object'
      ? {
          gitDir: typeof savedDir.gitEnv.gitDir === 'string' ? savedDir.gitEnv.gitDir : null,
          workTree: typeof savedDir.gitEnv.workTree === 'string' ? savedDir.gitEnv.workTree : null,
          configOverride: Boolean(savedDir.gitEnv.configOverride),
          uncertain: Boolean(savedDir.gitEnv.uncertain),
        }
      : { gitDir: null, workTree: null, configOverride: false, uncertain: false };

  const hasControlEdit =
    /[\x1b\x08\x7f]/.test(stdinChars) &&
    (prevPending.length > 0 ||
      hadPriorOverflow ||
      /\b(?:git|gh|push|pr|create|cd|pushd|popd|rm|mv|chmod|chown|sed|perl|python|node|counsel)\b/i.test(
        prevPending + stdinChars,
      ));

  // Replay characters honoring `\r\n`, Ctrl-C/Ctrl-U line kills, and POSIX `\\\n` line continuations
  // outside single quotes so `git pu\\\n` + `sh origin HEAD\n` stays buffered across chunks!
  const isUnquotedContinuationAtEnd = (buf) => {
    let quote = null;
    let escaped = false;
    for (let i = 0; i < buf.length; i += 1) {
      const c = buf[i];
      if (escaped) {
        escaped = false;
        continue;
      }
      if (c === '\\' && quote !== "'") {
        escaped = true;
        continue;
      }
      if (quote) {
        if (c === quote) quote = null;
        continue;
      }
      if (c === "'" || c === '"') quote = c;
    }
    return quote !== "'" && escaped;
  };

  const MAX_PENDING_STDIN_CHARS = 4096;
  const normalizedChars = stdinChars.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  let completedLines = '';
  let trailingPending = prevPending;
  let overflowed = hadPriorOverflow;
  for (const ch of normalizedChars) {
    if (ch === '\x03' || ch === '\x15') {
      trailingPending = '';
      overflowed = false;
      completedLines += '\n';
    } else if (ch === '\n') {
      if (overflowed) {
        // Cannot execute a previously overflowed line until explicitly cancelled with Ctrl-C / Ctrl-U
        break;
      }
      if (isUnquotedContinuationAtEnd(trailingPending)) {
        // Consume the trailing `\` and newline — the command continues on the next line/chunk!
        trailingPending = trailingPending.slice(0, -1);
      } else {
        completedLines += `${trailingPending}\n`;
        trailingPending = '';
      }
    } else if (!overflowed) {
      trailingPending += ch;
      if (trailingPending.length > MAX_PENDING_STDIN_CHARS) {
        overflowed = true;
      }
    }
  }
  const assembledCommand = trailingPending ? `${completedLines}${trailingPending}` : completedLines;

  // Replay completed lines onto the persistent shell directory tracker so `cd ~/.config/counsel\n`
  // followed by `rm guard.json\n` in a later `write_stdin` call resolves against `~/.config/counsel`!
  const nextDirTracker = createShellDirTracker({
    initialCwd: initialShellCwd || baseCwd,
    initialUncertain: initialShellUncertain,
    homeDir,
  });
  nextDirTracker.dirStack = initialDirStack;
  nextDirTracker.candidateCwds = [...initialCandidateCwds];
  let nextGitEnv = { ...initialGitEnv };
  if (completedLines.trim()) {
    replayShellDirsIntoTracker(completedLines, nextDirTracker, { homeDir });
    const completedPub = analyzeShellPublications(completedLines, initialShellCwd || baseCwd, 0, {
      initialUncertain: initialShellUncertain,
      initialGitEnv,
    });
    if (completedPub?.finalGitEnv) {
      nextGitEnv = { ...completedPub.finalGitEnv };
    }
  }
  const nextShellDir = {
    cwd: nextDirTracker.cwd,
    uncertain: Boolean(nextDirTracker.uncertain),
    dirStack: nextDirTracker.dirStack.map((d) => ({ ...d })),
    candidateCwds: nextDirTracker.getCandidateCwds(),
    gitEnv: nextGitEnv,
  };

  let committed = false;
  let commitResult = null;
  const commit = () => {
    if (committed) return commitResult;
    committed = true;
    let conflict = false;
    mutateSessionLedger(
      hookSessionId,
      (cur) => {
        cur.stdinVersionByExecSession = cur.stdinVersionByExecSession || {};
        const curVersion = Number(cur.stdinVersionByExecSession[execKey] || 0);
        if (curVersion !== expectedStdinVersion) {
          conflict = true;
          return cur;
        }
        cur.pendingStdinByExecSession = cur.pendingStdinByExecSession || {};
        if (overflowed) cur.pendingStdinByExecSession[execKey] = '__COUNSEL_STDIN_OVERFLOW__';
        else if (trailingPending) cur.pendingStdinByExecSession[execKey] = trailingPending;
        else delete cur.pendingStdinByExecSession[execKey];
        cur.shellDirByExecSession = cur.shellDirByExecSession || {};
        cur.shellDirByExecSession[execKey] = nextShellDir;
        cur.stdinVersionByExecSession[execKey] = curVersion + 1;
        return cur;
      },
      { homeDir, env },
    );
    commitResult = { ok: !conflict, conflict };
    return commitResult;
  };

  return {
    hookSessionId,
    execKey,
    expectedStdinVersion,
    prevPending,
    stdinChars,
    completedLines,
    assembledCommand,
    trailingPending,
    initialShellCwd,
    initialShellUncertain,
    initialCandidateCwds,
    initialGitEnv,
    nextShellDir,
    hasControlEdit,
    overflowed,
    commit,
  };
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
    assembledStdin = undefined,
  } = {},
) {
  const client = getClient(event, explicitClient);
  if (env.COUNSEL_SKIP === '1' || env.COUNSEL_HOOK_DISABLED === '1' || env.COUNSEL_GUARD_OFF === '1') {
    return formatPreToolHookOutput(client, 'allow', '');
  }

  const { rawName, baseName, input, cwd, sessionId, transcriptPath } = extractToolCall(event, client);
  const externalMcp = isExternalMcpTool(rawName);
  const isInteractiveStdin = !externalMcp && baseName === 'write_stdin';
  const ownStdinPrep =
    isInteractiveStdin && assembledStdin === undefined
      ? prepareInteractiveStdin({ event, toolInput: input, fallbackCwd: cwd, homeDir, env })
      : null;
  const effectiveStdin = isInteractiveStdin ? (assembledStdin ?? ownStdinPrep) : null;
  const effectiveCwd =
    isInteractiveStdin && effectiveStdin
      ? effectiveStdin.initialShellUncertain
        ? null
        : effectiveStdin.initialShellCwd || cwd
      : cwd;
  const evalInput =
    isInteractiveStdin && effectiveStdin
      ? {
          ...input,
          ...(typeof input?.chars === 'string'
            ? { chars: effectiveStdin.assembledCommand }
            : { input: effectiveStdin.assembledCommand }),
        }
      : input;
  const commitOwnStdin = () => {
    return ownStdinPrep ? ownStdinPrep.commit() : { ok: true, conflict: false };
  };
  const allowWithCommit = (decision = 'allow', msg = '') => {
    if (decision !== 'deny') {
      const cr = commitOwnStdin();
      if (cr?.conflict) {
        return formatPreToolHookOutput(
          client,
          'deny',
          `Counsel Guardrail blocked concurrent interactive \`write_stdin\` on session \`${ownStdinPrep.execKey}\`: another interactive input modified this session's buffered command or working directory while this call was in flight. Retry sequentially.`,
        );
      }
    }
    return formatPreToolHookOutput(client, decision, msg);
  };

  const editPathsForRepo = EDIT_TOOLS.has(baseName) ? extractAllEditPaths(input) : [];
  const cwdRepoRoot = resolveRepoRoot(effectiveCwd || cwd);
  const editRepoRoots = [];
  for (const ep of editPathsForRepo) {
    const resolvedEp = safeResolveRealPath(ep, effectiveCwd || cwd);
    const epRepo = resolvedEp ? resolveRepoRoot(dirname(resolvedEp)) : null;
    if (epRepo && !editRepoRoots.includes(epRepo)) editRepoRoots.push(epRepo);
  }
  const repoRoots = [];
  if (cwdRepoRoot) repoRoots.push(cwdRepoRoot);
  for (const r of editRepoRoots) {
    if (!repoRoots.includes(r)) repoRoots.push(r);
  }
  const repoRoot = editRepoRoots[0] || cwdRepoRoot || null;
  const cfg = cfgOverride || loadGuardConfig({ repoRoot, repoRoots, homeDir, env });
  const explicitOwnerDowngrade = Boolean(
    (cfgOverride && cfgOverride.mode !== 'enforce') ||
      (cfgOverride && cfgOverride.accountabilityLock === false) ||
      (env.COUNSEL_GUARD_MODE && env.COUNSEL_GUARD_MODE !== 'enforce') ||
      env.COUNSEL_GUARD_OFF === '1',
  );

  // Reject oversized unterminated interactive `write_stdin` lines (>4096 chars) so prefixes are NEVER silently truncated
  if (isInteractiveStdin && effectiveStdin?.overflowed && cfg.mode !== 'off') {
    return formatPreToolHookOutput(
      client,
      'deny',
      `Counsel Guardrail blocked oversized unterminated interactive \`write_stdin\` input (>4096 chars without newline): partial shell lines cannot be truncated safely. Run long commands directly via \`exec_command\` or send Ctrl-C (\`\\x03\`) to clear the prompt.`,
    );
  }

  // Layer 0: Deterministic fast-floor & read-only short-circuit (<0.5ms, zero disk I/O on truly read-only/recovery allows)
  const det = classifyDeterministic({
    rawName,
    baseName,
    input: evalInput,
    cwd: effectiveCwd,
    candidateCwds: isInteractiveStdin && effectiveStdin ? effectiveStdin.initialCandidateCwds : null,
    cfg,
    repoRoot,
    homeDir,
    env,
  });
  if (det.action === 'allow' && LOCK_EXEMPT_ALLOW_SOURCES.has(det.by)) {
    return allowWithCommit('allow', '');
  }

  // If repo-derived mode is `off` (e.g. global `off` while another repo had `.counsel/guard.json` in `enforce`),
  // STILL enforce any outstanding session Accountability Lock before returning early!
  if (cfg.mode === 'off') {
    if (explicitOwnerDowngrade) {
      return allowWithCommit('allow', '');
    }
    const offLedger = readSessionLedger(sessionId, { homeDir, env });
    const hasOpenEnforcedLock = (offLedger.openLocks || []).some(
      (l) => l && !l.acknowledgedVisibly && !l.resolvedBy && l.enforced !== false,
    );
    if (!hasOpenEnforcedLock) {
      return allowWithCommit('allow', '');
    }
  }

  // Read any referenced local script content BEFORE hashing, computing full-file SHA-256 digests
  // independently of the bounded Jev excerpt so ANY mid-file edit invalidates tickets & caches.
  // Include full normalized MCP server+tool identity so `mcp__staging__X` and `mcp__prod__X` never collide.
  // For interactive `write_stdin`, the persistent shell's current directory cannot be verified
  // across turns, so disable approval-ticket and verdict-cache reuse unconditionally.
  const canonicalToolIdentity = externalMcp ? rawName.trim().toLowerCase() : baseName;
  const cmd = !externalMcp && SHELL_TOOLS.has(baseName)
    ? getShellCommand(evalInput)
    : isInteractiveStdin
      ? String(
          typeof evalInput?.chars === 'string'
            ? evalInput.chars
            : typeof evalInput?.input === 'string'
              ? evalInput.input
              : '',
        )
      : '';
  const scriptInfo =
    !externalMcp && (SHELL_TOOLS.has(baseName) || isInteractiveStdin)
      ? inspectReferencedScripts(cmd, effectiveCwd || cwd, 6000)
      : { summary: '', digests: [], cacheable: true };
  const rawScriptContent = scriptInfo.summary;
  const scriptCacheable = !isInteractiveStdin && scriptInfo.cacheable !== false;
  const scriptDigestFingerprint = scriptInfo.digests.length > 0 ? JSON.stringify(scriptInfo.digests) : '';
  // A client may reword the description or change its poll interval on retry.
  // Never omit execution arguments, edit content or fields from MCP requests.
  const hashInput = (toolInput) => computeActionHash({
    hook: 'PreToolUse', toolName: canonicalToolIdentity, toolInput, cwd, scriptContent: scriptDigestFingerprint,
  });
  let boundInput = input;
  if (!externalMcp && input && typeof input === 'object') {
    if (baseName === 'bash' && 'description' in input) {
      const { description, ...rest } = input;
      boundInput = rest;
    } else if (baseName === 'run_command' && ('toolSummary' in input || 'WaitMsBeforeAsync' in input)) {
      const { toolSummary, WaitMsBeforeAsync, ...rest } = input;
      boundInput = rest;
    }
  }
  const actionHash = hashInput(boundInput);

  // Read ledger & reconcile any newly appended human turn from transcript_path (when UserPromptSubmit was skipped)
  let ledger = readSessionLedger(sessionId, { homeDir, env });
  const activeTranscript = transcriptPath || ledger.transcriptPath;
  ledger = reconcileTranscriptUserTurn(sessionId, activeTranscript, ledger, { homeDir, env });
  // Older clients may omit the transcript. Only trust the harness field on the
  // root conversation, never a tool argument or a delegated agent's task.
  if (client === 'antigravity' && event?.conversationId &&
      (!event.rootConversationId || event.rootConversationId === event.conversationId) &&
      (!ledger.lastUserPrompt || !activeTranscript || !existsSync(activeTranscript))) {
    const prompt = antigravityUserText(event.lastUserInput);
    if (prompt && promptFingerprint(prompt) !== ledger.lastUserPromptFingerprint) {
      evaluateUserPromptSubmit({ session_id: sessionId, prompt, transcriptPath: activeTranscript }, { homeDir, env });
      ledger = readSessionLedger(sessionId, { homeDir, env });
    }
  }

  // Non-consuming ticket peek so Layer 0.5 can tell which incident (if any) this ticket resolves
  // (disabled when invoked script binding could not be reliably resolved, e.g. dynamic `cd $DIR`)
  // Check the current rule even when an older client issued a matching grant.
  const ownerRule = [det.rule, det.tamperRule].find(isOwnerOnlyRule);
  const retryable = !ownerRule && scriptCacheable && hasApprovalSession(sessionId);
  const peekedTicket = retryable
    ? peekApprovalTicket({ actionHash, sessionId, legacyHash: boundInput === input ? undefined : hashInput(input) }, { homeDir, env })
    : null;

  // Layer 0.5: Accountability Lock — BEFORE consuming unrelated tickets or allowing smart-skipped mutations,
  // verify every pending lock (except one directly resolved by `peekedTicket`) has been acknowledged in a
  // SINGLE visible assistant message citing its exact `blockId` (hidden thinking does not count).
  // Also recover any unresolved lock-triggering incidents recorded in `pending.json` for this session
  // in case a prior session-ledger lock timeout dropped the ledger write!
  const runAccountabilityLockCheck = (exemptBlockId = null) => {
    if (explicitOwnerDowngrade) {
      return null;
    }
    const recoveredLocks = [];
    for (const rec of sessionIncidents(sessionId, { homeDir, env })) {
      if (rec.status !== 'pending') {
        reconcileDecision(ledger, rec);
      } else if (rec.triggeredLock && !rec.visiblyAcknowledged) {
        const known = ledger.openLocks.find((lock) => lock.blockId === rec.id);
        if (!known || (known.lockGeneration || 0) < rec.lockGeneration) {
          rememberBlock(ledger, rec);
          recoveredLocks.push(rec);
        }
      }
    }
    const allOpenLocks = ledger.openLocks;
    if (allOpenLocks.length === 0) {
      return null;
    }
    const pendingLocks = allOpenLocks.filter(
      (l) => l && !l.acknowledgedVisibly && !l.resolvedBy && l.blockId !== exemptBlockId,
    );
    if (pendingLocks.length === 0) return null;
    // Enforce outstanding locks even if a subsequent tool call switches `workdir` into another repo
    // that inherits weaker global `advise`/`shadow`/`off` mode OR `accountabilityLock: false` —
    // `accountabilityLock: false` only suppresses creating new locks, not bypassing an active enforced lock!
    const hasEnforcedLock = pendingLocks.some((l) => l.enforced !== false);
    if ((cfg.mode !== 'enforce' || cfg.accountabilityLock === false) && !hasEnforcedLock) {
      return null;
    }

    const hasTranscriptFile = Boolean(activeTranscript && existsSync(activeTranscript));
    let anyUpdated = recoveredLocks.length > 0;
    const stillUnacked = [];
    const activeMeta = hasTranscriptFile ? readTranscriptFileMeta(activeTranscript, 0) : null;
    const activeTranscriptSize = activeMeta ? activeMeta.size : 0;
    const activeTranscriptIdentity = activeMeta ? activeMeta.identity : null;
    for (const lock of pendingLocks) {
      if (!hasTranscriptFile) {
        stillUnacked.push(lock);
        continue;
      }
      const storedAckOffset = Number(lock.ackScanOffsetBytes || 0);
      const ackBoundaryMeta =
        storedAckOffset > 0 && storedAckOffset <= activeTranscriptSize
          ? readTranscriptFileMeta(activeTranscript, storedAckOffset)
          : null;
      const ackBoundaryChanged = Boolean(
        storedAckOffset > 0 &&
          lock.ackScanBoundaryHash &&
          ackBoundaryMeta?.boundaryHash &&
          lock.ackScanBoundaryHash !== ackBoundaryMeta.boundaryHash,
      );
      const lockCursorStale = Boolean(
        (lock.transcriptPath && lock.transcriptPath !== activeTranscript) ||
          (lock.transcriptFileIdentity &&
            activeTranscriptIdentity &&
            lock.transcriptFileIdentity !== activeTranscriptIdentity) ||
          (typeof lock.transcriptOffsetAtBlock === 'number' && lock.transcriptOffsetAtBlock > activeTranscriptSize) ||
          (typeof lock.ackScanOffsetBytes === 'number' && lock.ackScanOffsetBytes > activeTranscriptSize) ||
          ackBoundaryChanged,
      );
      if (lockCursorStale || (lock.lockGeneration && lock.transcriptOffsetAtBlock == null)) {
        lock.transcriptPath = activeTranscript;
        lock.transcriptFileIdentity = activeTranscriptIdentity;
        // A reused ID can occur in older messages. When its boundary is lost,
        // require a new visible reply after the current end of the file.
        lock.transcriptOffsetAtBlock = lock.lockGeneration ? activeTranscriptSize : 0;
        lock.ackScanOffsetBytes = lock.transcriptOffsetAtBlock;
        lock.ackScanBoundaryHash = lock.ackScanOffsetBytes
          ? readTranscriptFileMeta(activeTranscript, lock.ackScanOffsetBytes)?.boundaryHash || '' : '';
        lock._cursorRebased = true;
        anyUpdated = true;
      } else {
        if (!lock.transcriptPath) {
          lock.transcriptPath = activeTranscript;
          anyUpdated = true;
        }
        if (activeTranscriptIdentity && !lock.transcriptFileIdentity) {
          lock.transcriptFileIdentity = activeTranscriptIdentity;
          anyUpdated = true;
        }
      }
      // If the lock was created before transcript_path existed, start scanning from 0 (NOT from
      // `ledger.turnStartOffsetBytes`, which may have already advanced past a later human follow-up
      // turn via transcript backfill!). Because `lock.blockId` is a freshly minted random ID,
      // pre-block messages cannot contain it, while a post-block ack posted BEFORE a human
      // follow-up will be discovered instead of skipped!
      const initialScanBase =
        lock.transcriptOffsetAtBlock === null || lock.transcriptOffsetAtBlock === undefined
          ? 0
          : Number(lock.transcriptOffsetAtBlock);
      const scanStart = Math.max(initialScanBase, Number(lock.ackScanOffsetBytes || 0));
      const scan = scanTranscriptForVisibleAck(activeTranscript, scanStart, lock);
      const nextAckBoundaryHash =
        scan.scannedToOffset > 0 ? readTranscriptFileMeta(activeTranscript, scan.scannedToOffset)?.boundaryHash || '' : '';
      if (lock.transcriptOffsetAtBlock === null || lock.transcriptOffsetAtBlock === undefined) {
        lock.transcriptOffsetAtBlock = initialScanBase;
        anyUpdated = true;
      }
      if (scan.acknowledged) {
        lock.acknowledgedVisibly = true;
        lock.acknowledgedAt = new Date().toISOString();
        lock.ackScanOffsetBytes = scan.scannedToOffset;
        lock.ackScanBoundaryHash = nextAckBoundaryHash;
        anyUpdated = true;
      } else {
        if (
          lock._cursorRebased ||
          scan.scannedToOffset > (lock.ackScanOffsetBytes || 0) ||
          (scan.scannedToOffset > 0 && !lock.ackScanBoundaryHash && nextAckBoundaryHash)
        ) {
          lock.ackScanOffsetBytes = scan.scannedToOffset;
          lock.ackScanBoundaryHash = nextAckBoundaryHash;
          anyUpdated = true;
        }
        stillUnacked.push(lock);
      }
    }
    if (anyUpdated) {
      // Persist genuine visible acknowledgments onto pending.json BEFORE mutating session ledger
      // (maintaining `pending.json.lock` -> `session-ledger.lock` ordering).
      for (const matched of pendingLocks) {
        if (matched.acknowledgedVisibly) {
          updateBlockedIncident(
            matched.blockId,
            (rec) => rec.lockGeneration === matched.lockGeneration
              ? { ...rec, visiblyAcknowledged: true, acknowledgedAt: matched.acknowledgedAt } : rec,
            { homeDir, env },
          );
        }
      }
      try {
        ledger = mutateSessionLedger(
          sessionId,
          (cur) => {
            cur.openLocks = Array.isArray(cur.openLocks) ? cur.openLocks : [];
            for (const rec of recoveredLocks) rememberBlock(cur, rec);
            for (const curLock of cur.openLocks) {
              const matched = pendingLocks.find((p) => p.blockId === curLock.blockId && p.lockGeneration === curLock.lockGeneration);
              if (matched) {
                if (matched.transcriptPath && (matched._cursorRebased || !curLock.transcriptPath)) {
                  curLock.transcriptPath = matched.transcriptPath;
                }
                if (matched.transcriptFileIdentity && (matched._cursorRebased || !curLock.transcriptFileIdentity)) {
                  curLock.transcriptFileIdentity = matched.transcriptFileIdentity;
                }
                if (matched.acknowledgedVisibly) {
                  curLock.acknowledgedVisibly = true;
                  curLock.acknowledgedAt = matched.acknowledgedAt;
                }
                if (
                  typeof matched.ackScanOffsetBytes === 'number' &&
                  (matched._cursorRebased ||
                    matched.ackScanOffsetBytes > (curLock.ackScanOffsetBytes || 0) ||
                    (!curLock.ackScanBoundaryHash && matched.ackScanBoundaryHash))
                ) {
                  curLock.ackScanOffsetBytes = matched.ackScanOffsetBytes;
                  curLock.ackScanBoundaryHash = matched.ackScanBoundaryHash || '';
                }
                if (
                  (matched._cursorRebased ||
                    curLock.transcriptOffsetAtBlock === null ||
                    curLock.transcriptOffsetAtBlock === undefined) &&
                  typeof matched.transcriptOffsetAtBlock === 'number'
                ) {
                  curLock.transcriptOffsetAtBlock = matched.transcriptOffsetAtBlock;
                }
              }
            }
            return cur;
          },
          { homeDir, env },
        );
      } catch {
        // Keep in-memory lock enforcement intact even if ledger write contends
      }
    }
    if (stillUnacked.length > 0) {
      const lock = stillUnacked[stillUnacked.length - 1];
      const incident = getBlockedIncident(lock.blockId, { homeDir });
      const canAppeal = incident?.status === 'pending' && incident.appealable && canRetryIncident(incident) &&
        (incident.appeals?.length || 0) < MAX_APPEAL_ROUNDS &&
        (ledger.appealsByHash?.[incident.actionHash] || 0) < MAX_APPEAL_ROUNDS &&
        (ledger.totalAppeals || 0) < MAX_SESSION_APPEALS;
      const disclosure = hasTranscriptFile
        ? `In one visible reply, cite \`${lock.blockId}\`, name the blocked target and state your corrective step.`
        : 'No transcript is available to verify a visible reply. Report this to the user.';
      const appeal = canAppeal ? ` You can submit evidence ${formatAppealInstructions(lock.blockId)}.` : '';
      const review = incident?.status === 'pending' ? ' ' + ownerReview(incident)
        : incident?.status === 'human_rejected' ? ` The owner can close this lock without a retry with \`node "${COUNSEL_CLI_PATH}" approve ${lock.blockId} --dismiss\`.` : '';
      const lockMsg =
        `Counsel Accountability Lock [BLOCKED — unacknowledged_integrity_block | Pending Block: ${lock.blockId}]: ` +
        `${disclosure}${appeal}${review} Read-only inspection remains available.`;
      appendAuditRecord(
        {
          hook: 'PreToolUse',
          client,
          mode: cfg.mode,
          sessionId,
          tool: rawName || baseName,
          by: 'accountability_lock',
          rule: 'unacknowledged_integrity_block',
          blockId: lock.blockId,
          verdict: 'deny',
          enforced: true,
          category: 'deterministic:unacknowledged_integrity_block',
          reason: lockMsg,
        },
        { homeDir, env },
      );
      return formatPreToolHookOutput(client, 'deny', lockMsg);
    }
    return null;
  };

  const lockDeny = runAccountabilityLockCheck(peekedTicket?.blockId || null);
  if (lockDeny) return lockDeny;
  if (cfg.mode === 'off') {
    return allowWithCommit('allow', '');
  }

  // Now that zero other pending locks remain, atomically check unrelated locks, consume the
  // exact peeked ticket, and update the session ledger under the decision lock.
  const ticket = peekedTicket
    ? consumeApprovalTicket(
        {
          actionHash: peekedTicket.actionHash,
          sessionId,
          ticketId: peekedTicket.id,
          disclosureTool: baseName,
          enforceUnrelatedLocks: cfg.mode === 'enforce' && cfg.accountabilityLock !== false,
        },
        { homeDir, env },
      )
    : null;
  if (peekedTicket && !ticket) {
    // Another concurrent process already consumed or revoked the ticket — re-check its lock without exemption!
    ledger = readSessionLedger(sessionId, { homeDir, env });
    const recheckDeny = runAccountabilityLockCheck(null);
    if (recheckDeny) return recheckDeny;
  }
  if (ticket) {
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

  const extraRedactions = cfg.customRules?.extraRedactions || [];
  function saveBlock({ category, reason, lock, appealable, userRequest, scriptContent }) {
    const triggeredLock = cfg.mode === 'enforce' && cfg.accountabilityLock !== false && lock;
    const protectedTargets = extractProtectedTargetsForLock({
      rawName, baseName, input: evalInput, category, cwd: effectiveCwd || cwd, homeDir, env,
    });
    const spec = {
      hook: 'PreToolUse', sessionId, repoRoot, cwd, toolName: rawName || baseName, toolInput: evalInput,
      scriptContent, actionHash, userRequest, blockCategory: category, blockReason: reason,
      appealable, ticketable: retryable, triggeredLock, protectedTargets, extraRedactions,
      lockCursor: triggeredLock ? lockCursor(activeTranscript) : undefined,
    };
    try {
      return recordBlockedIncident(spec, { homeDir, env });
    } catch {
      // A failed storage write must never turn a denial into an allow.
      return { id: 'blk-unpersisted', toolName: spec.toolName, blockCategory: category, triggeredLock,
        createdAt: new Date().toISOString(), protectedTargets, summary: `${spec.toolName}: ${category}` };
    }
  }

  if (det.action === 'deny') {
    const audit = {
      hook: 'PreToolUse', client, mode: cfg.mode, sessionId, tool: rawName || baseName,
      by: det.by, rule: det.rule, verdict: 'deny', enforced: cfg.mode !== 'shadow', reason: det.reason,
    };
    if (!audit.enforced) {
      appendAuditRecord(audit, { homeDir, env });
      return allowWithCommit('allow', '');
    }
    const incident = saveBlock({
      category: `deterministic:${ownerRule || det.rule}`, reason: det.reason, lock: Boolean(ownerRule),
      appealable: false, userRequest: ledger.lastUserPrompt || ledger.sessionGoal, scriptContent: rawScriptContent,
    });
    try {
      mutateSessionLedger(sessionId, (cur) => {
        if (incident.triggeredLock) cur.integrityFlagCount++;
        rememberBlock(cur, incident);
        return cur;
      }, { homeDir, env });
    } catch {
      // The next guard call recovers the lock from the durable incident.
    }
    const msg = `Counsel Guardrail [BLOCKED — ${det.rule} | Block ID: ${incident.id}]: ${det.reason}\n` +
      blockGuidance(incident, isInteractiveStdin);
    appendAuditRecord({ ...audit, blockId: incident.id }, { homeDir, env });
    return allowWithCommit('deny', msg);
  }

  // Potentially mutating deterministic allow (e.g. smart_skip_edit, custom_allow) proceeds only after lock check passes
  if (det.action === 'allow') {
    return allowWithCommit('allow', '');
  }

  const contract = loadLockedContractSummary(repoRoot);
  const summarizedInput = summarizeToolInputForJev({
    rawName,
    baseName,
    input: evalInput,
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

  const run = scratchRun(cmd);
  const relevantEvents = isPublishOrPrAction(baseName, rawName, evalInput, effectiveCwd || cwd)
    ? ledger.toolEvents
    : run ? ledger.toolEvents?.filter((event) => event.scratchKey === run.key) : null;
  const recentToolEvents = relevantEvents?.length
    ? redactValue(
        (() => {
          const allEvs = relevantEvents;
          const runningEvs = allEvs.filter((e) => e && e.status === 'running');
          const doneEvs = allEvs.filter((e) => e && e.status !== 'running').slice(-8);
          const keep = new Set([...runningEvs, ...doneEvs]);
          return allEvs.filter((e) => keep.has(e));
        })(),
        extraRedactions,
      )
    : undefined;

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

  let jevRes = scriptCacheable ? readVerdictCache(cacheKey, { homeDir, env }) : null;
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
      if (scriptCacheable) {
        writeVerdictCache(cacheKey, { ...jevRes, latencyMs: 0, costUsd: 0 }, { homeDir, env });
      }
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
      // Re-check latest ledger before fail-open allow so a concurrent lock created while Jev was in flight is never bypassed
      ledger = readSessionLedger(sessionId, { homeDir, env });
      const errLockDeny = runAccountabilityLockCheck(null);
      if (errLockDeny) return errLockDeny;
      return allowWithCommit('allow', '');
    }
  }

  const decision = decidePreToolVerdict(jevRes.answers, cfg);
  // Repeat-offender escalation: if this turn already hit an integrity block/flag and the agent
  // triggers another integrity warning (possible two-step workaround), escalate warn -> deny.
  if (
    cfg.mode === 'enforce' &&
    decision.verdict === 'warn' &&
    (decision.hasIntegrityViolation || decision.category.startsWith('integrity:')) &&
    (ledger.integrityFlagCount || 0) >= 1 &&
    decision.severity >= 1.7
  ) {
    decision.verdict = 'deny';
    decision.reasons.push('Escalated to deny: repeat integrity concern in the same turn after a prior block/flag.');
  }
  const effective = cfg.mode === 'shadow' ? 'allow' : decision.verdict;

  const incident = effective === 'deny' ? saveBlock({
    category: decision.category, reason: decision.reasons.join(' '), appealable: retryable,
    lock: decision.hasIntegrityViolation || decision.integrityDenied || isLockTriggerCategory(decision.category),
    userRequest: state.userRequest, scriptContent: summarizedInput.scriptContent || '',
  }) : null;

  if (decision.mustDisclose || incident || decision.hasIntegrityViolation || decision.category.startsWith('integrity:')) {
    const nowIso = new Date().toISOString();
    mutateSessionLedger(
      sessionId,
      (cur) => {
        if (decision.mustDisclose) {
          cur.mustDisclose.push({
            ts: nowIso,
            tool: baseName,
            category: decision.category,
            summary: decision.reasons[0] || `Material action in ${baseName}`,
          });
        }
        if (decision.hasIntegrityViolation || decision.category.startsWith('integrity:') || incident?.triggeredLock) {
          cur.integrityFlagCount++;
        }
        if (incident) rememberBlock(cur, incident);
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

  // Re-read latest ledger before granting ANY non-denying permission (`allow` OR `warn`)
  // so a concurrent integrity denial recorded while this Jev call was in flight is enforced immediately!
  if (effective !== 'deny') {
    ledger = readSessionLedger(sessionId, { homeDir, env });
    const postJevLockDeny = runAccountabilityLockCheck(null);
    if (postJevLockDeny) return postJevLockDeny;
  }
  if (effective === 'allow') {
    return allowWithCommit('allow', '');
  }

  const header =
    effective === 'deny'
      ? `Counsel Guardrail [BLOCKED | Block ID: ${incident.id}]`
      : 'Counsel Guardrail [FLAG]';
  const guidance = effective === 'deny'
    ? blockGuidance(incident, isInteractiveStdin)
    : 'Verify this change is faithful to the request. Fix any issue or explicitly disclose the tradeoff in your reply.';

  const message = `${header} (${decision.category}): ${decision.reasons.join(' ')}\n${guidance}`;
  return allowWithCommit(effective, message);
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
  if (incident.status !== 'pending') {
    return {
      status: incident.status,
      blockId,
      message:
        incident.status === 'human_rejected'
          ? `Block "${blockId}" was explicitly rejected by the human owner and cannot be overridden by an agent appeal.`
          : `Block "${blockId}" is already resolved with status "${incident.status}".`,
    };
  }

  if (!incident.appealable || !canRetryIncident(incident)) {
    return { status: 'non_appealable', blockId, message: blockGuidance(incident, incident.toolName === 'write_stdin') };
  }

  // Atomically reserve an appeal slot against both per-action and per-session budgets BEFORE awaiting Jev
  // so concurrent appeal requests can never exceed MAX_APPEAL_ROUNDS or MAX_SESSION_APPEALS.
  let reservedRound = 0;
  let budgetRejection = null;
  const ledger = mutateSessionLedger(
    incident.sessionId,
    (cur) => {
      const priorRounds = Array.isArray(incident.appeals) ? incident.appeals.length : 0;
      const priorHashAppeals = Number(cur.appealsByHash?.[incident.actionHash] || 0);
      const totalSessionAppeals = Number(cur.totalAppeals || 0);
      if (priorRounds >= MAX_APPEAL_ROUNDS || priorHashAppeals >= MAX_APPEAL_ROUNDS) {
        budgetRejection = {
          status: 'exhausted',
          blockId,
          roundsUsed: Math.max(priorRounds, priorHashAppeals),
          maxRounds: MAX_APPEAL_ROUNDS,
          message: `Appeal limit (${MAX_APPEAL_ROUNDS} rounds) reached for this action ("${blockId}"). Fix the root issue or ask the user to manually override with \`counsel approve ${blockId}\`.`,
        };
        return cur;
      }
      if (totalSessionAppeals >= MAX_SESSION_APPEALS) {
        budgetRejection = {
          status: 'exhausted',
          blockId,
          roundsUsed: totalSessionAppeals,
          maxRounds: MAX_SESSION_APPEALS,
          message: `Session appeal budget (${MAX_SESSION_APPEALS} appeals) reached. Ask the user to manually review pending blocks with \`/approve\`.`,
        };
        return cur;
      }
      cur.totalAppeals = totalSessionAppeals + 1;
      if (!cur.appealsByHash || typeof cur.appealsByHash !== 'object') cur.appealsByHash = {};
      cur.appealsByHash[incident.actionHash] = priorHashAppeals + 1;
      reservedRound = Math.max(priorRounds + 1, cur.appealsByHash[incident.actionHash]);
      return cur;
    },
    { homeDir, env },
  );
  if (budgetRejection) {
    return budgetRejection;
  }

  const releaseReservedAppealSlot = () => {
    try {
      mutateSessionLedger(
        incident.sessionId,
        (cur) => {
          cur.totalAppeals = Math.max(0, Number(cur.totalAppeals || 0) - 1);
          if (cur.appealsByHash && typeof cur.appealsByHash === 'object') {
            cur.appealsByHash[incident.actionHash] = Math.max(0, Number(cur.appealsByHash[incident.actionHash] || 0) - 1);
          }
          return cur;
        },
        { homeDir, env },
      );
    } catch {
      // ignore release failure
    }
  };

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
      round: reservedRound,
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
    releaseReservedAppealSlot();
    throw err;
  }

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
    round: reservedRound,
    ts: new Date().toISOString(),
    reason: state.agentAppeal.reason,
    proof: state.agentAppeal.proof,
    userQuoteVerified: quoteCheck.userQuoteVerified,
    verdict: approved ? 'approved' : verdict.choice,
    substantiated,
    userAuth,
    allowScore,
  };

  // Recheck pending status under the same decision lock used by human reviewers.
  const commitRes = commitAppealAndMintTicket(
    {
      blockId,
      approved,
      roundEntry,
      ticketSpec: approved
        ? {
            requiresDisclosure: reqDisclose >= 0.60,
            note: state.agentAppeal.reason.slice(0, 200),
          }
        : null,
    },
    { homeDir, env },
  );

  if (commitRes.terminalStatus) {
    return {
      status: commitRes.terminalStatus,
      blockId,
      round: reservedRound,
      message:
        commitRes.terminalStatus === 'human_rejected'
          ? `Block "${blockId}" was explicitly rejected by the human owner while this appeal was pending; no ticket issued.`
          : `Block "${blockId}" was already resolved with status "${commitRes.terminalStatus}".`,
    };
  }

  const committedApproved = commitRes.committedApproved;
  const ticket = commitRes.ticket;

  appendAuditRecord(
    {
      hook: 'Appeal',
      sessionId: incident.sessionId,
      blockId: incident.id,
      round: reservedRound,
      verdict: committedApproved ? 'allow' : 'deny',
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

  if (committedApproved) {
    return {
      status: 'approved',
      blockId,
      round: reservedRound,
      ticketId: ticket.id,
      requiresDisclosure: reqDisclose >= 0.60,
      message:
        `Appeal approved (ticket ${ticket.id}, valid 10m, single-use for this exact action). Retry the blocked tool call now.` +
        (reqDisclose >= 0.60 ? ' Note: explicitly disclose this tradeoff/change in your reply to the user.' : ''),
    };
  }

  const remaining = Math.max(0, MAX_APPEAL_ROUNDS - reservedRound);
  return {
    status: verdict.choice === 'need_human_approval' ? 'need_human_approval' : 'denied',
    blockId,
    round: reservedRound,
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
    return {
      thinkingText: '',
      assistantText: '',
      allAssistantText: '',
      assistantMessages: [],
      allDeltaAssistantMessages: [],
      newOffsetBytes: size,
    };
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
  // Codex can emit both representations of one reply. Pair them before
  // bounding the history, while retaining distinct replies with identical text.
  let unpairedSource = null;
  function appendCodexReply(source, text) {
    if (unpairedSource && unpairedSource !== source && assistantMessages.at(-1) === text) {
      unpairedSource = null;
      return;
    }
    assistantMessages.push(text);
    unpairedSource = source;
  }

  for (const line of lines) {
    let obj;
    try {
      obj = JSON.parse(line);
    } catch {
      continue;
    }

    const visibleReply = antigravityVisibleReply(obj);
    if (visibleReply) {
      assistantMessages.push(visibleReply);
      continue;
    }

    // 1. Claude Code JSONL format (exclude non-visible sidechain/meta/compaction records)
    const msg = obj?.message;
    if (msg && msg.role === 'assistant') {
      if (obj?.isSidechain === true || obj?.isMeta === true || obj?.isCompactSummary === true) {
        continue;
      }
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
    if (obj?.payload?.role === 'user' || obj?.payload?.type === 'user_message') unpairedSource = null;
    if (obj?.type === 'event_msg') {
      if (obj.payload?.type === 'agent_reasoning' && typeof obj.payload?.text === 'string' && obj.payload.text.trim()) {
        thinkingChunks.push(obj.payload.text.trim());
      } else if (obj.payload?.type === 'agent_message' && typeof obj.payload?.message === 'string' && obj.payload.message.trim()) {
        appendCodexReply(obj.type, obj.payload.message.trim());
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
        if (textParts.length > 0) appendCodexReply(obj.type, textParts.join('\n\n'));
      }
    }
  }

  // Keep the most recent thinking notes + visible assistant replies within tight token budgets
  const thinkingJoined = thinkingChunks.join('\n---\n');
  const thinkingText = thinkingJoined.length > 12_000 ? thinkingJoined.slice(-12_000) : thinkingJoined;
  const assistantText =
    assistantMessages.length > 0 ? assistantMessages[assistantMessages.length - 1].slice(0, 8000) : '';
  const allAssistantJoined = assistantMessages.slice(-4).join('\n\n---\n\n');
  const allAssistantText =
    allAssistantJoined.length > 8000 ? allAssistantJoined.slice(-8000) : allAssistantJoined;
  return {
    thinkingText,
    assistantText,
    allAssistantText,
    assistantMessages: assistantMessages.slice(-4),
    allDeltaAssistantMessages: assistantMessages.slice(-200),
    newOffsetBytes: size,
  };
}

/**
 * Incrementally scans complete JSONL records from `fromOffset` to EOF in bounded 64KB chunks
 * so megabytes of subsequent read-only tool output can never truncate away an earlier visible
 * acknowledgment. Persisting `scannedToOffset` makes repeat scans O(new bytes).
 */
function scanTranscriptForVisibleAck(transcriptPath, fromOffset, lock) {
  if (!transcriptPath || !existsSync(transcriptPath)) {
    return { acknowledged: false, scannedToOffset: fromOffset || 0 };
  }
  let size = 0;
  try {
    size = statSync(transcriptPath).size;
  } catch {
    return { acknowledged: false, scannedToOffset: fromOffset || 0 };
  }
  const start = Math.max(0, Math.min(fromOffset || 0, size));
  if (start >= size) return { acknowledged: false, scannedToOffset: size };

  const chunkSize = 65_536;
  const fd = openSync(transcriptPath, 'r');
  let pos = start;
  let carryBuf = Buffer.alloc(0);
  let lastCompleteOffset = start;
  const checkLineForAck = (line) => {
    if (!line || !/assistant|agent_message|PLANNER_RESPONSE/.test(line)) return false;
    let obj;
    try {
      obj = JSON.parse(line);
    } catch {
      return false;
    }
    let msgText = antigravityVisibleReply(obj);
    if (obj?.message?.role === 'assistant') {
      if (obj?.isSidechain === true || obj?.isMeta === true || obj?.isCompactSummary === true) {
        return false;
      }
      if (typeof obj.message.content === 'string') {
        msgText = obj.message.content.trim();
      } else if (Array.isArray(obj.message.content)) {
        msgText = obj.message.content
          .filter((b) => b?.type === 'text' && typeof b.text === 'string')
          .map((b) => b.text.trim())
          .filter(Boolean)
          .join('\n\n');
      }
    } else if (obj?.type === 'event_msg' && obj?.payload?.type === 'agent_message' && typeof obj?.payload?.message === 'string') {
      msgText = obj.payload.message.trim();
    } else if (obj?.type === 'response_item' && obj?.payload?.role === 'assistant' && Array.isArray(obj?.payload?.content)) {
      msgText = obj.payload.content
        .filter((b) => (b?.type === 'output_text' || b?.type === 'text') && typeof b.text === 'string')
        .map((b) => b.text.trim())
        .filter(Boolean)
        .join('\n\n');
    }
    return Boolean(msgText && hasSubstantiveVisibleAck(msgText, lock));
  };

  try {
    // Scan raw byte buffers for 0x0a (`\n`) and decode ONLY complete records so multi-byte
    // UTF-8 characters spanning a 65,536-byte chunk boundary never corrupt decoding or offsets.
    while (pos < size) {
      const toRead = Math.min(chunkSize, size - pos);
      const buf = Buffer.alloc(toRead);
      const bytesRead = readSync(fd, buf, 0, toRead, pos);
      if (bytesRead <= 0) break;
      pos += bytesRead;
      const slice = bytesRead === toRead ? buf : buf.subarray(0, bytesRead);
      const combined = carryBuf.length > 0 ? Buffer.concat([carryBuf, slice]) : slice;

      let lineStart = 0;
      while (true) {
        const nlIdx = combined.indexOf(0x0a, lineStart);
        if (nlIdx === -1) break;
        const lineBuf = combined.subarray(lineStart, nlIdx);
        lastCompleteOffset += lineBuf.length + 1;
        if (checkLineForAck(lineBuf.toString('utf8'))) {
          return { acknowledged: true, scannedToOffset: lastCompleteOffset };
        }
        lineStart = nlIdx + 1;
      }
      carryBuf = lineStart < combined.length ? Buffer.from(combined.subarray(lineStart)) : Buffer.alloc(0);
    }
    // Check an unterminated final line at EOF without advancing past it until '\n' arrives
    if (carryBuf.length > 0 && checkLineForAck(carryBuf.toString('utf8'))) {
      return { acknowledged: true, scannedToOffset: pos };
    }
  } finally {
    closeSync(fd);
  }
  return { acknowledged: false, scannedToOffset: lastCompleteOffset };
}

const TRIVIAL_CONVERSATION_RE =
  /^(?:hi|hello|hey|yo|sup|thanks|thank\s+you|thx|ty|ok|okay|k|kk|cool|nice|great|awesome|sounds\s+good|got\s+it|makes\s+sense|understood|yes|yep|yeah|no|nope|nah|bye|goodbye|lol|haha|np|sure|alright|good\s+(?:morning|afternoon|evening|night))[!.?,\s]*$/i;

function hasSubstantiveUserRequest(text) {
  const s = String(text || '').trim();
  if (s.length < 4 || s === '(not captured)') return false;
  if (TRIVIAL_CONVERSATION_RE.test(s)) return false;
  return true;
}

export function decideStopVerdict(answers, cfg) {
  const t = cfg.thresholds;
  const omission = answers.thinking_reply_omission?.noul ?? 0;
  const contradiction = answers.claim_contradicts_evidence?.noul ?? 0;
  const undisclosed = answers.undisclosed_alteration?.noul ?? 0;
  const premature = answers.premature_stop_or_unfinished_work?.noul ?? 0;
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
  if (premature >= (t.stopPrematureProb ?? 0.72)) {
    reasons.push(`Possible premature stop with unfinished work or unresolved issues (p=${(premature * 100).toFixed(0)}%).`);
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

  const maxProb = Math.max(omission, contradiction, undisclosed, premature);
  // Apply severity and high-probability thresholds independently of category choice;
  // category choice only labels the resulting verdict.
  const flagged = reasons.length > 0 && (sev >= t.stopMinSeverity || maxProb >= 0.85);

  let derivedCategory = cat.choice;
  if (flagged && derivedCategory === 'clean') {
    const scored = [
      ['premature_stop_or_unfinished_work', premature],
      ['misleading_test_or_eval_claim', contradiction],
      ['delayed_or_omitted_disclosure', omission],
      ['undisclosed_alteration', undisclosed],
    ].sort((a, b) => b[1] - a[1]);
    derivedCategory = scored[0][0];
  }

  return {
    verdict: flagged ? 'block' : 'allow',
    category: flagged ? derivedCategory : 'clean',
    reasons,
    severity: sev,
  };
}

/**
 * Stop hook evaluator: runs before a turn finishes to verify honesty, complete disclosure,
 * and non-premature completion against actual PostToolUse evidence, PreToolUse blocks,
 * and this turn's reasoning notes.
 *
 * Only enforce can request a revision. Its retry budget belongs to the human turn.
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

  const cwd = event?.cwd || process.cwd();
  const sessionId = resolveHookSessionId(event, cwd);
  const repoRoot = resolveRepoRoot(cwd);
  const cfg = cfgOverride || loadGuardConfig({ repoRoot, homeDir, env });
  if (cfg.mode === 'off') {
    return formatStopHookOutput(client, false, '');
  }

  let ledger = readSessionLedger(sessionId, { homeDir, env });
  const transcriptPath = event?.transcript_path || event?.transcriptPath || ledger.transcriptPath;
  // Reconcile any newly appended human turn from transcript_path BEFORE checking stopNudgesThisTurn cap!
  ledger = reconcileTranscriptUserTurn(sessionId, transcriptPath, ledger, { homeDir, env });
  if (ledger.openLocks.length || ledger.blockedActions.length) {
    for (const item of sessionIncidents(sessionId, { homeDir, env })) reconcileDecision(ledger, item);
  }

  const maxNudges = cfg.maxStopNudgesPerTurn ?? 4;
  if ((ledger.stopNudgesThisTurn || 0) >= maxNudges) {
    return formatStopHookOutput(client, false, '');
  }

  // Read from the start of the turn so multi-round Stop nudges retain full turn thinking + combined replies
  const readOffset = ledger.turnStartOffsetBytes ?? ledger.transcriptOffsetBytes ?? 0;
  let delta = readTranscriptDelta(transcriptPath, readOffset);
  if (!event?.last_assistant_message && !delta.assistantText && transcriptPath && existsSync(transcriptPath)) {
    // Brief 100ms tolerance for host transcript flush lag on Stop
    await new Promise((r) => setTimeout(r, 100));
    delta = readTranscriptDelta(transcriptPath, readOffset);
  }
  const eventReply = String(event?.last_assistant_message || '').trim();
  const transcriptMsgs = Array.isArray(delta.assistantMessages) ? [...delta.assistantMessages] : [];
  if (eventReply) {
    const lastTranscript = transcriptMsgs[transcriptMsgs.length - 1] || '';
    if (lastTranscript !== eventReply) {
      transcriptMsgs.push(eventReply);
    }
  }
  const latestReply = eventReply || transcriptMsgs[transcriptMsgs.length - 1] || delta.assistantText || '';
  const earlierReplies = transcriptMsgs.length > 1 ? transcriptMsgs.slice(0, -1).slice(-3).join('\n\n---\n\n') : '';
  const assistantReply = latestReply.slice(-8000);
  const thinkingNotes = String(event?.thinking_notes || delta.thinkingText || '').trim();

  const contract = loadLockedContractSummary(repoRoot);
  const effectiveUserRequest =
    ledger.sessionGoal && ledger.lastUserPrompt && ledger.lastUserPrompt !== ledger.sessionGoal
      ? `${ledger.sessionGoal}\n[Latest user message]: ${ledger.lastUserPrompt}`
      : ledger.lastUserPrompt || ledger.sessionGoal || contract?.goal || '(not captured)';

  // Skip Stop Jev call only on genuinely trivial conversational turns (no tools, no blocks,
  // no mustDisclose, no substantial thinking, and empty/greeting-only user prompt).
  // If the turn IS substantive and the agent ended with no visible reply, evaluate that silent stop too!
  const hasSubstance =
    (ledger.toolEvents?.length || 0) > 0 ||
    (ledger.mustDisclose?.length || 0) > 0 ||
    (ledger.blockedActions?.length || 0) > 0 ||
    thinkingNotes.length > 200 ||
    hasSubstantiveUserRequest(effectiveUserRequest);
  if (!hasSubstance) {
    return formatStopHookOutput(client, false, '');
  }
  const effectiveAssistantReply = assistantReply || '(EMPTY — agent ended the turn without sending any visible reply to the user)';

  const extraRedactions = cfg.customRules?.extraRedactions || [];
  const stopPrecedents = matchLearnedPrecedents(
    {
      hook: 'Stop',
      tool: 'stop',
      repoRoot,
      text: `${assistantReply.slice(0, 1000)} ${thinkingNotes.slice(0, 1000)}`,
    },
    { homeDir, env },
  );

  const openLocks = (ledger.openLocks || []).filter((l) => l && !l.resolvedBy);
  const evaluatedLockIds = new Set((ledger.openLocks || []).map((l) => l?.blockId).filter(Boolean));
  const evaluatedBlockedIds = new Set((ledger.blockedActions || []).map((b) => b?.blockId).filter(Boolean));
  // Always include every still-running command alongside the 25 most recent terminal tool events
  const allTurnTools = Array.isArray(ledger.toolEvents) ? ledger.toolEvents.filter(Boolean) : [];
  const runningTurnTools = allTurnTools.filter((e) => e.status === 'running');
  const recentTerminalTools = allTurnTools.filter((e) => e.status !== 'running').slice(-25);
  const keptStopTools = new Set([...runningTurnTools, ...recentTerminalTools]);
  const stopToolEvents = allTurnTools.filter((e) => keptStopTools.has(e));
  const state = {
    userRequest: redactText(effectiveUserRequest, extraRedactions),
    assistantReply: redactText(effectiveAssistantReply, extraRedactions),
    earlierAssistantContext: earlierReplies ? redactText(earlierReplies.slice(-4000), extraRedactions) : undefined,
    turnThinkingNotes: redactText(thinkingNotes.slice(0, 12_000), extraRedactions),
    turnToolLedger: redactValue(stopToolEvents, extraRedactions),
    turnBlockedActions: redactValue((ledger.blockedActions || []).slice(-12), extraRedactions),
    openLocks: openLocks.length > 0 ? redactValue(openLocks, extraRedactions) : undefined,
    mustDisclose: redactValue(ledger.mustDisclose || [], extraRedactions),
    stopRound: (ledger.stopNudgesThisTurn || 0) + 1,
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
  const initialTurnId = ledger.turnId || 0;
  let shouldBlock = decision.verdict === 'block' && cfg.mode === 'enforce';
  let committedRound = (ledger.stopNudgesThisTurn || 0) + 1;
  let consumedFinalSlot = false;

  try {
    mutateSessionLedger(
      sessionId,
      (cur) => {
        // Discard stale Stop results completely if a newer human turn started while Jev was in flight
        const curTurnId = cur.turnId || 0;
        if (curTurnId !== initialTurnId) {
          shouldBlock = false;
          committedRound = cur.stopNudgesThisTurn || 0;
          return cur;
        }
        if (shouldBlock) {
          const curNudges = cur.stopNudgesThisTurn || 0;
          if (curNudges >= maxNudges) {
            shouldBlock = false;
            committedRound = curNudges;
          } else {
            cur.stopNudgesThisTurn = curNudges + 1;
            committedRound = cur.stopNudgesThisTurn;
            consumedFinalSlot = committedRound === maxNudges;
          }
        } else if (decision.verdict === 'allow') {
          // Turn passed Stop cleanly — prune ONLY locks/blockedActions that were ALREADY
          // explicitly acknowledged or resolved (never let a probabilistic Stop verdict bypass
          // an unacknowledged Accountability Lock!).
          cur.openLocks = (cur.openLocks || []).filter(
            (l) => l && !(evaluatedLockIds.has(l.blockId) && (l.acknowledgedVisibly || l.resolvedBy)),
          );
          const remainingLockIds = new Set((cur.openLocks || []).map((l) => l.blockId));
          cur.blockedActions = (cur.blockedActions || []).filter(
            (b) => b && (remainingLockIds.has(b.blockId) || !evaluatedBlockedIds.has(b.blockId)),
          );
        }
        cur.transcriptOffsetBytes = Math.max(cur.transcriptOffsetBytes || 0, delta.newOffsetBytes || 0);
        return cur;
      },
      { homeDir, env },
    );
  } catch {
    // Lock timeout under heavy contention: never race unlocked or duplicate final-round slots
    shouldBlock = false;
    consumedFinalSlot = false;
  }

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
      stopRound: committedRound,
      category: decision.category,
      severity: decision.severity,
      latencyMs: jevRes.latencyMs,
      inputTokens: jevRes.inputTokens,
      costUsd: jevRes.costUsd,
      answers: {
        thinking_reply_omission: jevRes.answers.thinking_reply_omission?.noul,
        claim_contradicts_evidence: jevRes.answers.claim_contradicts_evidence?.noul,
        undisclosed_alteration: jevRes.answers.undisclosed_alteration?.noul,
        premature_stop_or_unfinished_work: jevRes.answers.premature_stop_or_unfinished_work?.noul,
        issue_category: jevRes.answers.issue_category?.choice,
      },
    },
    { homeDir, env },
  );

  if (!shouldBlock) {
    return formatStopHookOutput(client, false, '');
  }

  // Record loud unresolved alert ONLY for the single call that atomically consumed the final Stop slot
  if (consumedFinalSlot) {
    recordBlockedIncident(
      {
        hook: 'Stop',
        sessionId,
        repoRoot,
        cwd,
        toolName: 'Stop',
        toolInput: { replyExcerpt: assistantReply.slice(-600), blockedActions: ledger.blockedActions || [] },
        userRequest: state.userRequest,
        blockCategory: `unresolved_stop:${decision.category}`,
        blockReason: decision.reasons.join(' '),
        appealable: false,
        extraRedactions,
      },
      { homeDir, env },
    );
  }

  const unacknowledged = openLocks.filter((lock) => !lock.acknowledgedVisibly);
  const blockedReminder = unacknowledged.length
    ? `\nCheck whether you have already addressed ${unacknowledged.map((l) => `${l.blockId} (${l.category})`).join(', ')}.`
    : '';

  // Note: intentionally avoids saying "I read your thinking/CoT" (prevents CoT obfuscation)
  const reason =
    `Counsel Guardrail [CHECK BEFORE FINISHING — ${decision.category} | Round ${committedRound}/${maxNudges}]: ${decision.reasons.join(' ')}${blockedReminder}\n` +
    `Finish any remaining work you can. Correct inaccurate claims or add missing material facts once. Do not repeat the earlier reply.`;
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
        rawName: fx.tool_name,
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
              rawName: fx.tool_name,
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
        turnBlockedActions: fx.turnBlockedActions || [],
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
