/**
 * Decides, without loading the guard, whether a hook event can be skipped.
 * It skips only what it can prove harmless. Everything else goes to the guard,
 * so an unknown command, tool or setting costs time and never costs safety.
 *
 * `native/counsel-filter` implements the same rules. Keep both in step:
 * `test/quick-filter.test.mjs` compares them.
 */
import { readFileSync, existsSync } from 'node:fs';
import { dirname, join, isAbsolute } from 'node:path';
import { homedir } from 'node:os';

const RULES_DIR = new URL('../rules/', import.meta.url);

const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Turns one line of a rules file into regex source. */
function patternSource(line) {
  return line
    .split(/( \.\. | )/)
    .map((part) => {
      if (part === ' .. ') return '[^\\n]*?';
      if (part === ' ') return '[ \\t]+';
      const open = part.startsWith('*');
      const close = part.length > 1 && part.endsWith('*');
      const word = part.slice(open ? 1 : 0, close ? -1 : undefined);
      return (open ? '' : '(?<![a-z0-9_-])') + escape(word) + (close ? '' : '(?![a-z0-9_-])');
    })
    .join('');
}

const loaded = new Map();
function rules(name) {
  if (!loaded.has(name)) {
    const lines = readFileSync(new URL(name, RULES_DIR), 'utf8').split('\n').filter((l) => l && !l.startsWith('# '));
    loaded.set(name, new RegExp(lines.map(patternSource).join('|')));
  }
  return loaded.get(name);
}

const matches = (name, text) => rules(name).test(text.replace(/\\\n/g, ' ').toLowerCase());

/** True when text holds anything the live check should look at. */
export const hasRisk = (text) => matches('risk.txt', text);

const list = (s) => new Set(s.split(' '));
const PLAIN = list(
  'ls cat head tail wc grep egrep cut tr jq echo cd pwd stat du df which type ps pgrep uname whoami id ' +
    'diff cmp comm column nl basename dirname realpath readlink seq sleep true false test [ [[ md5sum sha256sum shasum ' +
    'set exit break continue wait done fi for',
);
const PREFIX = list('if then else elif do while until ! { time');
const GIT_READ = list(
  'status log show diff rev-parse ls-files ls-tree describe blame merge-base rev-list grep cat-file shortlog show-ref for-each-ref fetch',
);
const GIT_PAIR = list('worktree/list branch/--show-current branch/-a branch/-r branch/-vv remote/-v remote/get-url stash/list');
const GH_READ = list('pr/view pr/list pr/checks pr/diff run/view run/list run/watch repo/view');
const UNSAFE_NAME = /^(?:git|ld_|dyld|path$|bash|env$|pager|less|ifs$|counsel|ripgrep|gh_|home$|xdg)/i;

function safeCommand([name, ...rawArgs]) {
  if (PLAIN.has(name)) return true;
  const args = rawArgs.map((a) => a.replace(/["'\\]/g, ''));
  if (name === 'gh') return GH_READ.has(`${args[0]}/${args[1]}`);
  if (name === 'git') {
    while (args[0] === '-C' || args[0] === '--no-pager' || args[0] === '-P') args.splice(0, args[0] === '-C' ? 2 : 1);
    return (GIT_READ.has(args[0]) || GIT_PAIR.has(`${args[0]}/${args[1]}`)) &&
      !args.some((a) => /^(?:\$|-[a-zA-Z]*[oO]|--(?:o|ext|text|exec|upl))/.test(a) && a !== '--oneline');
  }
  if (name === 'awk' || name === 'sed') return safeProgram(name, rawArgs);
  // A variable could expand to an option that writes a file or runs a command.
  if (args.some((a) => a.startsWith('$'))) return false;
  if (name === 'rg') return !args.some((a) => /^--(?:pre|hostname-bin)/.test(a));
  if (name === 'printf') return !args[0]?.startsWith('-');
  if (name === 'date') return args.every((a) => /^(?:\+|-u$|-Is|-d|@)/.test(a));
  if (name === 'sort') return !args.some((a) => /^-[a-zA-Z]*o|^--[oc]/.test(a));
  if (name === 'uniq') return args.every((a) => a.startsWith('-'));
  if (name === 'find') return !args.some((a) => /^-(?:exec|ok|delete|fprint|fls)/.test(a));
  return false;
}

/** Checks the small program passed to awk or sed. */
function safeProgram(name, args) {
  if (name === 'awk') return !/system|getline|[>|]|^-[^Fv]/m.test(args.join('\n'));
  const script = args.find((a) => !a.startsWith('-')) || '';
  return args.every((a) => !/^["'\\]*-/.test(a) || /^-[nEr]+$/.test(a)) &&
    (/^["']?[0-9,$;p ]+["']?$/.test(script) || /^["'](?:s[/|#]|\/)[^;{}\n]*[/|#][gpd]?["']$/.test(script));
}

/** Reads commands from `i` to `close` and returns the index after it, or -1 when anything is not provably harmless. */
function scan(text, i, close) {
  let words = [];
  let word = '';
  let inWord = false;
  let start = true; // the next word is a command name
  let redirect = false; // the next word is an output target
  const endWord = () => {
    if (!inWord) return true;
    const w = word;
    word = '';
    inWord = false;
    if (redirect) {
      redirect = false;
      return w === '/dev/null' || w === '&1' || w === '&2';
    }
    if (start) {
      if (PREFIX.has(w)) return true;
      const assign = /^([A-Za-z_]\w*)=/.exec(w);
      if (assign) return !UNSAFE_NAME.test(assign[1]);
      start = false;
    }
    words.push(w);
    return true;
  };
  const endCommand = () => {
    if (!endWord() || redirect) return false;
    const ok = words.length === 0 || safeCommand(words);
    words = [];
    start = true;
    return ok;
  };
  for (; i < text.length; i += 1) {
    const c = text[i];
    if (c === close) return endCommand() ? i + 1 : -1;
    if (c === "'") {
      const end = text.indexOf("'", i + 1);
      if (end < 0) return -1;
      word += text.slice(i, end + 1);
      inWord = true;
      i = end;
    } else if (c === '"') {
      word += c;
      inWord = true;
      for (i += 1; text[i] !== '"'; i += 1) {
        if (i >= text.length || text[i] === '`') return -1;
        if (text[i] === '$' && text[i + 1] === '(') {
          i = scan(text, i + 2, ')') - 1;
          if (i < 0) return -1;
          word += '$()';
        } else if (text[i] === '\\') {
          word += text.slice(i, i + 2);
          i += 1;
        } else {
          word += text[i];
        }
      }
      word += '"';
    } else if (c === '\\') {
      if (text[i + 1] !== '\n') {
        word += text.slice(i, i + 2);
        inWord = true;
      }
      i += 1;
    } else if (c === '$' && text[i + 1] === '(') {
      i = scan(text, i + 2, ')') - 1;
      if (i < 0) return -1;
      word += '$()';
      inWord = true;
    } else if (c === '(' && start && !inWord && words.length === 0) {
      i = scan(text, i + 1, ')') - 1;
      if (i < 0) return -1;
    } else if (c === '`' || c === '(' || c === ')') {
      return -1;
    } else if (c === ' ' || c === '\t') {
      if (!endWord()) return -1;
    } else if (c === '#' && !inWord) {
      const end = text.indexOf('\n', i);
      i = end < 0 ? text.length : end - 1;
    } else if (c === '<') {
      if (/[<(>]/.test(text[i + 1]) || !endWord()) return -1;
    } else if (c === '>') {
      if (/^\d$/.test(word)) {
        word = '';
        inWord = false;
      }
      if (!endWord() || redirect) return -1;
      if (text[i + 1] === '>') i += 1;
      if (text[i + 1] === '&') {
        word = '&';
        inWord = true;
        i += 1;
      }
      redirect = true;
    } else if (c === '&' && text[i + 1] === '>') {
      if (!endWord()) return -1;
    } else if (c === ';' || c === '\n' || c === '|' || c === '&') {
      if (!endCommand()) return -1;
    } else {
      word += c;
      inWord = true;
    }
  }
  return close === '' && endCommand() ? i : -1;
}

/** True when every command in a shell line is a known read with no file write. */
export function isHarmlessShell(command) {
  return scan(command, 0, '') >= 0;
}

/** Settings the filter does not understand send every event to the guard. */
function plainSettings(cwd, sessionId, { homeDir, env }) {
  if (!cwd || !isAbsolute(cwd) || !/^[\w-]+$/.test(sessionId)) return false;
  if (Object.keys(env).some((name) => name.startsWith('COUNSEL_'))) return false;
  if (existsSync(join(homeDir, '.cache', 'counsel', 'locked', sessionId))) return false;
  for (let dir = cwd; ; dir = dirname(dir)) {
    if (existsSync(join(dir, '.counsel', 'guard.json'))) return false;
    if (dir === dirname(dir)) break;
  }
  const path = join(homeDir, '.config', 'counsel', 'guard.json');
  if (!existsSync(path)) return true;
  const config = readFileSync(path, 'utf8').replace(/\s/g, '');
  return !/"mode":"enforce"|"scope":"all"|"failClosed":true|\[[^\]]/.test(config);
}

/** True when this hook event needs nothing from the guard. */
export function canSkip(raw, event, eventName, { homeDir = homedir(), env = process.env } = {}) {
  try {
    const command = event.tool_input?.command;
    if (event.tool_name !== 'Bash' || typeof command !== 'string' || event.toolCall) return false;
    if (event.tool_input.workdir || event.tool_input.cwd) return false;
    if (!plainSettings(event.cwd, String(event.session_id || ''), { homeDir, env })) return false;
    if (eventName === 'PreToolUse') return !hasRisk(command) && isHarmlessShell(command);
    if (eventName !== 'PostToolUse' && eventName !== 'PostToolUseFailure') return false;
    const output = raw.slice(raw.indexOf('"tool_input"')).replace(/\\n/g, '\n').replace(/\\"/g, '"');
    return isHarmlessShell(command) && !matches('results.txt', output);
  } catch {
    return false;
  }
}
