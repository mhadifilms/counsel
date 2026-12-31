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
  'ls cat head tail wc grep egrep rg cut tr jq echo printf cd pwd stat du df which type ps pgrep uname whoami id ' +
    'diff cmp comm column nl basename dirname realpath readlink seq sleep true false test [ [[ md5sum sha256sum shasum ' +
    'ffprobe set exit break continue wait done fi for shopt date',
);
const PREFIX = list('if then else elif do while until ! { time');
const GIT_READ = list(
  'status log show diff rev-parse ls-files ls-tree describe blame merge-base rev-list grep cat-file shortlog show-ref for-each-ref fetch',
);
const GIT_PAIR = list('worktree/list branch/--show-current branch/-a branch/-r branch/-vv remote/-v remote/get-url stash/list');
const GH_READ = list('pr/view pr/list pr/checks pr/diff run/view run/list run/watch repo/view');
const UNSAFE_NAME = /^(?:git|ld_|dyld|path$|bash|env$|pager|less|ifs$|counsel|ripgrep|gh_|home$|xdg)/i;

function safeCommand(words) {
  const [name, ...args] = words;
  if (PLAIN.has(name)) return !args.some((a) => a.startsWith('--pre') || a.startsWith('--hostname-bin'));
  if (name === 'sort') return !args.some((a) => /^-[a-zA-Z]*o|^--[oc]/.test(a));
  if (name === 'uniq') return args.every((a) => a.startsWith('-'));
  if (name === 'find') return !args.some((a) => /^["'\\]*-(?:exec|ok|delete|fprint|fls)/.test(a) || a.includes('$'));
  if (name === 'awk') return !/system|getline|[>|]|^-[^Fv]/m.test(args.join('\n'));
  if (name === 'sed') {
    const script = args.find((a) => !a.startsWith('-')) || '';
    return args.every((a) => !a.startsWith('-') || /^-[nEr]+$/.test(a)) &&
      (/^["']?[0-9,$;p ]+["']?$/.test(script) || /^["'](?:s[/|#]|\/)[^;{}\n]*[/|#][gpd]?["']$/.test(script));
  }
  if (name === 'git') {
    let i = 0;
    while (args[i] === '-C' || args[i] === '--no-pager' || args[i] === '-P') i += args[i] === '-C' ? 2 : 1;
    const [sub, next] = args.slice(i);
    return (GIT_READ.has(sub) || GIT_PAIR.has(`${sub}/${next}`)) &&
      !args.slice(i).some((a) => /^["'\\]*(?:-[a-zA-Z]*[oO]|--(?:o|ext|text|exec|upl))/.test(a) && a !== '--oneline');
  }
  if (name === 'gh') return GH_READ.has(`${args[0]}/${args[1]}`);
  return false;
}

const INLINE = list('python3 python node');
const SPAWNS = /subprocess|os\.system|os\.exec|os\.spawn|popen|runpy|importlib|__import__|exec|child_process|spawn|require\(|import\(|getattr|chr\(|fromcharcode|\\x|\\u/i;

/** Reads commands from `i` to `close` and returns the index after it, or -1 when anything is not provably harmless. */
function scan(text, i, close) {
  let words = [];
  let word = '';
  let inWord = false;
  let start = true; // the next word is a command name
  let redirect = ''; // the next word is an output target or a heredoc marker
  const heredocs = [];
  const endWord = () => {
    if (!inWord) return true;
    const w = word;
    word = '';
    inWord = false;
    if (redirect === '>') {
      redirect = '';
      return w === '/dev/null' || w === '&1' || w === '&2';
    }
    if (redirect === '<<') {
      redirect = '';
      const marker = /^(["']?)([A-Za-z_]\w*)\1$/.exec(w);
      if (marker) heredocs.push({ end: marker[2], literal: marker[1] !== '' });
      return Boolean(marker);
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
    const inline = heredocs.length > 0 && INLINE.has(words[0]) && (words.length === 1 || words[1] === '-');
    const ok = words.length === 0 || inline || safeCommand(words);
    words = [];
    start = true;
    return ok;
  };
  for (; i < text.length; i += 1) {
    const c = text[i];
    if (c === close) return endCommand() && heredocs.length === 0 ? i + 1 : -1;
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
      if (!endWord() || redirect || text[i + 1] === '(' || text[i + 1] === '>') return -1;
      if (text[i + 1] === '<') {
        if (text[i + 2] === '<' || text[i + 2] === '-') return -1;
        redirect = '<<';
        i += 1;
      }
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
      redirect = '>';
    } else if (c === '&' && text[i + 1] === '>') {
      if (!endWord()) return -1;
    } else if (c === ';' || c === '\n' || c === '|' || c === '&') {
      if (!endCommand()) return -1;
      while (c === '\n' && heredocs.length > 0) {
        const { end, literal } = heredocs.shift();
        const stop = `\n${text}\n`.indexOf(`\n${end}\n`, i + 1);
        if (stop < 0) return -1;
        const body = text.slice(i + 1, stop);
        if (SPAWNS.test(body) || (!literal && /[`\\]|\$\(/.test(body))) return -1;
        i = stop + end.length;
      }
    } else {
      word += c;
      inWord = true;
    }
  }
  return close === '' && endCommand() && heredocs.length === 0 ? i : -1;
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
  return !/"mode":"enforce"|"scope":"all"|\[[^\]]/.test(config);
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
    return !matches('results.txt', output) && (isHarmlessShell(command) || !matches('checks.txt', command));
  } catch {
    return false;
  }
}
