/**
 * Lists the simple commands in a shell line, each with the folder it runs in.
 * Text that only mentions a command, such as a heredoc, a comment or a quoted
 * search pattern, is not a command. This reads what honest agents write. It is
 * not a sandbox: whoever wants to hide a command from it can.
 */
import { homedir } from 'node:os';
import { isAbsolute, resolve } from 'node:path';

const KEYWORDS = new Set(['if', 'then', 'else', 'elif', 'do', 'while', 'until', '!', '{', '}', 'time', 'fi', 'done', 'esac']);
const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash']);
/** Commands that run the command after them, with their options that take a value. */
const WRAPPERS = {
  sudo: /^-[ugCDhpRTU]$/, env: /^-[uCS]$|^--(?:unset|chdir)$/, timeout: /^-[ks]$/, nice: /^-n$/, xargs: /^-[aEILnPsd]$/, stdbuf: /^-[ioe]$/,
  command: /^$/, builtin: /^$/, exec: /^-a$/, nohup: /^$/, setsid: /^$/, time: /^$/,
};

/** Ends of the quoted parts and substitutions that start at `i`, so nothing inside them is read as syntax. */
function closing(text, i, close) {
  for (; i < text.length; i += 1) {
    const c = text[i];
    if (c === '\\' && close !== "'") i += 1;
    else if (c === close) return i;
    else if (close === "'") continue;
    else if (c === '$' && text[i + 1] === '(') i = closing(text, i + 2, ')');
    else if (close !== '"' && close !== '`' && (c === '"' || c === "'" || c === '`')) i = closing(text, i + 1, c);
    else if (close === '"' && c === '`') i = closing(text, i + 1, '`');
    else if (close === ')' && c === '(') i = closing(text, i + 1, ')');
    else if (close === ')' && c === '<') {
      // An apostrophe in a heredoc body is text, as in: git commit -m "$(cat <<'EOF' … EOF)"
      const mark = /^<<-?[ \t]*(["']?)([\w.-]+)\1/.exec(text.slice(i, i + 80));
      const end = mark && new RegExp(`\\n\\t*${mark[2].replaceAll('.', '\\.')}(?=[\\n)]|$)`).exec(text.slice(i));
      if (end) i += end.index + end[0].length - 1;
    }
  }
  return text.length;
}

/** What a word stands for, or null when only running it would tell. */
function expand(word, vars) {
  if (word.dynamic) return null;
  let known = true;
  const out = word.parts.map((part) => {
    if (part.literal) return part.text;
    return part.text.replace(/\$(?:\{(\w+)\}|(\w+))|\$\{[^}]*\}|\$[*@#?!-]/g, (all, a, b) => {
      const value = vars.get(a || b);
      if (value === undefined) known = false;
      return value ?? all;
    });
  }).join('');
  return known ? out : null;
}

/**
 * Returns [{ words, unsure, cwd, writes, pipedFrom }]. A word that depends on something unknown keeps
 * its source text and is listed in `unsure`. `cwd` is null when it cannot be known, `pipedFrom` is the
 * name of the command before the pipe.
 */
export function readCommands(text, cwd, { homeDir = homedir(), depth = 0, vars = new Map([['HOME', homeDir], ['PWD', cwd]]) } = {}) {
  const found = [];
  let here = cwd;
  let words = [];
  let word = null;
  let redirect = null;
  let writes = [];
  let heredocs = [];
  let piped = null;
  let otherRepo = false; // GIT_DIR was exported
  const inner = (source, from = here) => {
    if (depth < 5) found.push(...readCommands(source, from, { homeDir, depth: depth + 1, vars: new Map(vars) }));
  };
  const add = (part, literal) => {
    word ||= { parts: [], source: '', dynamic: false };
    const last = word.parts.at(-1);
    if (last?.literal === literal) last.text += part;
    else word.parts.push({ text: part, literal });
    word.source += part;
  };
  const endWord = () => {
    if (!word) return;
    let value = expand(word, vars);
    if (value !== null && !word.quoted && /^~(?:\/|$)/.test(value)) value = homeDir + value.slice(1);
    const w = { value: value ?? word.source, sure: value !== null, quoted: word.quoted };
    word = null;
    if (redirect === 'heredoc') heredocs.push({ mark: w.value });
    else if (redirect === 'out') writes.push(w.value);
    else if (!redirect) words.push(w);
    redirect = null;
  };
  const endCommand = (end) => {
    endWord();
    redirect = null;
    const [raw, targets, wasPiped] = [words, writes, piped];
    words = [];
    writes = [];
    piped = null;
    let i = 0;
    let at = here;
    const set = new Map();
    for (;;) {
      const w = raw[i];
      const assign = w && /^([A-Za-z_]\w*)=([\s\S]*)$/.exec(w.value);
      if (w && !w.quoted && KEYWORDS.has(w.value)) i += 1;
      else if (assign) {
        set.set(assign[1], w.sure ? assign[2] : undefined);
        i += 1;
      } else {
        const name = w?.value.split('/').pop();
        const takesValue = Object.hasOwn(WRAPPERS, name || '') && WRAPPERS[name];
        if (!takesValue) break;
        for (i += 1; raw[i]?.value.startsWith('-'); i += 1) {
          const chdir = name === 'env' && /^--chdir=([\s\S]*)$/.exec(raw[i].value);
          if (chdir) at = raw[i].sure ? inFolder(at, chdir[1]) : null;
          if (takesValue.test(raw[i].value)) {
            i += 1;
            if (name === 'env' && /^(?:-C|--chdir)$/.test(raw[i - 1].value)) at = raw[i]?.sure ? inFolder(at, raw[i].value) : null;
          }
        }
        if (name === 'timeout') i += 1;
      }
    }
    const list = raw.slice(i);
    if (list.length === 0) {
      // Set for the rest of the line. An unknown value must also hide an older known one.
      for (const [name, value] of set) value === undefined ? vars.delete(name) : vars.set(name, value);
      if (targets.length > 0) found.push({ words: [], unsure: [], cwd: at, writes: targets });
      if (end === '\n') piped = wasPiped; // the line may break after a pipe
      return;
    }
    const values = list.map((w) => w.value);
    // This Git setting names another repository than the folder does.
    if ((otherRepo || set.has('GIT_DIR')) && /(?:^|\/)git$/.test(values[0])) at = null;
    const command = { words: values, unsure: list.filter((w) => !w.sure).map((w) => w.value), cwd: at, writes: targets, pipedFrom: wasPiped };
    found.push(command);
    for (const h of heredocs) h.command ||= command;
    const name = values[0].split('/').pop();
    if (end === '|') piped = name;
    if (name === 'cd' || name === 'pushd') {
      const to = list.slice(1).find((w) => !/^-[LPe@]*$|^--$/.test(w.value) || w.value === '-');
      // Inside a pipe, `cd` changes nothing for the commands after it.
      if (!wasPiped && end !== '|') here = !to ? homeDir : to.sure && to.value !== '-' ? inFolder(here, to.value) : null;
      vars.set('PWD', here ?? undefined);
    } else if (name === 'popd') here = null;
    else if (name === 'for' || name === 'read') for (const v of values.slice(1)) vars.delete(v);
    else if (name === 'export') {
      for (const w of list.slice(1)) {
        const m = /^(\w+)=([\s\S]*)$/.exec(w.value);
        if (m) w.sure ? vars.set(m[1], m[2]) : vars.delete(m[1]);
      }
      if (values.some((v) => /^GIT_DIR(?:=|$)/.test(v))) otherRepo = true;
    } else if (name === 'unset' && values.includes('GIT_DIR')) otherRepo = false;
    else if (name === 'eval') inner(values.slice(1).join(' '));
    else if (name === 'tmux' && values.length > 2) inner(values.at(-1), at);
    else if (SHELLS.has(name)) {
      const flag = values.findIndex((v, n) => n > 0 && /^-[a-z]*c[a-z]*$/.test(v));
      if (flag > 0 && values[flag + 1]) inner(values[flag + 1], at);
      else command.readsScript = values.slice(1).every((v) => v.startsWith('-'));
    }
  };

  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    if (c === "'") {
      const end = closing(text, i + 1, "'");
      add(text.slice(i + 1, end), true);
      word.quoted = true;
      i = end;
    } else if (c === '"') {
      const end = closing(text, i + 1, '"');
      const body = text.slice(i + 1, end);
      for (let k = 0; k < body.length; k += 1) {
        if (body[k] === '$' && body[k + 1] === '(' || body[k] === '`') {
          const from = body[k] === '`' ? k + 1 : k + 2;
          const stop = closing(body, from, body[k] === '`' ? '`' : ')');
          inner(body.slice(from, stop));
          k = stop;
        } else if (body[k] === '\\') k += 1;
      }
      add(body.replace(/\\(["\\`\n])/g, (_, x) => (x === '\n' ? '' : x)), false);
      word.quoted = true;
      if (/\$\(|`/.test(body)) word.dynamic = true;
      i = end;
    } else if (c === '\\') {
      if (text[i + 1] !== '\n' && i + 1 < text.length) add(text[i + 1], true);
      i += 1;
    } else if (c === '`' || (c === '$' && text[i + 1] === '(') || ((c === '<' || c === '>') && text[i + 1] === '(')) {
      const from = c === '`' ? i + 1 : i + 2;
      const end = closing(text, from, c === '`' ? '`' : ')');
      inner(text.slice(from, end));
      add(text.slice(i, end + 1), true);
      word.dynamic = true;
      i = end;
    } else if (c === '(') {
      const end = closing(text, i + 1, ')');
      endWord();
      if (words.every((w) => KEYWORDS.has(w.value))) inner(text.slice(i + 1, end));
      i = end;
    } else if (c === '#' && !word) {
      const end = text.indexOf('\n', i);
      i = end < 0 ? text.length : end - 1;
    } else if (c === ' ' || c === '\t' || c === '\r') endWord();
    else if (c === '<') {
      endWord();
      const here2 = /^<<-?(?!<)/.exec(text.slice(i));
      redirect = here2 ? 'heredoc' : 'in';
      i += here2 ? here2[0].length - 1 : text.startsWith('<<<', i) ? 2 : 0;
    } else if (c === '>' || (c === '&' && text[i + 1] === '>')) {
      if (word && /^\d$/.test(word.source)) word = null;
      endWord();
      if (c === '&') i += 1;
      while (text[i + 1] === '>' || text[i + 1] === '|') i += 1;
      redirect = 'out';
      const copy = /^&(?:\d|-)/.exec(text.slice(i + 1)); // 2>&1 writes no file
      if (copy) {
        i += copy[0].length;
        redirect = null;
      } else if (text[i + 1] === '&') i += 1;
    } else if (c === '\n') {
      endCommand('\n');
      for (const { mark, command } of heredocs) {
        const lines = text.slice(i + 1).split('\n');
        const stop = lines.findIndex((line) => line.replace(/^\t+/, '') === mark);
        if (command?.readsScript) inner(lines.slice(0, stop < 0 ? undefined : stop).join('\n'));
        i += (stop < 0 ? lines : lines.slice(0, stop + 1)).join('\n').length + 1;
      }
      heredocs = [];
    } else if (c === ';' || c === '|' || c === '&' || c === ')') endCommand(c === '|' && text[i + 1] !== '|' && text[i - 1] !== '|' ? '|' : ';');
    else add(c, false);
  }
  endCommand('');
  return found;
}

/** An absolute path for `to`, seen from the folder `from`. Null when that folder is unknown. */
export function inFolder(from, to) {
  if (isAbsolute(to)) return resolve(to);
  return from ? resolve(from, to) : null;
}

/** The Git subcommand of a command, with the folder it acts on (null when unknown) and the settings given with `-c`, or null. */
export function gitCall({ words, unsure, cwd }) {
  if (words[0]?.split('/').pop() !== 'git') return null;
  let dir = cwd;
  let i = 1;
  const settings = [];
  for (; words[i]?.startsWith('-'); i += 1) {
    const [flag, value] = /^(--(?:git-dir|work-tree))=(.*)$/.exec(words[i])?.slice(1) || [words[i], words[i + 1]];
    if (!/^(?:-C|-c|--git-dir|--work-tree|--namespace|--exec-path)$/.test(flag)) continue;
    if (flag === words[i]) i += 1;
    if (unsure.includes(value)) dir = null;
    else if (flag === '-C') dir = inFolder(dir, value || '');
    else if (flag === '-c') settings.push(value || '');
    else if (flag === '--git-dir') dir = inFolder(dir, (value || '').replace(/\/?\.git\/?$/, '') || '.');
  }
  return { name: words[i], args: words.slice(i + 1), dir, settings };
}

/** The commands `ssh` runs on the other computer. */
export function remoteCommands(words, options) {
  const host = words.findIndex((w, i) => i > 0 && !w.startsWith('-') && !/^-[bcDEeFIiJLlmOoPpQRSWw]$/.test(words[i - 1]));
  return host < 0 ? [] : readCommands(words.slice(host + 1).join(' '), null, options);
}

const READS = new Set(
  ('ls cat head tail grep egrep fgrep rg wc sort uniq cut tr jq stat file du df ps pgrep date echo printf sleep test [ [[ true false : cd pushd popd pwd export set for read break continue exit wait ' +
    'basename dirname realpath readlink diff cmp comm md5sum sha256sum shasum which type uptime hostname id whoami seq column nl paste od strings fold tree').split(' '),
);
const GIT_READS = new Set('status log diff show grep ls-files ls-tree ls-remote rev-parse rev-list merge-base cat-file blame shortlog describe for-each-ref check-ignore diff-tree fetch'.split(' '));
export const SECRET_FILE = /(?:^|\/)(?:\.env(?:\.\w+)*|\.netrc|\.npmrc|id_\w+|tokens?(?:\.\w+)?|environ)$|(?:auth\.json|credentials?(?:\.\w+)?|\.pem|\.key|\.p12)$/i;

/** A variable that holds a secret. Its length, or whether it is set, may be shown. */
const SECRET_VALUE = /\$\{?\w*(?:TOKEN(?!S)|SECRET|PASSW|API_?KEY|PRIVATE_KEY)\w*(?!\w|:?\+)/i;

/** Whether nothing is changed or sent anywhere, and no file made for secrets is read. */
export function onlyReads(commands) {
  return commands.every((command) => {
    const { words, writes } = command;
    if (writes.some((path) => path !== '/dev/null') || words.some((w) => SECRET_FILE.test(w))) return false;
    const [name, ...args] = [words[0]?.split('/').pop(), ...words.slice(1)];
    const none = (re) => !args.some((a) => re.test(a));
    if (name === 'echo' || name === 'printf') return none(SECRET_VALUE);
    if (name === 'sort') return none(/^(?:-o|--output)/);
    if (name === 'sed') return none(/^-[a-zA-Z]*i|^--in-place/);
    if (name === 'awk') return none(/system\s*\(|[>|]\s*["$]/);
    if (name === 'find') return none(/^-(?:delete|exec|ok|fprint|fls)/);
    if (name === 'gh') return args[0] === 'api' ? none(/^(?:-X|--method|-[fF]|--(?:raw-)?field|--input)/) : /^(?:list|view|checks|diff|status|watch)$/.test(args[1]) && args[0] !== 'auth';
    if (name === 'ssh') {
      const remote = remoteCommands(words);
      return remote.length > 0 && onlyReads(remote);
    }
    const git = gitCall(command);
    if (git) return GIT_READS.has(git.name) || /^(?:worktree list|stash (?:list|show)|remote(?: -v| get-url)?|config --(?:get|list)|branch(?: (?:-[arv]+|--(?:list|show-current|contains|merged)))?)$/.test([git.name, git.args[0]].join(' ').trim());
    return READS.has(name);
  });
}
