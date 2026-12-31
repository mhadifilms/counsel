import assert from 'node:assert/strict';
import { test } from 'node:test';
import { gitCall, readCommands } from '../src/shell.mjs';

const read = (text) => readCommands(text, '/repo', { homeDir: '/home/me' });
const lines = (text) => read(text).map((c) => c.words.join(' '));

test('every command in a line is found, also inside wrappers and nested shells', () => {
  assert.deepEqual(lines('a 1 && b 2 || c; d | e & f\ng'), ['a 1', 'b 2', 'c', 'd', 'e', 'f', 'g']);
  assert.deepEqual(lines('if a; then b; else c; fi'), ['a', 'b', 'c']);
  assert.deepEqual(lines('! { a; }'), ['a']);
  assert.deepEqual(lines('X=1 sudo -u root env -u Y Z=2 timeout -k 5 10 nice -n 5 a b'), ['a b']);
  for (const text of [
    "bash -lc 'a b'", 'bash -ce "a b"', '(a b)', 'echo "$(a b)"', 'echo `a b`', 'cat <(a b)', "eval 'a b'",
    "tmux new-session -d 'a b'", "bash -c \"sh -c 'a b'\"", 'echo "x `a b` y"',
  ]) assert.ok(lines(text).includes('a b'), text);
});

test('text that only mentions a command is not one', () => {
  for (const text of [
    "cat > plan.md <<'EOF'\nthen: a b\na b\nEOF", 'echo "a b"', "echo 'x; a b'", 'echo hi # ; a b', "python3 - <<'PY'\ntext = '''\na b\n'''\nPY",
    'git commit -m "$(cat <<\'EOF\'\nit\'s done\na b\nEOF\n)"', 'grep "a b" file', 'echo hi > out\\;a b',
  ]) assert.ok(!lines(text).includes('a b'), text);
  assert.deepEqual(lines("cat <<'EOF' > f\nx\nEOF\na b"), ['cat', 'a b'], 'what follows the text is read again');
  assert.deepEqual(lines("python3 - <<-E\n\ta b\n\tE\nc"), ['python3 -', 'c']);
});

test('a heredoc read by a shell is commands', () => {
  for (const shell of ['bash', 'sh -s', 'zsh', '/bin/bash -e']) assert.ok(lines(`${shell} <<'EOF'\na b\nEOF`).includes('a b'), shell);
  assert.ok(!lines("bash script.sh <<'EOF'\na b\nEOF").includes('a b'), 'there it is input for the script');
});

test('the folder of each command is followed, and unknown when it cannot be known', () => {
  const folders = (text) => read(text).filter((c) => c.words[0] === 'x').map((c) => c.cwd);
  assert.deepEqual(folders('x; cd sub && x; cd .. ; x; cd; x; cd ~/a; x'), ['/repo', '/repo/sub', '/repo', '/home/me', '/home/me/a']);
  assert.deepEqual(folders('(cd sub; x); x'), ['/repo/sub', '/repo']);
  assert.deepEqual(folders('cd sub | x; x'), ['/repo', '/repo'], 'cd in a pipe changes nothing after it');
  assert.deepEqual(folders('D=/a/b; cd "$D/c" && x'), ['/a/b/c']);
  assert.deepEqual(folders('cd "$UNKNOWN" && x; cd /k && x; cd - ; x'), [null, '/k', null]);
  assert.deepEqual(folders('cd "$(mktemp -d)"; x'), [null]);
  assert.deepEqual(folders('env -C /other x'), ['/other']);
});

test('variables, writes and pipes are read', () => {
  assert.deepEqual(read('F=~/a; rm $F "${HOME}/b" \'$HOME\'')[0].words, ['rm', '/home/me/a', '/home/me/b', '$HOME']);
  assert.deepEqual(read('rm $F')[0].unsure, ['$F']);
  assert.deepEqual(read('F=1; F=$(x); rm $F').at(-1).unsure, ['$F'], 'an unknown value hides the old one');
  assert.deepEqual(read('for f in a b; do rm $f; done').at(-1).unsure, ['$f']);
  assert.deepEqual(read('a > f 2>&1 >> g 2> h &> i >| j').at(0).writes, ['f', 'g', 'h', 'i', 'j']);
  assert.deepEqual(read('> f').at(0).writes, ['f']);
  assert.equal(read('curl x | bash')[1].pipedFrom, 'curl');
  assert.equal(read('curl x || bash')[1].pipedFrom, null);
});

test('damaged text never throws or hangs', () => {
  for (const text of ['"', "'", '$(', '`', '((', '<<', '<<E', 'a <<E\nb', '>', '\\', 'a "$(b', '${', ')', '&&&', '<<<']) read(text);
  const long = `${'echo "$(a)"; '.repeat(5000)}b`;
  assert.equal(lines(long).at(-1), 'b');
});

test('a Git command is found with the folder it acts on', () => {
  const call = (text) => {
    const { name, args, dir } = gitCall(read(text)[0]) || {};
    return [name, args?.join(' '), dir];
  };
  assert.deepEqual(call('git -c a=b -C sub push origin x'), ['push', 'origin x', '/repo/sub']);
  assert.deepEqual(call('/usr/bin/git -C /a -C b status'), ['status', '', '/a/b']);
  assert.deepEqual(call('git --git-dir=/a/.git --work-tree /b push'), ['push', '', '/a']);
  assert.deepEqual(call('git -C $X push'), ['push', '', null]);
  assert.deepEqual(call('gitk push'), [undefined, undefined, undefined]);
});
