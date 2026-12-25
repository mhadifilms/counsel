/**
 * Optional Warm Unix-Socket Daemon for Counsel v2.1 Runtime Guardrail.
 *
 * Eliminates Node cold-start (~30ms) and repeated TLS handshakes (~50-70ms) on
 * every PreToolUse / PostToolUse / Stop hook by keeping a single lightweight
 * local process listening on `~/.cache/counsel/guard.sock` (mode 0600, never /tmp).
 *
 * If the daemon is stopped or busy (>25ms connect), `bin/counsel-hook.mjs`
 * transparently falls back to direct in-process execution with zero user impact.
 */

import { spawn } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { createServer, connect } from 'node:net';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { getCounselCacheDir } from './guard-config.mjs';
import { evaluateHookEvent } from './hook.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const IDLE_SHUTDOWN_MS = 4 * 3600 * 1000; // Auto-exit after 4h idle

export function getDaemonSocketPath(homeDir = homedir(), env = process.env) {
  return join(getCounselCacheDir(homeDir, env), 'guard.sock');
}

export function getDaemonPidPath(homeDir = homedir(), env = process.env) {
  return join(getCounselCacheDir(homeDir, env), 'guard-daemon.pid');
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

export function getDaemonStatus({ homeDir = homedir(), env = process.env } = {}) {
  const sockPath = getDaemonSocketPath(homeDir, env);
  const pidPath = getDaemonPidPath(homeDir, env);
  let pid = null;
  if (existsSync(pidPath)) {
    const parsed = Number(readFileSync(pidPath, 'utf8').trim());
    if (Number.isInteger(parsed)) pid = parsed;
  }
  const running = Boolean(pid && isPidAlive(pid) && existsSync(sockPath));
  return { running, pid: running ? pid : null, socketPath: sockPath };
}

export function stopDaemon({ homeDir = homedir(), env = process.env } = {}) {
  const status = getDaemonStatus({ homeDir, env });
  const sockPath = getDaemonSocketPath(homeDir, env);
  const pidPath = getDaemonPidPath(homeDir, env);
  if (status.pid) {
    try {
      process.kill(status.pid, 'SIGTERM');
    } catch {
      // already gone
    }
  }
  for (const p of [sockPath, pidPath]) {
    if (existsSync(p)) {
      try {
        unlinkSync(p);
      } catch {
        // ignore
      }
    }
  }
  return { stopped: Boolean(status.running), pid: status.pid };
}

export function startDaemonDetached({ homeDir = homedir(), env = process.env } = {}) {
  const current = getDaemonStatus({ homeDir, env });
  if (current.running) return { alreadyRunning: true, ...current };

  const runner = resolve(__dirname, '..', 'bin', 'counsel.mjs');
  const child = spawn(process.execPath, [runner, 'guard', 'daemon', '_serve'], {
    detached: true,
    stdio: 'ignore',
    env: { ...env, HOME: homeDir },
  });
  child.unref();
  return { started: true, pid: child.pid, socketPath: getDaemonSocketPath(homeDir, env) };
}

/**
 * Sends a single hook request to the warm daemon if running.
 * Returns `{ hit: true, response }` on success or `{ hit: false, reason }` if unavailable.
 */
export function queryDaemon(
  payload,
  { homeDir = homedir(), env = process.env, connectTimeoutMs = 250, responseTimeoutMs = 12_000 } = {},
) {
  const sockPath = getDaemonSocketPath(homeDir, env);
  if (!existsSync(sockPath)) return Promise.resolve({ hit: false, reason: 'no_socket' });

  return new Promise((resolvePromise) => {
    let settled = false;
    const done = (val) => {
      if (settled) return;
      settled = true;
      resolvePromise(val);
    };

    const socket = connect(sockPath);
    let connected = false;
    const chunks = [];

    const connectTimer = setTimeout(() => {
      if (!connected) {
        socket.destroy();
        done({ hit: false, reason: 'connect_timeout' });
      }
    }, connectTimeoutMs);

    const responseTimer = setTimeout(() => {
      socket.destroy();
      done({ hit: false, reason: 'response_timeout' });
    }, responseTimeoutMs);

    socket.on('connect', () => {
      connected = true;
      clearTimeout(connectTimer);
      socket.end(`${JSON.stringify(payload)}\n`);
    });

    socket.on('data', (chunk) => chunks.push(chunk));
    socket.on('end', () => {
      clearTimeout(connectTimer);
      clearTimeout(responseTimer);
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (parsed.ok === false) {
          done({ hit: false, reason: 'daemon_error', error: parsed.error });
          return;
        }
        done({ hit: true, response: parsed.response ?? null });
      } catch {
        done({ hit: false, reason: 'invalid_json' });
      }
    });
    socket.on('error', () => {
      clearTimeout(connectTimer);
      clearTimeout(responseTimer);
      done({ hit: false, reason: 'socket_error' });
    });
  });
}

/**
 * Runs the foreground Unix-socket daemon server (invoked via `counsel guard daemon _serve`).
 */
export function serveDaemon({ homeDir = homedir(), env = process.env, idleMs = IDLE_SHUTDOWN_MS } = {}) {
  const sockPath = getDaemonSocketPath(homeDir, env);
  const pidPath = getDaemonPidPath(homeDir, env);
  const sockDir = dirname(sockPath);
  mkdirSync(sockDir, { recursive: true, mode: 0o700 });
  try {
    chmodSync(sockDir, 0o700);
  } catch {
    // ignore on platforms without unix chmod
  }
  if (existsSync(sockPath)) {
    try {
      unlinkSync(sockPath);
    } catch {
      // ignore
    }
  }

  let idleTimer = null;
  const resetIdle = () => {
    if (idleTimer) clearTimeout(idleTimer);
    idleTimer = setTimeout(() => shutdown(), idleMs);
    idleTimer.unref();
  };

  const server = createServer({ allowHalfOpen: true }, (conn) => {
    resetIdle();
    const chunks = [];
    conn.on('data', (c) => chunks.push(c));
    conn.on('end', async () => {
      try {
        const req = JSON.parse(Buffer.concat(chunks).toString('utf8').trim());
        const response = await evaluateHookEvent(req.event, {
          eventName: req.eventName || null,
          client: req.client || null,
          pushGateOnly: Boolean(req.pushGateOnly),
          homeDir,
          env: { ...env, ...(req.envOverrides || {}) },
        });
        conn.end(`${JSON.stringify({ ok: true, response })}\n`);
      } catch (err) {
        conn.end(`${JSON.stringify({ ok: false, error: err?.message || String(err), response: null })}\n`);
      }
    });
    conn.on('error', () => {
      // client disconnected
    });
  });

  const shutdown = () => {
    server.close();
    for (const p of [sockPath, pidPath]) {
      if (existsSync(p)) {
        try {
          unlinkSync(p);
        } catch {
          // ignore
        }
      }
    }
    process.exit(0);
  };

  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);

  server.listen(sockPath, () => {
    try {
      chmodSync(sockPath, 0o600);
    } catch {
      // ignore on platforms without unix chmod
    }
    writeFileSync(pidPath, `${process.pid}\n`, 'utf8');
    resetIdle();
  });

  return server;
}
