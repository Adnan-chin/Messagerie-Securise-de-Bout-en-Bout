// test/helpers.js
// -----------------------------------------------------------------------------
// Shared tools for the integration tests.
//   startServer()  : app + WebSocket gateway on a random free port
//   makeIdentity() : a fake client key bundle with a VALID bundle_sig
//   login()        : full challenge -> sign -> verify flow, returns a token
//   openSocket()   : WebSocket that sends {type:"auth"} and buffers frames
//   hasDb()        : true when TEST_DATABASE_URL is set
// -----------------------------------------------------------------------------
import crypto from 'node:crypto';
import WebSocket from 'ws';
import { ed25519 } from '@noble/curves/ed25519.js';
import { createApp } from '../app.js';
import { attachGateway } from '../ws/gateway.js';
import { setMessageNotifier } from '../routes/messages.js';
import { setVisibilityNotifier, setPresenceReader } from '../routes/users.js';
import { createRedisCluster } from '../ws/cluster_redis.js';

export const hasDb = () => Boolean(process.env.TEST_DATABASE_URL);
export const hasRedis = () => Boolean(process.env.TEST_REDIS_URL);

/** A Redis-backed cluster node with a private key prefix (tests never share state by accident). */
export async function makeRedisCluster({ prefix, instanceId, beatMs, deadMs } = {}) {
  const c = await createRedisCluster({
    url: process.env.TEST_REDIS_URL,
    prefix: prefix ?? `t${crypto.randomBytes(4).toString('hex')}:`,
    instanceId, beatMs, deadMs,
  });
  await c.start();
  return c;
}

const u32 = (n) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
};

const part = (buf) => Buffer.concat([
  u32(buf.length),
  buf
]);

const bundleMessage = (username, signPub, xPub, kemPub) =>
  Buffer.concat([
    part(Buffer.from('bundle-v2', 'utf8')),
    part(Buffer.from(username, 'utf8')),
    part(signPub),
    part(xPub),
    part(kemPub),
  ]);

/** Starts the full server on port 0 (the OS picks a free port). */
// With TEST_REDIS_URL set, EVERY test that uses startServer() runs on the Redis
// backend (`npm run test:redis`): the whole gateway suite then proves that
// Redis mode behaves exactly like memory mode.
export async function startServer({ allowedOrigins = [], relayBudget, cluster } = {}) {
  let ownedCluster = null;
  if (!cluster && hasRedis()) { cluster = ownedCluster = await makeRedisCluster(); }
  const app = createApp();
  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const gateway = attachGateway(server, { allowedOrigins, relayBudget, cluster });
  setMessageNotifier(gateway.notifyInbox);
  setVisibilityNotifier(gateway.setVisibility);
  setPresenceReader(gateway.onlineAmong);
  const { port } = server.address();
  return {
    base: `http://127.0.0.1:${port}`,
    wsUrl: `ws://127.0.0.1:${port}/ws`,
    gateway,
    async close() {
      await gateway.close();
      await new Promise((r) => server.close(r));
      await ownedCluster?.stop();
    },
  };
}

/** POST JSON, returns { status, body, headers }. */
export async function post(base, path, body, token) {
  const res = await fetch(base + path, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
  const text = await res.text();
  return { status: res.status, body: text ? JSON.parse(text) : null, headers: res.headers };
}

export async function get(base, path, token) {
  const res = await fetch(base + path, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  const text = await res.text();
  return { status: res.status, body: text ? JSON.parse(text) : null };
}

/**
 * A client identity like the real one, minus the parts the server never
 * checks: x25519_pub and kem_pub are random bytes of the right size (the
 * server only checks sizes and bundle_sig). sign_priv is a real Ed25519 key.
 */
export function makeIdentity(username) {
  const signPriv = ed25519.utils.randomSecretKey();
  const signPub = ed25519.getPublicKey(signPriv);
  const xPub = crypto.randomBytes(32);
  const kemPub = crypto.randomBytes(1184);
  const bundleSig = ed25519.sign(
    bundleMessage(username, signPub, xPub, kemPub),
    signPriv
  );
  const b64 = (u) => Buffer.from(u).toString('base64');
  return {
    username,
    signPriv,
    bundle: {
      username,
      sign_pub: b64(signPub),
      x25519_pub: b64(xPub),
      kem_pub: b64(kemPub),
      bundle_sig: b64(bundleSig),
    },
  };
}

/** Signature expected by /auth/verify: Ed25519("auth-v1" || nonce || username). */
export function signChallenge(identity, nonceB64) {
  const msg = Buffer.concat([
    Buffer.from('auth-v1'),
    Buffer.from(nonceB64, 'base64'),
    Buffer.from(identity.username, 'utf8'),
  ]);
  return Buffer.from(ed25519.sign(msg, identity.signPriv)).toString('base64');
}

/** register (if needed) + challenge + verify. Returns the access token. */
export async function login(base, identity, { register = true } = {}) {
  if (register) await post(base, '/auth/register', identity.bundle);
  const ch = await post(base, '/auth/challenge', { username: identity.username });
  const v = await post(base, '/auth/verify', {
    username: identity.username,
    nonce: ch.body.nonce,
    signature: signChallenge(identity, ch.body.nonce),
  });
  if (v.status !== 200) throw new Error(`login failed: ${v.status} ${JSON.stringify(v.body)}`);
  return v.body.token;
}

/** Unique username per test run: tests can share one database. */
export function uniqueName(prefix) {
  return `${prefix}_${crypto.randomBytes(4).toString('hex')}`.slice(0, 20);
}

/**
 * Opens a WebSocket, optionally authenticates, and buffers incoming frames.
 * next(predicate) resolves with the first frame matching predicate.
 * closed resolves with {code, reason} when the socket closes.
 */
export function openSocket(wsUrl, token, { origin, channel, peer, tabId } = {}) {
  const ws = new WebSocket(wsUrl, origin ? { origin } : {});
  const frames = [];
  const waiters = [];
  ws.on('message', (data) => {
    const f = JSON.parse(data.toString());
    const i = waiters.findIndex((w) => w.pred(f));
    if (i >= 0) waiters.splice(i, 1)[0].resolve(f);
    else frames.push(f);
  });
  const closed = new Promise((resolve) => {
    ws.on('close', (code, reason) => resolve({ code, reason: reason.toString() }));
  });
  const opened = new Promise((resolve, reject) => {
    ws.on('open', () => {
      if (token) ws.send(JSON.stringify({ type: 'auth', token, ...(channel ? { channel } : {}), ...(peer ? { peer } : {}), ...(tabId ? { tabId } : {}) }));
      resolve();
    });
    ws.on('error', reject);
    ws.on('unexpected-response', (req, res) => reject(new Error(`HTTP ${res.statusCode}`)));
  });
  function next(pred = () => true, timeoutMs = 2000) {
    const i = frames.findIndex(pred);
    if (i >= 0) return Promise.resolve(frames.splice(i, 1)[0]);
    return new Promise((resolve, reject) => {
      const w = { pred, resolve };
      waiters.push(w);
      setTimeout(() => {
        const k = waiters.indexOf(w);
        if (k >= 0) { waiters.splice(k, 1); reject(new Error('frame timeout')); }
      }, timeoutMs).unref();
    });
  }
  return { ws, opened, closed, next, send: (f) => ws.send(JSON.stringify(f)) };
}
