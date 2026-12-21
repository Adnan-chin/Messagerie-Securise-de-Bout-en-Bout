// gateway.js
// -----------------------------------------------------------------------------
// WebSocket gateway (Step 7 of the plan): authentication, presence and relay.
//
// Contract (contracts/websocket.md):
// - Every frame is JSON {type, ...}.
// - The FIRST frame must be {type:"auth", token}; otherwise close with 4401.
// - A malformed frame closes the socket with 4400.
// - Server -> client: {type:"presence", user, online}
//                     {type:"presence", user, online:false, hidden:true}
//                     {type:"error", code, message}
// - Client -> server: {type:"watch", users:[username, ...]}
// - Client -> client (relayed): hs_hello, hs_response, hs_finish, hs_confirm,
//   message, rekey_init, rekey_response, rekey_finish, ack.
//
// What this file does:
// - Verifies the post-quantum JWT (ML-DSA-65) of the auth frame with
//   pq_jwt_verify() from middleware/jwt.js, the same check as requireAuth.
// - Registers / unregisters the socket in the cluster (ws/cluster.js) and
//   broadcasts {type:"presence"} only when a user really changes state
//   (first socket anywhere / last socket anywhere).
// - Sends the new socket one presence frame per user already online.
// - Closes the socket with 4401 when the JWT expires.
// - Relays client -> client frames:
//     * size/format checked by validateRelayFrame() (frames.js),
//     * `from` added by the server from the authenticated socket, never
//       taken from the frame,
//     * ordinary relay frames are delivered to every open tab; handshake
//       flights are routed to one selected tab and pinned to one responder socket.
//
// Design choices:
// - Frames of one socket are handled ONE AT A TIME, in arrival order
//   (per-socket promise chain). Without this, an `await` on the database
//   could let a later frame overtake an earlier one, and the handshake
//   (hs_hello -> hs_response -> hs_finish -> hs_confirm) would break.
// - Recipients that are online are found in memory (idsByUsername), so the
//   normal relay path never touches the database. The database is only
//   queried when the recipient is offline, to tell NOT_FOUND from PEER_OFFLINE.
// - Any unexpected exception closes the offending socket with 1011. It never
//   reaches Node's unhandledRejection handler, which would stop the process
//   (and cut presence and auth for every user).
//
// Offline delivery:
// - Handshake and rekey frames (hs_*, rekey_*) are INTERACTIVE: both peers
//   must be online, so they are never stored. A frame to an offline user is
//   answered with PEER_OFFLINE and dropped; the client retries later.
// - Chat messages for an offline user go through REST: POST /messages stores
//   the ciphertext. When it is stored, routes/messages.js calls notifyInbox()
//   (returned by attachGateway, wired in index.js), which pushes
//   {type:"inbox", id, from} to the receiver's open sockets so it fetches
//   GET /messages right away.
//
// Rate limit: watch frames have a per-user budget (lib/watch_budget.js), so nobody
// can guess private usernames in bulk. Over budget -> error RATE_LIMITED, frame
// ignored, socket kept open.
// Relay frames (hs_*, rekey_*, message, ack) have a per-user budget too
// (lib/relay_budget.js), shared by all the user's sockets. Same answer
// (RATE_LIMITED, frame dropped, socket kept open); a socket that keeps hammering
// after being refused MAX_RATE_STRIKES times in a row is closed with 1008.
//
// HIGH AVAILABILITY (several instances behind Caddy):
// - This file only knows the SOCKETS OF ITS OWN PROCESS. Everything that must be
//   seen by the other instances goes through the `cluster` object (ws/cluster.js):
//   presence (who is online, on which instance), the budgets above (shared
//   counters), pub/sub events (presence, visibility, delivery to a user's tabs
//   or to ONE socket) and the handshake routes.
// - A handshake route stores socket REFERENCES {i: instance, s: socketId}, not
//   sockets: initiator, recipient tab and pinned responder may live on different
//   instances. Delivering to a reference = direct send if it is local, otherwise
//   an event to the owning instance.
// - With REDIS_URL empty the cluster is an in-memory object: same code, one
//   instance, same behaviour as before.
//
// Public / private accounts:
// - A presence frame about user X is sent to a socket only if that socket
//   may see X:
//     * X is public (users.is_public = TRUE), or
//     * the socket "watches" X: the client sent {type:"watch", users:[...]}
//       listing X by its exact name (same rule as GET /users?q=<exact name>).
// - is_public is read from the database once per login (when the first frame
//   authenticates the socket) and kept in memory while the user is online.
//   PATCH /users/me/visibility updates it live through setVisibility().
// - When an online user switches public -> private, the sockets that may no
//   longer see them receive {presence, online:false, hidden:true}: the client
//   removes that user from its list. Watchers keep seeing the real state.
// - Fail closed: if the database can't be read, the user is treated as
//   private (better to hide a public user for one session than to leak a
//   private one).
//
// Liveness: the server pings every socket every HEARTBEAT_MS. A socket that
// didn't answer the previous ping (dead Wi-Fi, closed laptop) is terminated
// after two intervals (at most ~20 seconds), so presence doesn't show ghosts as online.
//
// Origin: a browser always sends Origin on a WebSocket upgrade. If
// ALLOWED_ORIGINS is set, other origins are refused at the handshake (HTTP
// 403). Requests WITHOUT Origin (tests, CLI tools) are allowed: they are not
// browsers, so cross-site WebSocket hijacking doesn't apply, and the token
// check still protects the socket.
// -----------------------------------------------------------------------------

import { randomBytes } from 'node:crypto';
import { WebSocketServer } from 'ws';
import pool from '../db/db.js';
import { pq_jwt_verify } from '../middleware/jwt.js';
import { FrameError, RELAY_TYPES, validateRelayFrame } from './frames.js';
import { USERNAME_RE } from '../lib/validation.js'; // for {type:"watch"}
import { rateLimitDisabled } from '../middleware/rate_limiter.js';
import { createLocalCluster } from './cluster_local.js';

export const CLOSE_UNAUTHORIZED = 4401;
export const CLOSE_BAD_FRAME = 4400;
export const CLOSE_POLICY = 1008;   // standard code: too many queued frames
export const CLOSE_INTERNAL = 1011; // standard code: unexpected server error

const AUTH_TIMEOUT_MS = 5000;      // a socket that never authenticates is closed
const MAX_FRAME_BYTES = 64 * 1024; // the largest handshake frame is ~2 KB in base64
const MAX_PENDING_FRAMES = 100;    // per socket; protects memory against floods
const HEARTBEAT_MS = 10_000;       // two missed heartbeat windows: a dead socket is gone after <= 20 s
const MAX_RATE_STRIKES = 50;       // consecutive refused relay frames before the socket is closed
const MAX_WATCH = 500;             // max usernames in one {type:"watch"} frame
const HANDSHAKE_ROUTE_TTL_MS = 120_000; // allow time for the recipient to accept, while bounding stale SID routes

// ---------- Helpers ----------------------------------------------------------

function parseFrame(data, isBinary) {
  if (isBinary) return null;
  try {
    const frame = JSON.parse(data.toString('utf8'));
    if (frame === null || typeof frame !== 'object' || Array.isArray(frame)) return null;
    if (typeof frame.type !== 'string') return null;
    return frame;
  } catch {
    return null;
  }
}

function send(ws, frame) {
  if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(frame));
}

// Error frame from the contract: {type:"error", code, message}.
function sendError(ws, code, message) {
  send(ws, { type: 'error', code, message });
}

// Reads users.is_public for one user. Fail closed (see header):
// unknown user or database error -> false (private).
async function loadIsPublic(userId) {
  try {
    const { rows } = await pool.query('SELECT is_public FROM users WHERE id = $1', [userId]);
    return rows[0]?.is_public === true;
  } catch (err) {
    console.error('ws auth: visibility lookup failed:', err.message);
    return false;
  }
}

// {type:"watch", users:[...]} validation. Same username rule as the rest of
// the app. Throws a FrameError (closes the socket with 4400, like any
// malformed frame).
function validateWatchFrame(frame) {
  const list = frame.users;
  if (!Array.isArray(list)) throw new FrameError('BAD_REQUEST', 'users must be an array');
  if (list.length > MAX_WATCH) throw new FrameError('BAD_REQUEST', `at most ${MAX_WATCH} users`);
  for (const u of list) {
    if (typeof u !== 'string' || !USERNAME_RE.test(u)) {
      throw new FrameError('BAD_REQUEST', 'invalid username in users');
    }
  }
  return new Set(list);
}

// Checks the token. Returns {id, username, exp} or null.
// Tokens come from issue_pq_jwt(): {sub: "<user id>", username, iat, exp, iss}.
// pq_jwt_verify() already checks signature, expiry and issuer, and returns
// null instead of throwing.
function verifyToken(token) {
  if (typeof token !== 'string' || token.length === 0) return null;
  const claims = pq_jwt_verify(token);
  if (!claims) return null;
  const id = Number(claims.sub);
  if (!Number.isInteger(id) || typeof claims.username !== 'string') return null;
  return { id, username: claims.username, exp: claims.exp };
}

// True if a user with this username exists in the database.
// Parameterized query: the username is never concatenated into the SQL.
async function userExists(username) {
  const { rows } = await pool.query('SELECT 1 FROM users WHERE username = $1', [username]);
  return rows.length > 0;
}

// May a socket see the presence of a user described by {username, isPublic}?
// Public users: yes, for everyone. Private users: only for sockets whose
// client named them exactly in a {type:"watch"} frame (ws.watching).
const mayWatch = (ws, { username, isPublic }) => isPublic === true || ws.watching?.has(username) === true;

const routeKey = (initiatorId, responderId, sid) => `${initiatorId}:${responderId}:${sid}`;

// ---------- Gateway ----------------------------------------------------------

/**
 * Attaches the WebSocket server to the HTTP server (same port).
 *
 * @param {import('node:http').Server} httpServer
 * @param {object}   [opts]
 * @param {string}   [opts.path='/ws']
 * @param {string[]} [opts.allowedOrigins=[]]  empty = no Origin check (dev)
 * @param {object}   [opts.relayBudget]  custom createRelayBudget() (tests); always enforced
 * @param {object}   [opts.cluster]      shared state (ws/cluster.js). Default: in-memory,
 *                                       single instance. The caller owns (starts/stops) a given one.
 * @returns {{ wss, cluster, notifyInbox, setVisibility, onlineAmong, close }}
 *   notifyInbox(receiverId, messageId, fromUsername): push for routes/messages.js
 *   setVisibility(userId, isPublic): live presence update for routes/users.js
 *   onlineAmong(ids): which of these user ids are online, on ANY instance (GET /users)
 *   close(): closes every socket and releases their presence (graceful shutdown)
 */
export function attachGateway(httpServer, { path = '/ws', allowedOrigins = [], relayBudget: customRelayBudget, cluster: givenCluster } = {}) {
  const origins = new Set(allowedOrigins);
  const ownCluster = !givenCluster;
  const cluster = givenCluster ?? createLocalCluster();
  const self = cluster.instanceId;

  // A custom budget (tests) is always enforced; the cluster's (memory or Redis)
  // is skipped when RATE_LIMIT_OFF=1.
  const relayBudget = customRelayBudget ?? cluster.relayBudget;
  const watchBudget = cluster.watchBudget;
  const relayLimitOn = customRelayBudget !== undefined || !rateLimitDisabled;

  // ---- What THIS process knows (its own sockets) -------------------------------
  const socketsById = new Map();   // socketId -> ws
  const socketsByUser = new Map(); // userId -> Set(ws)
  const localUsers = new Map();    // userId -> {username, isPublic}: users with a socket HERE
  const pendingOps = new Set();    // async cleanups of closed sockets (awaited at shutdown)

  const localSocketsOf = (userId) => [...(socketsByUser.get(userId) ?? [])];
  const isOpen = (s) => s.readyState === s.OPEN;

  // Delivers a frame to a socket REFERENCE {i, s}: directly when it is ours,
  // through the owning instance otherwise. `rk` is the handshake route key: the
  // receiving socket remembers it so that closing the socket retires the route.
  async function deliverToSocket(ref, text, rk) {
    if (ref.i === self) {
      const target = socketsById.get(ref.s);
      if (target && isOpen(target)) {
        target.send(text);
        if (rk) target.routeKeys.add(rk);
      }
      return;
    }
    await cluster.sendTo(ref.i, { k: 'sock', s: ref.s, text, rk });
  }

  // Which of the recipient's tabs receives a hello: the chat socket already open
  // on this sender, else the dashboard (presence) socket, else the oldest one.
  const findHandshakeRecipient = (sockets, senderUsername) =>
    sockets.find((s) => s.c === 'chat' && s.p === senderUsername)
      ?? sockets.find((s) => s.c === 'presence')
      ?? sockets[0]
      ?? null;

  // ---- Events from the cluster (this instance's own included) ----------------
  // Sends {type:"presence"} about a user to every local socket that may see it.
  function fanOutPresence(subject, online) {
    const text = JSON.stringify({ type: 'presence', user: subject.username, online });
    for (const [id, set] of socketsByUser) {
      if (id === subject.id) continue;              // never about yourself
      for (const s of set) if (isOpen(s) && mayWatch(s, subject)) s.send(text);
    }
  }

  cluster.onEvent((ev) => {
    switch (ev.k) {
      case 'presence':
        fanOutPresence({ id: ev.id, username: ev.u, isPublic: ev.pub }, ev.online);
        break;
      case 'vis': {
        const subject = { id: ev.id, username: ev.u, isPublic: ev.pub };
        const mine = localUsers.get(ev.id);
        if (mine) mine.isPublic = ev.pub;
        if (ev.pub) { fanOutPresence(subject, true); break; }
        // public -> private: sockets that may no longer see the user drop it.
        const text = JSON.stringify({ type: 'presence', user: ev.u, online: false, hidden: true });
        for (const [id, set] of socketsByUser) {
          if (id === ev.id) continue;
          for (const s of set) if (isOpen(s) && !mayWatch(s, subject)) s.send(text);
        }
        break;
      }
      case 'user':
        for (const s of localSocketsOf(ev.id)) if (isOpen(s)) s.send(ev.text);
        break;
      case 'sock': {
        const s = socketsById.get(ev.s);
        if (s && isOpen(s)) { s.send(ev.text); if (ev.rk) s.routeKeys.add(ev.rk); }
        break;
      }
      default:
    }
  });

  // Redis came back after losing its data: re-announce every local socket.
  cluster.onResync(async () => {
    for (const ws of socketsById.values()) {
      if (!ws.session) continue;
      const { user, ctx } = ws.session;
      const info = localUsers.get(user.id);
      await cluster.register({ ...user, isPublic: info?.isPublic === true }, { id: ws.id, ...ctx });
    }
  });

  const wss = new WebSocketServer({
    server: httpServer,
    path,
    maxPayload: MAX_FRAME_BYTES,   // bigger frames are refused by the ws library itself
    // Runs during the HTTP upgrade, before any WebSocket exists.
    verifyClient: ({ origin }) => origins.size === 0 || !origin || origins.has(origin),
  });

  // ---- Heartbeat --------------------------------------------------------
  // isAlive is set to false before each ping and back to true by the pong.
  // Still false at the next round = no answer for a full interval: terminate.
  // terminate() (not close()) because a dead peer will never finish the
  // closing handshake; the 'close' event still fires and cleans presence.
  const heartbeat = setInterval(() => {
    watchBudget.prune();              // forget idle watch budgets
    relayBudget.prune();              // forget idle relay budgets
    for (const ws of wss.clients) {
      if (ws.isAlive === false) { ws.terminate(); continue; }
      ws.isAlive = false;
      ws.ping();
    }
  }, HEARTBEAT_MS);
  heartbeat.unref();

  wss.on('connection', (ws) => {
    ws.isAlive = true;
    ws.on('pong', () => { ws.isAlive = true; });
    // Usernames this socket asked to follow (private contacts found by exact
    // search). Empty until the client sends {type:"watch"}.
    ws.watching = new Set();
    ws.id = randomBytes(8).toString('hex');   // cluster-wide unique socket id
    ws.routeKeys = new Set();                 // handshake routes this socket takes part in
    ws.initiated = new Map();                 // routeKey -> responderId, for hellos sent by this socket
    const myRef = { i: self, s: ws.id };

    let user = null;       // {id, username} once authenticated
    let expiryTimer = null;
    let queue = Promise.resolve(); // per-socket chain: frames handled in order
    let pending = 0;               // frames waiting in the chain
    let rateStrikes = 0;           // consecutive relay frames refused by relayBudget

    const authTimer = setTimeout(
      () => ws.close(CLOSE_UNAUTHORIZED, 'auth timeout'),
      AUTH_TIMEOUT_MS,
    );

    // ---- 1. First frame: authentication ------------------------------------
    // Async because it reads users.is_public (one query per login, not per
    // frame) and registers the socket in the cluster. Frames are processed one
    // at a time per socket (see the queue below), so no other frame runs meanwhile.
    async function handleAuth(frame) {
      if (frame.type !== 'auth') return ws.close(CLOSE_UNAUTHORIZED, 'auth required');
      const claims = verifyToken(frame.token);
      if (!claims) return ws.close(CLOSE_UNAUTHORIZED, 'invalid token');

      // Visibility of the user who is logging in.
      const isPublic = await loadIsPublic(claims.id);
      // The socket may have closed (or timed out) during the query.
      // Registering it now would leave a ghost "online" user behind.
      if (ws.readyState !== ws.OPEN) return;

      const channel = frame.channel === 'chat' ? 'chat' : 'presence';
      const targetPeer = typeof frame.peer === 'string' ? frame.peer : null;
      const tabId = typeof frame.tabId === 'string' && /^[a-f0-9]{32}$/.test(frame.tabId)
        ? frame.tabId : null;
      const ctx = { channel, peer: targetPeer, tabId };

      // Initial list: who is already online ANYWHERE (before registering ourselves).
      // Only users this socket may see. Right after login nothing is watched
      // yet, so this is the PUBLIC online users; private contacts follow when
      // the client sends {type:"watch"} (handleWatch below).
      const online = await cluster.onlineUsers();
      if (ws.readyState !== ws.OPEN) return;
      for (const u of online) {
        if (u.id !== claims.id && mayWatch(ws, u)) send(ws, { type: 'presence', user: u.username, online: true });
      }

      const wasOffline = await cluster.register({ id: claims.id, username: claims.username, isPublic }, { id: ws.id, ...ctx });
      if (ws.readyState !== ws.OPEN) {
        // Closed while registering: the close handler saw no user, undo here.
        await cluster.unregister({ id: claims.id, username: claims.username }, ws.id).catch(() => {});
        return;
      }

      clearTimeout(authTimer);
      user = { id: claims.id, username: claims.username };
      ws.clientContext = ctx;
      ws.session = { user, ctx };
      socketsById.set(ws.id, ws);
      let set = socketsByUser.get(user.id);
      if (!set) { set = new Set(); socketsByUser.set(user.id, set); }
      set.add(ws);
      // Refreshed at every login (also when a 2nd tab opens).
      localUsers.set(user.id, { username: user.username, isPublic });

      if (wasOffline) {
        await cluster.broadcast({ k: 'presence', id: user.id, u: user.username, online: true, pub: isPublic });
      }

      // The socket must not outlive its token (EXPIRES_IN in jwt.js).
      if (claims.exp) {
        const ms = claims.exp * 1000 - Date.now();
        expiryTimer = setTimeout(() => ws.close(CLOSE_UNAUTHORIZED, 'token expired'), Math.max(ms, 0));
      }
    }

    // ---- 2. Authenticated socket: relay -----------------------------------
    async function handleRelay(frame) {
      // Rate limit first: a refused frame costs nothing more (no validation, no
      // lookup). The frame is dropped, the socket stays open (a normal client
      // never gets here), unless it insists: then it is closed (1008).
      if (relayLimitOn) {
        const verdict = await relayBudget.check(user.id, frame.type);
        if (!verdict.ok) {
          if (++rateStrikes >= MAX_RATE_STRIKES) return ws.close(CLOSE_POLICY, 'rate limit exceeded');
          return sendError(ws, 'RATE_LIMITED', `too many relayed frames, retry in ${verdict.retryAfterS} s`);
        }
        rateStrikes = 0;
      }

      let clean;
      try {
        clean = validateRelayFrame(frame);
      } catch (e) {
        if (!(e instanceof FrameError)) throw e;   // real bug: handled by the chain
        sendError(ws, e.code, e.message);           // tell the client why...
        return ws.close(CLOSE_BAD_FRAME, e.code);   // ...then 4400 (contract)
      }

      // Sending to yourself makes no sense in a 1-to-1 handshake.
      // Not a malformed frame: answer with an error, keep the socket open.
      if (clean.to === user.username) {
        return sendError(ws, 'BAD_REQUEST', 'destinataire = expéditeur');
      }

      // `from` comes from the authenticated socket, never from the frame
      // (validateRelayFrame already dropped any `from` the client sent).
      // The recipient is looked up cluster-wide: one call gives its id and its
      // live sockets (which instance, which role). No database access.
      const peer = await cluster.lookup(clean.to);
      const peerId = peer?.id;
      const handshakeType = clean.type.startsWith('hs_');
      if (handshakeType && peer) {
        const sid = clean.sid;
        const alive = (ref) => peer.sockets.some((s) => s.s === ref.s);
        let target = null;
        let key;

        if (clean.type === 'hs_hello') {
          key = routeKey(user.id, peerId, sid);
          // A retry always uses a fresh SID. Retire older routes owned by this
          // initiator socket so delayed flights from a prior attempt cannot be routed.
          for (const [oldKey, responderId] of ws.initiated) {
            if (oldKey !== key && responderId === peerId) {
              ws.initiated.delete(oldKey);
              ws.routeKeys.delete(oldKey);
              await cluster.routeDelete(oldKey);
            }
          }
          let route = await cluster.routeGet(key);
          if (route) {
            if (route.ini.s !== ws.id) {
              return sendError(ws, 'HANDSHAKE_CONFLICT', 'Un autre onglet possède déjà ce handshake.');
            }
            target = route.hello;
            if (!alive(target)) {
              await cluster.routeDelete(key);
              route = null;
            }
          }
          if (!route) {
            const chosen = findHandshakeRecipient(peer.sockets, user.username);
            if (!chosen) return sendError(ws, 'PEER_OFFLINE', 'Destinataire hors ligne ou sans canal WebSocket actif.');
            target = { i: chosen.i, s: chosen.s };
            route = {
              ini: myRef,
              ir: user.id,
              iu: user.username,
              rid: peerId,
              hello: target,
              hc: chosen.c ?? null,     // channel of the tab that received the hello
              ot: chosen.t ?? null,     // its tab id
            };
            if (!(await cluster.routeCreate(key, route, HANDSHAKE_ROUTE_TTL_MS))) {
              return sendError(ws, 'HANDSHAKE_CONFLICT', 'Un autre onglet possède déjà ce handshake.');
            }
            ws.initiated.set(key, peerId);
            ws.routeKeys.add(key);
          }
          await deliverToSocket(target, JSON.stringify({ ...clean, from: user.username }), key);
          return;
        }

        if (clean.type === 'hs_response' || clean.type === 'hs_confirm') {
          key = routeKey(peerId, user.id, sid); // initiator is the recipient; responder is sender
          const route = await cluster.routeGet(key);
          if (!route || route.rid !== user.id) {
            return sendError(ws, 'HANDSHAKE_ROUTE_EXPIRED', 'Handshake expiré ou SID inconnu.');
          }
          if (clean.type === 'hs_response') {
            // Normally only the socket that received hs_hello may claim the SID.
            // If the hello was delivered to this tab's dashboard socket, accepting it
            // opens a dedicated chat socket: allow that same tab (and only that tab)
            // to take ownership using its per-tab routing id and matching peer.
            const directOwner = route.hello.s === ws.id;
            const sameTabHandoff = route.hc === 'presence'
              && Boolean(route.ot)
              && ws.clientContext?.channel === 'chat'
              && ws.clientContext?.peer === route.iu
              && ws.clientContext?.tabId === route.ot;
            if ((!directOwner && !sameTabHandoff) || (route.resp && route.resp.s !== ws.id)) {
              return sendError(ws, 'HANDSHAKE_OWNED', 'Ce handshake appartient à un autre onglet.');
            }
            // Atomic claim: two tabs answering at the same instant (maybe on two
            // instances) cannot both become the responder.
            const claim = await cluster.routeClaim(key, myRef);
            if (claim === 'owned') return sendError(ws, 'HANDSHAKE_OWNED', 'Ce handshake appartient à un autre onglet.');
            if (claim === 'none') return sendError(ws, 'HANDSHAKE_ROUTE_EXPIRED', 'Handshake expiré ou SID inconnu.');
            ws.routeKeys.add(key);   // pinned responder: closing this socket retires the route
            target = route.ini;
          } else {
            if (route.resp?.s !== ws.id) {
              return sendError(ws, 'HANDSHAKE_OWNED', 'Seul le répondant propriétaire peut confirmer ce handshake.');
            }
            target = route.ini;
          }
        } else if (clean.type === 'hs_finish') {
          key = routeKey(user.id, peerId, sid);
          const route = await cluster.routeGet(key);
          if (!route || route.ini.s !== ws.id || !route.resp) {
            return sendError(ws, 'HANDSHAKE_ROUTE_EXPIRED', 'Handshake expiré ou initiateur non propriétaire.');
          }
          target = route.resp;
        }

        if (!target || !alive(target)) {
          await cluster.routeDelete(key);
          return sendError(ws, 'HANDSHAKE_ROUTE_EXPIRED', 'Le canal propriétaire du handshake est déconnecté.');
        }
        await deliverToSocket(target, JSON.stringify({ ...clean, from: user.username }));
        if (clean.type === 'hs_confirm') await cluster.routeDelete(key);
        return;
      }

      // Non-handshake frames retain the existing fan-out behavior (e.g. a
      // notification may be useful to several tabs). Handshake frames never fan out.
      // Tabs of this process are served directly; every OTHER instance that holds
      // a tab of the recipient gets ONE event and serves its own tabs.
      const out = JSON.stringify({ ...clean, from: user.username });
      let delivered = 0;
      if (peer) {
        for (const s of localSocketsOf(peerId)) {
          if (isOpen(s)) { s.send(out); delivered++; }
        }
        const others = new Set(peer.sockets.filter((s) => s.i !== self).map((s) => s.i));
        for (const inst of others) {
          await cluster.sendTo(inst, { k: 'user', id: peerId, text: out });
          delivered++;
        }
      }
      if (delivered > 0) return;

      // Slow path: nobody received it. Unknown user, or known but offline?
      let exists;
      try {
        exists = await userExists(clean.to);
      } catch (err) {
        console.error('ws relay: user lookup failed:', err.message);
        return sendError(ws, 'SERVER_ERROR', 'internal error');
      }
      if (!exists) return sendError(ws, 'NOT_FOUND', 'Utilisateur inexistant');
      return sendError(ws, 'PEER_OFFLINE', 'Destinataire hors ligne');
    }

    // ---- 3. {type:"watch", users:[...]} -------------------------------------
    // The client lists the usernames whose presence it wants even if they are
    // private (contacts it found by exact name). The list REPLACES the
    // previous one: the client sends its full list each time.
    // Answer: one {presence, online:true} per watched user who is online now.
    // Offline users get nothing: the client shows "offline" by default.
    async function handleWatch(frame) {
      let list;
      try {
        list = validateWatchFrame(frame);
      } catch (e) {
        if (!(e instanceof FrameError)) throw e;
        sendError(ws, e.code, e.message);
        return ws.close(CLOSE_BAD_FRAME, e.code);
      }
      list.delete(user.username);      // watching yourself is pointless

      // Rate limit: the frame is refused (previous list kept) but the socket stays
      // open: a normal client never hits this, and closing would only make it
      // reconnect and resend.
      if (!rateLimitDisabled) {
        const verdict = await watchBudget.check(user.id, list);
        if (!verdict.ok) {
          return sendError(ws, 'RATE_LIMITED', `too many watch requests, retry in ${verdict.retryAfterS} s`);
        }
      }
      ws.watching = list;

      const online = await cluster.onlineUsers();
      for (const u of online) {
        if (list.has(u.username)) send(ws, { type: 'presence', user: u.username, online: true });
      }
    }

    // ---- Dispatch of one frame --------------------------------------------
    async function handleFrame(data, isBinary) {
      if (ws.readyState !== ws.OPEN) return; // closed while the frame was queued

      const frame = parseFrame(data, isBinary);
      if (!frame) return ws.close(CLOSE_BAD_FRAME, 'malformed frame');

      if (!user) return handleAuth(frame);
      if (frame.type === 'watch') return handleWatch(frame);
      if (RELAY_TYPES.has(frame.type)) return handleRelay(frame);
      return ws.close(CLOSE_BAD_FRAME, 'unknown frame type'); // includes a 2nd "auth"
    }

    ws.on('message', (data, isBinary) => {
      // A client that floods faster than we process is cut off, instead of
      // letting the chain grow without limit.
      if (++pending > MAX_PENDING_FRAMES) {
        pending--;
        return ws.close(CLOSE_POLICY, 'too many pending frames');
      }

      queue = queue
        .then(() => handleFrame(data, isBinary))
        .catch((err) => {
          // Unexpected bug. Log the message only: never the frame, it may
          // hold a token. Close THIS socket; the server keeps running.
          console.error('ws frame handling failed:', err.message);
          ws.close(CLOSE_INTERNAL, 'internal error');
        })
        .finally(() => { pending--; });
    });

    // Closing: synchronous local cleanup first, then the cluster (async).
    async function cleanupAfterClose() {
      // A transport close invalidates every route this socket took part in
      // (as initiator, pinned responder, or recipient of an unanswered hello).
      for (const key of ws.routeKeys) {
        const route = await cluster.routeGet(key);
        if (route && (route.ini.s === ws.id || route.resp?.s === ws.id
          || (!route.resp && route.hello.s === ws.id))) await cluster.routeDelete(key);
      }
      // Capture the visibility BEFORE forgetting the user: the "offline" event
      // must reach exactly those who were allowed to see them online.
      const info = localUsers.get(user.id);
      const set = socketsByUser.get(user.id);
      set?.delete(ws);
      socketsById.delete(ws.id);
      if (set && set.size === 0) { socketsByUser.delete(user.id); localUsers.delete(user.id); }
      if (await cluster.unregister(user, ws.id)) {
        await cluster.broadcast({ k: 'presence', id: user.id, u: user.username, online: false, pub: info?.isPublic === true });
      }
    }

    ws.on('close', () => {
      clearTimeout(authTimer);
      clearTimeout(expiryTimer);
      if (!user) return;
      // The socket is already closed (isOpen() is false), so nothing is delivered
      // to it while the cluster cleanup below is still running.
      const op = cleanupAfterClose()
        .catch((err) => console.error('ws close cleanup failed:', err.message))
        .finally(() => pendingOps.delete(op));
      pendingOps.add(op);
    });

    ws.on('error', () => { /* 'close' follows; never log frames (they may hold tokens) */ });
  });

  // ---- Push for stored messages (called by routes/messages.js) ----------
  // Sends only the message id and the sender's name: the receiver fetches the
  // ciphertext over REST, which stays the single delivery path for stored
  // messages. The event goes to every instance; the one(s) holding a tab of the
  // receiver deliver it. If the receiver is offline nothing happens: it will
  // fetch on its next connection.
  async function notifyInbox(receiverId, messageId, fromUsername) {
    const text = JSON.stringify({ type: 'inbox', id: String(messageId), from: fromUsername });
    await cluster.broadcast({ k: 'user', id: receiverId, text });
  }

  // ---- Live visibility change (called by routes/users.js) -----------------
  // PATCH /users/me/visibility saves is_public, then calls this so the
  // presence of an ONLINE user follows the new setting immediately, whichever
  // instance holds their sockets.
  //   private -> public : everybody may see them now -> {online:true} to all.
  //   public -> private : sockets that may no longer see them get
  //                       {online:false, hidden:true} -> removed from lists.
  // If the user is offline there is nothing to do: the next login reads the
  // new value from the database.
  async function setVisibility(userId, isPublic) {
    const r = await cluster.setVisibility(userId, isPublic === true);
    if (!r || !r.changed) return;                    // offline, or no change
    await cluster.broadcast({ k: 'vis', id: userId, u: r.username, pub: isPublic === true });
  }

  // ---- Graceful shutdown -------------------------------------------------
  // 1001 = "going away": the client knows it can reconnect (to another instance).
  async function close() {
    clearInterval(heartbeat);
    for (const ws of wss.clients) ws.close(1001, 'server shutting down');
    await new Promise((resolve) => wss.close(() => resolve()));
    // Wait (at most 3 s) for the close handlers: presence must be released in the
    // cluster BEFORE the process leaves, or the others would see ghosts.
    const deadline = Date.now() + 3000;
    while ((wss.clients.size > 0 || pendingOps.size > 0) && Date.now() < deadline) {
      await Promise.allSettled([...pendingOps]);
      await new Promise((r) => setTimeout(r, 20));
    }
    for (const ws of wss.clients) ws.terminate();
    await Promise.allSettled([...pendingOps]);
    if (ownCluster) await cluster.stop();
  }

  return { wss, cluster, notifyInbox, setVisibility, onlineAmong: (ids) => cluster.onlineAmong(ids), close };
}

// -----------------------------------------------------------------------------
// Field reference (sizes in bytes after base64 decoding; checked in frames.js)
//
// to / from : recipient / authenticated sender (username)
// sid       : session UUID v4 (16)
// eA_pub    : Alice's ephemeral X25519 public key (32)
// eB_pub    : Bob's ephemeral X25519 public key (32)
// ekB       : Bob's ML-KEM-768 encapsulation key (1184)
// ct        : ML-KEM ciphertext (1088) in handshake/rekey,
//             or AEAD ciphertext + Poly1305 tag (>= 16) in message
// sigA/B    : Alice's / Bob's Ed25519 signature (64)
// sigA2     : Alice's second signature (64)
// epoch     : key generation (integer, 4 bytes)
// counter   : message number in the epoch (integer, 4 bytes)
// nonce     : XChaCha20 nonce (24)
// eph_pub   : new X25519 public key during rekey (32)
// ek        : new ML-KEM public key during rekey (1184)
// sig       : Ed25519 signature of a rekey step (64)
//
// Frame types:
// hs_*    : 4-flight initial handshake (hs_hello/response/finish/confirm)
// rekey_* : 3-step key renewal
// ack     : delivery acknowledgement
// inbox   : server -> client only, "a stored message is waiting" (id, from)
// watch   : client -> server only, "send me the presence of these users"
//           (users: array of up to 500 usernames)
// -----------------------------------------------------------------------------

