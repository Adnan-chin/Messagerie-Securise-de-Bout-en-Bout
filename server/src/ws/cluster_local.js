// ws/cluster_local.js
// -----------------------------------------------------------------------------
// SINGLE-INSTANCE backend of the "cluster" interface (see ws/cluster.js).
// Everything lives in this process's memory: this is exactly the behaviour the
// gateway had before high availability existed, and what runs when REDIS_URL is
// empty (tests, `node index.js` without Docker).
// -----------------------------------------------------------------------------
import { createRelayBudget } from '../lib/relay_budget.js';
import { createWatchBudget } from '../lib/watch_budget.js';

export function createLocalCluster({ instanceId = 'local' } = {}) {
  const sockets = new Map();   // userId -> Map(socketId -> {s,i,c,p,t,ts})
  const meta = new Map();      // userId -> {u, p}
  const idsByName = new Map(); // username -> userId
  const routes = new Map();    // key -> {route, timer}
  let handler = () => {};
  const relayBudget = createRelayBudget();
  const watchBudget = createWatchBudget();

  // Events are delivered asynchronously, like Redis pub/sub would: the gateway
  // must not depend on "my own event arrives before this call returns".
  const deliver = (ev) => queueMicrotask(() => { try { handler(ev); } catch (e) { console.error('cluster event failed:', e.message); } });

  return {
    instanceId,
    shared: false,
    relayBudget,
    watchBudget,
    onEvent(fn) { handler = fn; },
    onResync() {},
    async start() {},
    async stop() {
      for (const { timer } of routes.values()) clearTimeout(timer);
      routes.clear();
    },
    async ping() { return true; },

    async register(user, sock) {
      let m = sockets.get(user.id);
      const wasOffline = !m || m.size === 0;
      if (!m) { m = new Map(); sockets.set(user.id, m); }
      m.set(sock.id, { s: sock.id, i: instanceId, c: sock.channel, p: sock.peer, t: sock.tabId, ts: Date.now() });
      meta.set(user.id, { u: user.username, p: user.isPublic });
      idsByName.set(user.username, user.id);
      return wasOffline;
    },
    async unregister(user, sockId) {
      const m = sockets.get(user.id);
      if (!m) return false;
      m.delete(sockId);
      if (m.size > 0) return false;
      sockets.delete(user.id);
      meta.delete(user.id);
      if (idsByName.get(user.username) === user.id) idsByName.delete(user.username);
      return true;
    },
    async onlineUsers() {
      return [...sockets.keys()].map((id) => ({ id, username: meta.get(id).u, isPublic: meta.get(id).p }));
    },
    async onlineAmong(ids) {
      return new Set(ids.filter((id) => sockets.has(id)));
    },
    async lookup(username) {
      const id = idsByName.get(username);
      if (id === undefined) return null;
      const m = sockets.get(id);
      if (!m || m.size === 0) return null;
      return { id, sockets: [...m.values()] };
    },
    async setVisibility(id, isPublic) {
      const m = meta.get(id);
      if (!m) return null;
      const changed = m.p !== isPublic;
      m.p = isPublic;
      return { username: m.u, changed };
    },

    async broadcast(ev) { deliver(ev); },
    async sendTo(_instance, ev) { deliver(ev); },

    async routeCreate(key, route, ttlMs) {
      if (routes.has(key)) return false;
      const timer = setTimeout(() => routes.delete(key), ttlMs);
      timer.unref?.();
      routes.set(key, { route: structuredClone(route), timer });
      return true;
    },
    async routeGet(key) {
      const e = routes.get(key);
      return e ? structuredClone(e.route) : null;
    },
    async routeClaim(key, ref) {
      const e = routes.get(key);
      if (!e) return 'none';
      if (e.route.resp) return e.route.resp.s === ref.s ? 'ok' : 'owned';
      e.route.resp = { ...ref };
      return 'ok';
    },
    async routeDelete(key) {
      const e = routes.get(key);
      if (e) { clearTimeout(e.timer); routes.delete(key); }
    },
  };
}
