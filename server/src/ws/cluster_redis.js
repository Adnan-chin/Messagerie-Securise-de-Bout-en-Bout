// ws/cluster_redis.js
// -----------------------------------------------------------------------------
// REDIS backend of the "cluster" interface (see ws/cluster.js): lets several
// server instances behave like one.
//
// What is shared, and where (prefix "ecc:" by default):
//
//   inst            ZSET  instanceId -> last beat (ms, Redis clock). An instance
//                         is ALIVE while its beat is younger than deadMs.
//   iu:<inst>       SET   ids of the users that have a socket on that instance
//   sock:<userId>   HASH  socketId -> {i: instance, c: channel, p: peer, t: tabId, ts}
//                         = who is connected, where, and in which role
//   meta            HASH  userId -> {u: username, p: is_public}
//   ids             HASH  username -> userId
//   hs:<route key>  STRING handshake route (JSON), TTL 120 s
//   rb:/wb:...      token buckets of the relay / watch budgets (budgets_redis.js)
//
// A user is ONLINE when sock:<id> holds at least one socket of a LIVE instance.
// Entries of a dead instance are ignored at once and purged by "reap": the first
// live instance that notices the death announces the users as offline.
//
// Messages between instances use pub/sub:
//   ecc:ev        every instance (presence, visibility changes)
//   ecc:i:<inst>  one instance (deliver to a user's tabs, to one socket)
// Pub/sub is fire-and-forget: a lost message is repaired by the next login /
// watch / reconnection of the client, never by the server (see the report, §20).
//
// Every read-modify-write is a Lua script: atomic, whatever the number of
// instances. Needs a single Redis (or a primary with replicas / Sentinel);
// Redis Cluster is not supported (scripts touch several keys).
// -----------------------------------------------------------------------------
import { randomBytes } from 'node:crypto';
import { createRedisClient } from '../lib/redis.js';
import { createRedisRelayBudget, createRedisWatchBudget } from '../lib/budgets_redis.js';

const NOW = `local t = redis.call('TIME'); local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)`;

// Counts the live sockets of a user and purges those of dead instances.
// Defines `live` (count), `here` (this instance still has a socket).
const COUNT_LIVE = `
local live = 0; local here = false
local e = redis.call('HGETALL', KEYS[1])
for i = 1, #e, 2 do
  local inst = cjson.decode(e[i + 1]).i
  local sc = redis.call('ZSCORE', KEYS[3], inst)
  if sc and tonumber(sc) > now - dead then
    live = live + 1
    if inst == ARGV[2] then here = true end
  else
    redis.call('HDEL', KEYS[1], e[i])
  end
end`;

// KEYS: sock:<u>, iu:<inst>, inst, meta, ids
// ARGV: deadMs, instId, sockId, sockJson, userId, metaJson, username   -> 1 if the user was offline
const REGISTER = `${NOW}
local dead = tonumber(ARGV[1])
${COUNT_LIVE}
redis.call('HSET', KEYS[1], ARGV[3], ARGV[4])
redis.call('EXPIRE', KEYS[1], 86400)
redis.call('SADD', KEYS[2], ARGV[5])
redis.call('HSET', KEYS[4], ARGV[5], ARGV[6])
redis.call('HSET', KEYS[5], ARGV[7], ARGV[5])
if live == 0 then return 1 end
return 0`;

// same KEYS ; ARGV: deadMs, instId, sockId, userId, username   -> 1 if the user went offline
const UNREGISTER = `${NOW}
local dead = tonumber(ARGV[1])
redis.call('HDEL', KEYS[1], ARGV[3])
${COUNT_LIVE}
if not here then redis.call('SREM', KEYS[2], ARGV[4]) end
if live == 0 then
  redis.call('DEL', KEYS[1])
  redis.call('HDEL', KEYS[4], ARGV[4])
  if redis.call('HGET', KEYS[5], ARGV[5]) == ARGV[4] then redis.call('HDEL', KEYS[5], ARGV[5]) end
  return 1
end
return 0`;

// KEYS: ids, inst ; ARGV: deadMs, sockPrefix, username -> JSON {id, sockets:[{s,i,c,p,t,ts}]} or false
const LOOKUP = `${NOW}
local dead = tonumber(ARGV[1])
local uid = redis.call('HGET', KEYS[1], ARGV[3])
if not uid then return false end
local e = redis.call('HGETALL', ARGV[2] .. uid)
local out = {}
for i = 1, #e, 2 do
  local s = cjson.decode(e[i + 1])
  local sc = redis.call('ZSCORE', KEYS[2], s.i)
  if sc and tonumber(sc) > now - dead then s.s = e[i]; out[#out + 1] = s end
end
if #out == 0 then return false end
return cjson.encode({id = tonumber(uid), sockets = out})`;

// KEYS: meta ; ARGV: userId, '1'|'0' -> JSON {u, before} or false (offline)
const SET_VISIBILITY = `
local m = redis.call('HGET', KEYS[1], ARGV[1])
if not m then return false end
local o = cjson.decode(m)
local before = o.p
o.p = (ARGV[2] == '1')
redis.call('HSET', KEYS[1], ARGV[1], cjson.encode(o))
return cjson.encode({u = o.u, before = before})`;

// KEYS: hs:<key> ; ARGV: refJson, socketId -> 'ok' | 'owned' | 'none'
const ROUTE_CLAIM = `
local v = redis.call('GET', KEYS[1])
if not v then return 'none' end
local r = cjson.decode(v)
if r.resp ~= nil then
  if r.resp.s == ARGV[2] then return 'ok' end
  return 'owned'
end
r.resp = cjson.decode(ARGV[1])
redis.call('SET', KEYS[1], cjson.encode(r), 'KEEPTTL')
return 'ok'`;

// KEYS: inst ; ARGV: deadMs, prefix, instId
const BEAT = `${NOW}
redis.call('ZADD', KEYS[1], now, ARGV[3])
if redis.call('EXISTS', ARGV[2] .. 'iu:' .. ARGV[3]) == 1 then redis.call('EXPIRE', ARGV[2] .. 'iu:' .. ARGV[3], 3600) end
return now`;

// Removes dead instances, announces their users as offline. KEYS: inst ; ARGV: deadMs, prefix
const REAP = `${NOW}
local dead = tonumber(ARGV[1]); local p = ARGV[2]
local victims = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', '(' .. (now - dead))
local out = {}
for _, inst in ipairs(victims) do
  if redis.call('ZREM', KEYS[1], inst) == 1 then
    for _, uid in ipairs(redis.call('SMEMBERS', p .. 'iu:' .. inst)) do
      local sk = p .. 'sock:' .. uid
      local live = 0
      local e = redis.call('HGETALL', sk)
      for i = 1, #e, 2 do
        local s = cjson.decode(e[i + 1])
        local sc = redis.call('ZSCORE', KEYS[1], s.i)
        if s.i ~= inst and sc and tonumber(sc) > now - dead then live = live + 1
        else redis.call('HDEL', sk, e[i]) end
      end
      if live == 0 then
        redis.call('DEL', sk)
        local m = redis.call('HGET', p .. 'meta', uid)
        redis.call('HDEL', p .. 'meta', uid)
        if m then
          local o = cjson.decode(m)
          if redis.call('HGET', p .. 'ids', o.u) == uid then redis.call('HDEL', p .. 'ids', o.u) end
          out[#out + 1] = {id = tonumber(uid), u = o.u, p = o.p}
        end
      end
    end
    redis.call('DEL', p .. 'iu:' .. inst)
  end
end
if #out == 0 then return '[]' end
return cjson.encode(out)`;

/**
 * @param {object} opts
 * @param {string} opts.url          redis://...
 * @param {string} [opts.instanceId] stable name (INSTANCE_ID) or random
 * @param {string} [opts.prefix]     key prefix (tests use a private one)
 * @param {number} [opts.beatMs]     liveness beat period (default 5 s)
 * @param {number} [opts.deadMs]     an instance silent this long is dead (default 15 s)
 */
export async function createRedisCluster({
  url, instanceId = `i-${randomBytes(4).toString('hex')}`, prefix = 'ecc:', beatMs = 5000, deadMs = 15000,
} = {}) {
  const redis = createRedisClient(url, 'redis');
  const sub = createRedisClient(url, 'redis-sub');
  const k = {
    inst: `${prefix}inst`, meta: `${prefix}meta`, ids: `${prefix}ids`,
    iu: (i) => `${prefix}iu:${i}`, sock: (u) => `${prefix}sock:${u}`,
    hs: (key) => `${prefix}hs:${key}`,
    chAll: `${prefix}ev`, chInst: (i) => `${prefix}i:${i}`,
  };

  redis.defineCommand('eccRegister', { numberOfKeys: 5, lua: REGISTER });
  redis.defineCommand('eccUnregister', { numberOfKeys: 5, lua: UNREGISTER });
  redis.defineCommand('eccLookup', { numberOfKeys: 2, lua: LOOKUP });
  redis.defineCommand('eccSetVisibility', { numberOfKeys: 1, lua: SET_VISIBILITY });
  redis.defineCommand('eccRouteClaim', { numberOfKeys: 1, lua: ROUTE_CLAIM });
  redis.defineCommand('eccBeat', { numberOfKeys: 1, lua: BEAT });
  redis.defineCommand('eccReap', { numberOfKeys: 1, lua: REAP });

  let handler = () => {};
  let resyncHandler = async () => {};
  let timer = null;
  let stopped = false;
  let wasReady = false;

  sub.on('message', (_channel, text) => {
    let ev;
    try { ev = JSON.parse(text); } catch { return; }
    try { handler(ev); } catch (e) { console.error('cluster event failed:', e.message); }
  });

  // After a Redis restart (data lost) every instance re-announces its sockets.
  redis.on('ready', () => {
    if (wasReady && !stopped) {
      console.warn('[redis] reconnected: re-registering local sockets');
      redis.eccBeat(k.inst, deadMs, prefix, instanceId)
        .then(() => resyncHandler())
        .catch((e) => console.error('[redis] resync failed:', e.message));
    }
    wasReady = true;
  });

  const beat = async () => {
    try {
      await redis.eccBeat(k.inst, deadMs, prefix, instanceId);
      const gone = JSON.parse(await redis.eccReap(k.inst, deadMs, prefix));
      for (const g of gone) {
        await redis.publish(k.chAll, JSON.stringify({ k: 'presence', id: g.id, u: g.u, online: false, pub: g.p }));
      }
      if (gone.length) console.warn(`[redis] dead instance reaped: ${gone.length} user(s) set offline`);
    } catch (e) {
      if (!stopped) console.error('[redis] beat failed:', e.message);
    }
  };

  const publish = (channel, ev) => redis.publish(channel, JSON.stringify(ev));

  return {
    instanceId,
    shared: true,
    relayBudget: createRedisRelayBudget({ redis, prefix }),
    watchBudget: createRedisWatchBudget({ redis, prefix }),
    onEvent(fn) { handler = fn; },
    onResync(fn) { resyncHandler = fn; },

    async start() {
      await sub.subscribe(k.chAll, k.chInst(instanceId));
      await redis.eccBeat(k.inst, deadMs, prefix, instanceId);
      timer = setInterval(beat, beatMs);
      timer.unref?.();
    },
    async stop() {
      stopped = true;
      clearInterval(timer);
      try {
        await redis.zrem(k.inst, instanceId);
        await redis.del(k.iu(instanceId));
      } catch { /* Redis already gone */ }
      for (const c of [sub, redis]) { try { await c.quit(); } catch { c.disconnect(); } }
    },
    async ping() { return (await redis.ping()) === 'PONG'; },

    async register(user, sock) {
      const sockJson = JSON.stringify({ i: instanceId, c: sock.channel, p: sock.peer, t: sock.tabId, ts: Date.now() });
      const metaJson = JSON.stringify({ u: user.username, p: user.isPublic });
      const r = await redis.eccRegister(
        k.sock(user.id), k.iu(instanceId), k.inst, k.meta, k.ids,
        deadMs, instanceId, sock.id, sockJson, user.id, metaJson, user.username,
      );
      return r === 1;
    },
    async unregister(user, sockId) {
      const r = await redis.eccUnregister(
        k.sock(user.id), k.iu(instanceId), k.inst, k.meta, k.ids,
        deadMs, instanceId, sockId, user.id, user.username,
      );
      return r === 1;
    },
    async onlineUsers() {
      const live = await redis.zrangebyscore(k.inst, (await this._now()) - deadMs, '+inf');
      if (live.length === 0) return [];
      const ids = [...new Set((await Promise.all(live.map((i) => redis.smembers(k.iu(i))))).flat())];
      if (ids.length === 0) return [];
      const metas = await redis.hmget(k.meta, ...ids);
      const out = [];
      ids.forEach((id, n) => {
        if (!metas[n]) return;
        const m = JSON.parse(metas[n]);
        out.push({ id: Number(id), username: m.u, isPublic: m.p === true });
      });
      return out;
    },
    async onlineAmong(ids) {
      if (ids.length === 0) return new Set();
      const live = await redis.zrangebyscore(k.inst, (await this._now()) - deadMs, '+inf');
      const rows = await Promise.all(live.map((i) => redis.smismember(k.iu(i), ...ids)));
      const out = new Set();
      ids.forEach((id, n) => { if (rows.some((r) => r[n] === 1)) out.add(id); });
      return out;
    },
    async _now() {
      const [s, us] = await redis.time();
      return Number(s) * 1000 + Math.floor(Number(us) / 1000);
    },
    async lookup(username) {
      const r = await redis.eccLookup(k.ids, k.inst, deadMs, `${prefix}sock:`, username);
      if (!r) return null;
      const v = JSON.parse(r);
      v.sockets.sort((a, b) => a.ts - b.ts);     // oldest first, like the in-memory Set order
      return v;
    },
    async setVisibility(id, isPublic) {
      const r = await redis.eccSetVisibility(k.meta, id, isPublic ? '1' : '0');
      if (!r) return null;
      const v = JSON.parse(r);
      return { username: v.u, changed: v.before !== isPublic };
    },

    async broadcast(ev) { await publish(k.chAll, ev); },
    async sendTo(instance, ev) { await publish(k.chInst(instance), ev); },

    async routeCreate(key, route, ttlMs) {
      return (await redis.set(k.hs(key), JSON.stringify(route), 'PX', ttlMs, 'NX')) === 'OK';
    },
    async routeGet(key) {
      const v = await redis.get(k.hs(key));
      return v ? JSON.parse(v) : null;
    },
    async routeClaim(key, ref) {
      return redis.eccRouteClaim(k.hs(key), JSON.stringify(ref), ref.s);
    },
    async routeDelete(key) { await redis.del(k.hs(key)); },
  };
}
