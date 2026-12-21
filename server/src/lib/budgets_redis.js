// lib/budgets_redis.js
// -----------------------------------------------------------------------------
// Redis versions of lib/relay_budget.js and lib/watch_budget.js, for several
// server instances: the counters are SHARED, so opening a second connection
// that lands on another instance gives an attacker nothing.
//
// Same rules, same answers as the in-memory versions (the gateway cannot tell
// them apart; only check() is asynchronous). Each check is ONE Lua script, hence
// atomic: two instances can never both spend the last token.
// Time comes from Redis (TIME), not from the instances: their clocks may differ.
// Idle entries disappear by themselves (EXPIRE), prune() has nothing to do.
// -----------------------------------------------------------------------------
import { RELAY_CLASSES, relayClassOf } from './relay_budget.js';

const NOW = `local t = redis.call('TIME'); local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)`;

// KEYS[1] bucket ; ARGV: capacity, refillPerSec, ttlSec  -> {ok, retryAfterS}
const RELAY_LUA = `${NOW}
local cap = tonumber(ARGV[1]); local rate = tonumber(ARGV[2])
local d = redis.call('HMGET', KEYS[1], 't', 'l')
local tokens = tonumber(d[1]); local last = tonumber(d[2])
if tokens == nil then tokens = cap
else tokens = math.min(cap, tokens + ((now - last) / 1000) * rate) end
local ok = 0; local retry = 0
if tokens >= 1 then tokens = tokens - 1; ok = 1
else retry = math.max(1, math.ceil((1 - tokens) / rate)) end
redis.call('HSET', KEYS[1], 't', tostring(tokens), 'l', tostring(now))
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[3]))
return {ok, retry}`;

// KEYS: 1 bucket (t,l), 2 frames (zset), 3 seen names (zset)
// ARGV: capacity, refillPerSec, maxFrames, frameWindowMs, maxSeen, ttlSec, names...
// -> {ok, reason, retryAfterS}
const WATCH_LUA = `${NOW}
local cap = tonumber(ARGV[1]); local rate = tonumber(ARGV[2])
local maxF = tonumber(ARGV[3]); local win = tonumber(ARGV[4])
local maxSeen = tonumber(ARGV[5]); local ttl = tonumber(ARGV[6])
local d = redis.call('HMGET', KEYS[1], 't', 'l')
local tokens = tonumber(d[1]); local last = tonumber(d[2])
if tokens == nil then tokens = cap
else tokens = math.min(cap, tokens + ((now - last) / 1000) * rate) end
local function save()
  redis.call('HSET', KEYS[1], 't', tostring(tokens), 'l', tostring(now))
  for i = 1, 3 do redis.call('EXPIRE', KEYS[i], ttl) end
end
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', now - win)
if redis.call('ZCARD', KEYS[2]) >= maxF then
  local first = redis.call('ZRANGE', KEYS[2], 0, 0, 'WITHSCORES')
  save()
  return {0, 'frames', math.max(1, math.ceil((win - (now - tonumber(first[2]))) / 1000))}
end
redis.call('ZADD', KEYS[2], now, now .. ':' .. tostring(math.random(1000000000)))
local fresh = {}
for i = 7, #ARGV do
  if not redis.call('ZSCORE', KEYS[3], ARGV[i]) then fresh[#fresh + 1] = ARGV[i] end
end
if #fresh > tokens then
  save()
  return {0, 'names', math.max(1, math.ceil((#fresh - tokens) / rate))}
end
tokens = tokens - #fresh
for _, n in ipairs(fresh) do redis.call('ZADD', KEYS[3], now, n) end
local c = redis.call('ZCARD', KEYS[3])
if c > maxSeen then redis.call('ZREMRANGEBYRANK', KEYS[3], 0, c - maxSeen - 1) end
save()
return {1, '', 0}`;

export function createRedisRelayBudget({ redis, prefix = 'ecc:', classes = RELAY_CLASSES, idleSec = 600 } = {}) {
  redis.defineCommand('eccRelayCheck', { numberOfKeys: 1, lua: RELAY_LUA });
  return {
    async check(userId, type) {
      const cls = relayClassOf(type);
      const cfg = classes[cls];
      const [ok, retry] = await redis.eccRelayCheck(`${prefix}rb:${userId}:${cls}`, cfg.capacity, cfg.refillPerSec, idleSec);
      return ok === 1 ? { ok: true } : { ok: false, retryAfterS: Number(retry) };
    },
    prune() {},
    size: () => 0,
  };
}

export function createRedisWatchBudget({
  redis, prefix = 'ecc:', capacity = 500, refillPerSec = 1 / 3, maxFrames = 20,
  frameWindowMs = 60_000, maxSeen = 2000, idleSec = 3600,
} = {}) {
  redis.defineCommand('eccWatchCheck', { numberOfKeys: 3, lua: WATCH_LUA });
  return {
    async check(userId, names) {
      const base = `${prefix}wb:${userId}`;
      const [ok, reason, retry] = await redis.eccWatchCheck(
        base, `${base}:f`, `${base}:s`,
        capacity, refillPerSec, maxFrames, frameWindowMs, maxSeen, idleSec, ...names,
      );
      return ok === 1 ? { ok: true } : { ok: false, reason, retryAfterS: Number(retry) };
    },
    prune() {},
    size: () => 0,
  };
}
