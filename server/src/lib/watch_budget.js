// lib/watch_budget.js
// -----------------------------------------------------------------------------
// ADDED: rate limit for {type:"watch"} frames (WebSocket), per USER.
//
// Why: a private account is visible only to someone who types its exact name.
// Without a limit, a logged-in client could send watch frames of 500 guessed
// names in a loop and learn which private accounts exist and when they are
// online, which objective 1 forbids ("never revealed indirectly").
//
// Two independent limits:
//   1. Frames: at most `maxFrames` watch frames per `frameWindowMs` (all
//      sockets of the user together). Rejected frames count too, so spamming
//      rejected frames doesn't help.
//   2. New names: a token bucket. Each name the user has NOT watched recently
//      costs one token. Capacity = 500 (= MAX_WATCH), so a normal client can
//      always send its full contact list once; then it refills slowly
//      (default 20 names / minute). Names already watched recently are free,
//      so re-sending the same list (reconnect, new tab) never costs anything.
//
// The state is keyed by user id and outlives the socket on purpose: closing
// and reopening the connection does NOT give a fresh budget. Idle entries are
// removed by prune() (called from the gateway heartbeat).
// In memory: enough for ONE server instance. With several instances (REDIS_URL set)
// the gateway uses lib/budgets_redis.js instead, same rules, shared counters.
// -----------------------------------------------------------------------------

export function createWatchBudget({
  capacity = 500,
  refillPerSec = 1 / 3,          // 20 new names per minute
  maxFrames = 20,
  frameWindowMs = 60 * 1000,
  idleMs = 60 * 60 * 1000,       // forget a user after 1 h without watch frames
  maxSeen = 2000,
  now = () => Date.now(),
} = {}) {
  const state = new Map();       // userId -> { tokens, last, seen:Set, frames:number[] }

  function entryFor(userId, t) {
    let e = state.get(userId);
    if (!e) {
      e = { tokens: capacity, last: t, seen: new Set(), frames: [] };
      state.set(userId, e);
      return e;
    }
    e.tokens = Math.min(capacity, e.tokens + ((t - e.last) / 1000) * refillPerSec);
    e.last = t;
    return e;
  }

  /**
   * @param {*} userId
   * @param {Iterable<string>} names  the full watch list of the frame
   * @returns {{ok:true} | {ok:false, reason:'frames'|'names', retryAfterS:number}}
   */
  function check(userId, names) {
    const t = now();
    const e = entryFor(userId, t);

    e.frames = e.frames.filter((ts) => t - ts < frameWindowMs);
    if (e.frames.length >= maxFrames) {
      return { ok: false, reason: 'frames', retryAfterS: Math.max(1, Math.ceil((frameWindowMs - (t - e.frames[0])) / 1000)) };
    }
    e.frames.push(t);

    const fresh = [];
    for (const name of names) if (!e.seen.has(name)) fresh.push(name);
    if (fresh.length > e.tokens) {
      return { ok: false, reason: 'names', retryAfterS: Math.max(1, Math.ceil((fresh.length - e.tokens) / refillPerSec)) };
    }

    e.tokens -= fresh.length;
    for (const name of fresh) {
      e.seen.add(name);
      if (e.seen.size > maxSeen) e.seen.delete(e.seen.values().next().value); // oldest first
    }
    return { ok: true };
  }

  /** Drops users idle for more than idleMs. */
  function prune() {
    const t = now();
    for (const [id, e] of state) if (t - e.last > idleMs) state.delete(id);
  }

  return { check, prune, size: () => state.size };
}
