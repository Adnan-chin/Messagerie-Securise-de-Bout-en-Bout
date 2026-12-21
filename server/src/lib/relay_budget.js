// lib/relay_budget.js
// -----------------------------------------------------------------------------
// ADDED: generic rate limit for the frames the gateway RELAYS from one client to
// another (hs_*, rekey_*, message, ack), per USER (all the user's sockets share
// the same budget, so opening more tabs or reconnecting gives nothing).
//
// Before this, a socket was only bounded by its queue (100 pending frames) and
// by the 64 KiB frame size: a client could still push an unlimited flow of valid
// frames at one victim, or force the server to run endless handshake routing.
//
// Two token buckets per user, because the two kinds of traffic are very different:
//   - "interactive": hs_* and rekey_* (a handshake is 4 flights, a rekey 3).
//     Small burst, slow refill: a person never starts more than a few per minute.
//   - "message": message and ack. Larger burst (pasting / sending several
//     messages quickly, draining an inbox of acks), steady refill 10 / s.
// A frame costs one token of its class. Empty bucket -> frame refused.
//
// State is in this process's memory: this is the SINGLE-INSTANCE version. With
// several instances (REDIS_URL set) the gateway uses the Redis version in
// lib/budgets_redis.js: same rules, same answers, counters shared by all
// instances (together with presence and handshake routes, see ws/cluster.js).
// Idle entries are removed by prune() (called from the gateway heartbeat).
// -----------------------------------------------------------------------------

export const RELAY_CLASSES = Object.freeze({
  interactive: { capacity: 30, refillPerSec: 0.5 },   // 30 burst, then 30 / min
  message: { capacity: 120, refillPerSec: 10 },       // 120 burst, then 600 / min
});

/** Which bucket pays for a relay frame type. Unknown types pay the strictest one. */
export function relayClassOf(type) {
  if (type === 'message' || type === 'ack') return 'message';
  return 'interactive';
}

export function createRelayBudget({
  classes = RELAY_CLASSES,
  idleMs = 10 * 60 * 1000,        // forget a user after 10 min without relay frames
  now = () => Date.now(),
} = {}) {
  const state = new Map();        // userId -> { [className]: { tokens, last } }

  function bucketFor(userId, className, t) {
    const cfg = classes[className];
    let entry = state.get(userId);
    if (!entry) { entry = {}; state.set(userId, entry); }
    let b = entry[className];
    if (!b) {
      b = { tokens: cfg.capacity, last: t };
      entry[className] = b;
      return b;
    }
    b.tokens = Math.min(cfg.capacity, b.tokens + ((t - b.last) / 1000) * cfg.refillPerSec);
    b.last = t;
    return b;
  }

  /**
   * @param {*} userId
   * @param {string} type  relay frame type (message, hs_hello, ...)
   * @returns {{ok:true} | {ok:false, retryAfterS:number}}
   */
  function check(userId, type) {
    const className = relayClassOf(type);
    const t = now();
    const b = bucketFor(userId, className, t);
    if (b.tokens < 1) {
      return { ok: false, retryAfterS: Math.max(1, Math.ceil((1 - b.tokens) / classes[className].refillPerSec)) };
    }
    b.tokens -= 1;
    return { ok: true };
  }

  /** Drops users idle for more than idleMs. */
  function prune() {
    const t = now();
    for (const [id, entry] of state) {
      const lastSeen = Math.max(...Object.values(entry).map((b) => b.last));
      if (t - lastSeen > idleMs) state.delete(id);
    }
  }

  return { check, prune, size: () => state.size };
}
