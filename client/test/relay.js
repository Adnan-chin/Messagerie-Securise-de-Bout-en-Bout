import { generateIdentity } from '../../src/crypto/keygen.js';
import { createSession } from '../../src/crypto/session.js';

/**
 * Relais en mémoire qui imite gateway.js : ajoute `from`, relaie les champs binaires inchangés,
 * ne déchiffre rien. `log` conserve toutes les trames vues par le « serveur » (pour prouver l'absence de clair).
 */
export async function makePair({ aliceOpts = {}, bobOpts = {}, autoAccept = true } = {}) {
  const ids = { alice: generateIdentity('alice'), bob: generateIdentity('bob') };
  const log = [];
  const sessions = {};
  const online = { alice: true, bob: true };
  const hooks = { tamper: null, drop: null };
  const queue = [];
  let pumping = false;

  const deliver = async (frame, from) => {
    const to = frame.to;
    if (hooks.drop?.(frame, from)) return;
    let out = { ...frame, from };
    log.push(JSON.parse(JSON.stringify(out)));
    if (hooks.tamper) out = hooks.tamper(out, from) ?? out;
    if (!online[to]) {
      queue.push({ from, error: { type: 'error', code: 'PEER_OFFLINE', message: 'Destinataire hors ligne.' } });
      return;
    }
    await sessions[to].handleFrame(out);
  };

  const make = (name, other, opts) => createSession({
    identity: ids[name],
    peer: { username: other, signPub: ids[other].signPub },
    username: name,
    send: async (frame) => {
      const result = deliver(frame, name);
      await result;
      while (queue.length) {
        const item = queue.shift();
        await sessions[item.from].handleFrame(item.error);
      }
    },
    ...opts,
  });
  sessions.alice = make('alice', 'bob', aliceOpts);
  sessions.bob = make('bob', 'alice', bobOpts);
  const received = { alice: [], bob: [] };
  const notices = { alice: [], bob: [] };
  const rotations = { alice: [], bob: [] };
  const errors = { alice: [], bob: [] };
  for (const n of ['alice', 'bob']) {
    sessions[n].on('message', (m) => received[n].push(m));
    sessions[n].on('notice', (m) => notices[n].push(m));
    sessions[n].on('rotation', (m) => rotations[n].push(m));
    sessions[n].on('error', (e) => errors[n].push(e));
  }
  void pumping;
  await Promise.all([sessions.alice.open(), sessions.bob.open()]);

  const connect = async () => {
    let pending = null;
    hooks.drop = (frame, from) => {
      if (frame.type === 'hs_hello' && !autoAccept) { pending = { ...frame, from }; return true; }
      return false;
    };
    await sessions.alice.startHandshake();
    hooks.drop = null;
    if (pending) await sessions.bob.handleFrame(pending);
  };
  const cleanup = () => {
    sessions.alice.close(); sessions.bob.close();
    for (const id of Object.values(ids)) for (const k of ['signPriv', 'xPriv', 'kemPriv']) id[k]?.fill(0);
  };
  return { ids, sessions, log, online, hooks, received, notices, rotations, errors, connect, cleanup };
}
