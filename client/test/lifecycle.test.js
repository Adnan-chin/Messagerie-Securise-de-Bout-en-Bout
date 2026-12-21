import test from 'node:test';
import { canSendSessionDeparture, sendSessionDeparture } from '../src/services/session-departure.js';
import assert from 'node:assert/strict';
import { makePair } from './helpers/relay.js';
import { generateIdentity } from '../src/crypto/keygen.js';
import { clearAllHistory, clearHistory, loadHistory, saveHistory, MAX_HISTORY_ITEMS } from '../src/services/chat-history.js';
import { CONTROL_PREFIX } from '../src/crypto/session.js';

// Imite sessionStorage : les clés sont des propriétés énumérables (nécessaire à clearAllHistory).
const memoryStorage = () => {
  const store = {};
  Object.defineProperties(store, {
    getItem: { value: (k) => (k in store ? store[k] : null) },
    setItem: { value: (k, v) => { store[k] = String(v); } },
    removeItem: { value: (k) => { delete store[k]; } },
    _m: { get: () => ({ values: () => Object.values(store), get size() { return Object.keys(store).length; } }) },
  });
  return store;
};

test('message « bye » : le contact reçoit un événement de contrôle, jamais un message affiché', async () => {
  const p = await makePair();
  try {
    await p.connect();
    const controls = [];
    p.sessions.bob.on('control', (c) => controls.push(c));
    await p.sessions.alice.sendControl('bye');
    assert.equal(controls.length, 1);
    assert.equal(controls[0].kind, 'bye');
    assert.equal(p.received.bob.length, 0);
    assert.equal(p.log.filter((f) => f.type === 'message').length, 1, 'transporté comme un message chiffré ordinaire');
    assert.ok(!JSON.stringify(p.log).includes('bye'));
  } finally { p.cleanup(); }
});

test('un utilisateur ne peut pas forger un message de contrôle en le saisissant', async () => {
  const p = await makePair();
  try {
    await p.connect();
    await assert.rejects(p.sessions.alice.sendText(`${CONTROL_PREFIX}bye`), TypeError);
    assert.throws(() => p.sessions.alice.sendControl('autre'), TypeError);
  } finally { p.cleanup(); }
});

test('historique : aller-retour chiffré, illisible sans la bonne identité, borné, effaçable', () => {
  const storage = memoryStorage();
  const me = generateIdentity('alice');
  const other = generateIdentity('bob');
  const items = Array.from({ length: MAX_HISTORY_ITEMS + 20 }, (_, i) => ({ kind: 'message', id: `m${i}`, direction: 'sent', text: `texte-secret-${i}`, epoch: 0, counter: i }));
  assert.equal(saveHistory('alice', 'bob', me, items, storage), true);
  const raw = [...storage._m.values()].join('');
  assert.ok(!raw.includes('texte-secret'), 'rien en clair dans le stockage');
  const back = loadHistory('alice', 'bob', me, storage);
  assert.equal(back.length, MAX_HISTORY_ITEMS);
  assert.equal(back.at(-1).text, `texte-secret-${MAX_HISTORY_ITEMS + 19}`);
  assert.deepEqual(loadHistory('alice', 'carol', me, storage), [], 'propre à la paire');
  assert.deepEqual(loadHistory('alice', 'bob', other, storage), [], 'autre identité : illisible');
  assert.equal(storage._m.size, 0, 'un historique illisible est supprimé');
  saveHistory('alice', 'bob', me, items.slice(0, 2), storage);
  clearHistory('alice', 'bob', storage);
  assert.deepEqual(loadHistory('alice', 'bob', me, storage), []);
  saveHistory('alice', 'bob', me, items.slice(0, 2), storage);
  saveHistory('alice', 'carol', me, items.slice(0, 2), storage);
  clearAllHistory(storage);
  assert.equal(storage._m.size, 0);
});

test('reload : de nouvelles sessions avec les mêmes identités rétablissent la conversation', async () => {
  const p = await makePair();
  try {
    await p.connect();
    await p.sessions.alice.sendText('avant reload');
    // Alice recharge sa page : ses clés de session disparaissent ; Bob reçoit un nouveau hs_hello signé.
    const { createSession } = await import('../src/crypto/session.js');
    const frames = [];
    const alice2 = createSession({ identity: p.ids.alice, peer: { username: 'bob', signPub: p.ids.bob.signPub }, username: 'alice', send: async (f) => { frames.push(f); } });
    const bob2 = createSession({ identity: p.ids.bob, peer: { username: 'alice', signPub: p.ids.alice.signPub }, username: 'bob', send: async (f) => { await alice2.handleFrame({ ...f, from: 'bob' }); } });
    await Promise.all([alice2.open(), bob2.open()]);
    await alice2.startHandshake();
    await bob2.handleFrame({ ...frames[0], from: 'alice' });
    // alice2 a besoin de hs_finish pour bob2 : il est envoyé par alice2 après hs_response
    for (const f of frames.slice(1)) await bob2.handleFrame({ ...f, from: 'alice' });
    assert.equal(bob2.getInfo().phase, 'secure');
    assert.equal(bob2.getInfo().epoch, 0);
    const got = [];
    bob2.on('message', (m) => got.push(m.text));
    await alice2.sendText('après reload').catch(() => {});
    for (const f of frames.filter((x) => x.type === 'message')) await bob2.handleFrame({ ...f, from: 'alice' });
    assert.deepEqual(got, ['après reload']);
    alice2.close(); bob2.close();
  } finally { p.cleanup(); }
});


test('départ de session : signal bye seulement si la session et le transport sont prêts', async () => {
  let sent = 0;
  const session = { getState: () => ({ phase: 'secure' }), sendControl: async (kind) => { assert.equal(kind, 'bye'); sent += 1; } };
  const openTransport = { isOpen: true };
  const closedTransport = { isOpen: false };
  assert.equal(canSendSessionDeparture(session, openTransport), true);
  assert.equal(await sendSessionDeparture(session, openTransport), true);
  assert.equal(sent, 1);
  assert.equal(canSendSessionDeparture(session, closedTransport), false);
  assert.equal(await sendSessionDeparture(session, closedTransport), false);
  assert.equal(sent, 1);
  assert.equal(await sendSessionDeparture({ getState: () => ({ phase: 'handshaking' }), sendControl: async () => { sent += 1; } }, openTransport), false);
  assert.equal(sent, 1);
});
