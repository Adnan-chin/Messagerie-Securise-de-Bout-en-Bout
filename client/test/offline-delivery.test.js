import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { generateIdentity, publicBundle } from '../src/crypto/keygen.js';
import { createSession } from '../src/crypto/session.js';
import { createOfflineInit, acceptOfflineInit, isOfflineHeaderB64, OFFLINE_HEADER_LENGTH } from '../src/crypto/offline-init.js';
import { fromB64, toB64, uuidToBytes } from '../src/crypto/encoding.js';
import { fetchMailboxMessages, storeMailboxMessage, MAILBOX_HEADER_B64, setSessionOwner, refreshAccessToken } from '../src/services/api.js';
import { readBackupUsername, validateBackupImport } from '../src/services/backup-file.js';

const originalFetch = globalThis.fetch;
afterEach(() => {
  setSessionOwner(null);
  if (originalFetch === undefined) delete globalThis.fetch; else globalThis.fetch = originalFetch;
});

const response = (payload, status = 200) => ({ ok: status < 300, status, headers: { get: () => null }, json: async () => payload });

function pair() {
  const alice = generateIdentity('alice');
  const bob = generateIdentity('bob');
  const sent = [];
  const aliceSession = createSession({
    identity: alice, peer: { username: 'bob', signPub: bob.signPub }, username: 'alice',
    send: async (frame) => { sent.push(frame); return { id: String(sent.length) }; },
  });
  const bobSession = createSession({
    identity: bob, peer: { username: 'alice', signPub: alice.signPub }, username: 'bob',
    send: async () => ({ id: '1' }),
  });
  return { alice, bob, sent, aliceSession, bobSession };
}

test('ouverture hors ligne : le contact déconnecté reconstruit la même racine et lit les messages', async () => {
  const { bob, sent, aliceSession, bobSession } = pair();
  await aliceSession.open();
  await aliceSession.startOffline({ recipient: publicBundle(bob) });
  await aliceSession.sendText('bonjour hors ligne');
  await aliceSession.sendText('second');
  assert.equal(sent.length, 2);
  assert.ok(isOfflineHeaderB64(sent[0].hdr), 'les messages portent l’en-tête SLM2');
  assert.equal(fromB64(sent[0].hdr).length, OFFLINE_HEADER_LENGTH);

  const received = [];
  await bobSession.open();
  bobSession.on('message', (m) => received.push(m.text));
  assert.equal(await bobSession.acceptOffline({ header: sent[0].hdr, sid: sent[0].sid }), true);
  // Les deux messages, dans l'ordre inverse : le ratchet conserve les clés sautées.
  assert.equal(await bobSession.handleFrame({ ...sent[1], from: 'alice' }, { mailboxId: '2' }), true);
  assert.equal(await bobSession.handleFrame({ ...sent[0], from: 'alice' }, { mailboxId: '1' }), true);
  assert.deepEqual(received.sort(), ['bonjour hors ligne', 'second']);
});

test('ouverture hors ligne : en-tête altéré, mauvais expéditeur ou mauvais sid → rejet sans casser la session', async () => {
  const { alice, bob, sent, aliceSession, bobSession } = pair();
  await aliceSession.open();
  await aliceSession.startOffline({ recipient: publicBundle(bob) });
  await aliceSession.sendText('secret');
  await bobSession.open();
  const tampered = fromB64(sent[0].hdr);
  tampered[40] ^= 1; // flip dans le chiffré ML-KEM
  assert.equal(await bobSession.acceptOffline({ header: toB64(tampered), sid: sent[0].sid }), false);
  assert.equal(await bobSession.acceptOffline({ header: sent[0].hdr, sid: toB64(uuidToBytes(crypto.randomUUID())) }), false);
  assert.equal(bobSession.getState().phase, 'waitingHandshake', 'aucune clé installée');
  // Un tiers (Mallory) ne peut pas se faire passer pour Alice : sa signature ne correspond pas à signPub d'Alice.
  const mallory = generateIdentity('mallory');
  const forged = createOfflineInit({ me: mallory, recipient: publicBundle(bob) });
  assert.throws(() => acceptOfflineInit({ me: bob, sender: { signPub: alice.signPub }, header: forged.header, sid: forged.sid }), /Signature invalide/);
  // Le bon en-tête fonctionne toujours ensuite.
  assert.equal(await bobSession.acceptOffline({ header: sent[0].hdr, sid: sent[0].sid }), true);
});

test('ouverture hors ligne : l’en-tête est conservé dans le snapshot et disparaît après la première réponse du contact', async () => {
  const { alice, bob, sent, aliceSession, bobSession } = pair();
  let snapshot = null;
  const aliceStored = createSession({
    identity: alice, peer: { username: 'bob', signPub: bob.signPub }, username: 'alice',
    send: async (frame) => { sent.push(frame); return { id: String(sent.length) }; },
    persistState: async (s) => { snapshot = s; },
  });
  await aliceStored.open();
  await aliceStored.startOffline({ recipient: publicBundle(bob) });
  await aliceStored.sendText('un');
  assert.ok(isOfflineHeaderB64(snapshot.offlineHeader));
  const resumed = createSession({
    identity: alice, peer: { username: 'bob', signPub: bob.signPub }, username: 'alice',
    send: async (frame) => { sent.push(frame); return { id: 'x' }; },
  });
  await resumed.open();
  await resumed.restore(snapshot);
  await resumed.sendText('deux');
  assert.ok(isOfflineHeaderB64(sent.at(-1).hdr), 'après rechargement, l’en-tête est toujours joint');
  // Bob répond : Alice n'a plus besoin d'envoyer l'en-tête.
  const bobOut = [];
  const bobLive = createSession({
    identity: bob, peer: { username: 'alice', signPub: alice.signPub }, username: 'bob',
    send: async (frame) => { bobOut.push(frame); return { id: 'b' }; },
  });
  await bobLive.open();
  await bobLive.acceptOffline({ header: sent[0].hdr, sid: sent[0].sid });
  await bobLive.sendText('réponse');
  await resumed.handleFrame({ ...bobOut[0], from: 'bob' });
  await resumed.sendText('trois');
  assert.equal(sent.at(-1).hdr, undefined);
  void aliceSession; void bobSession;
});

test('POST /messages joint l’en-tête SLM2 ; GET /messages l’accepte et tolère next_after "0" sur boîte vide', async () => {
  const { bob, sent, aliceSession } = pair();
  await aliceSession.open();
  await aliceSession.startOffline({ recipient: publicBundle(bob) });
  await aliceSession.sendText('x');
  let body;
  globalThis.fetch = async (_url, options) => { body = JSON.parse(options.body); return response({ id: '5' }, 201); };
  await storeMailboxMessage({ token: 't', to: 'bob', frame: sent[0] });
  assert.equal(body.header, sent[0].hdr);
  await storeMailboxMessage({ token: 't', to: 'bob', frame: { ...sent[0], hdr: undefined } });
  assert.equal(body.header, MAILBOX_HEADER_B64);
  await assert.rejects(storeMailboxMessage({ token: 't', to: 'bob', frame: { ...sent[0], hdr: 'AAAA' } }), /hors ligne invalide/);

  globalThis.fetch = async () => response({ messages: [], next_after: '0', more: false });
  const empty = await fetchMailboxMessages({ token: 't' });
  assert.deepEqual(empty, { messages: [], next_after: '0', more: false });

  globalThis.fetch = async () => response({ messages: [{ id: '7', from: 'alice', session_id: '6b7f7e3a-2a8f-4c2b-9a3e-3b1b2f4a5c6d', epoch: 0, counter: 0,
    header: sent[0].hdr, nonce: sent[0].nonce, ciphertext: sent[0].ct }], next_after: '7', more: false });
  const page = await fetchMailboxMessages({ token: 't' });
  assert.equal(page.messages[0].header, sent[0].hdr);
});

test('refresh : un JWT d’un autre compte (cookie remplacé dans un autre onglet) est refusé, jamais adopté', async () => {
  const jwt = (username) => `h.${btoa(JSON.stringify({ username, exp: Math.floor(Date.now() / 1000) + 900 })).replace(/=+$/, '')}.s`;
  let mismatch = null;
  setSessionOwner('alice', { onMismatch: (other, expected) => { mismatch = { other, expected }; } });
  globalThis.fetch = async () => response({ token: jwt('bob') });
  await assert.rejects(refreshAccessToken({ baseUrl: '' }), (error) => error.code === 'SESSION_OWNER_MISMATCH');
  assert.deepEqual(mismatch, { other: 'bob', expected: 'alice' });
  globalThis.fetch = async () => response({ token: jwt('alice') });
  assert.equal((await refreshAccessToken({ baseUrl: '' })).username, 'alice');
});

test('import JSON : la sélection du fichier ne suffit pas, il faut mot de passe et compte avant tout envoi', () => {
  const file = { name: 'b.json', size: 5000 };
  assert.match(validateBackupImport({ file: null, passphrase: 'x' }).message, /Choisissez d’abord/);
  assert.match(validateBackupImport({ file, passphrase: '' , fileUsername: 'alice' }).message, /mot de passe/);
  assert.match(validateBackupImport({ file, passphrase: 'court' , fileUsername: 'alice' }).message, /10 caractères/);
  assert.match(validateBackupImport({ file, passphrase: 'assez-long-12', typedUsername: '', fileUsername: '' }).message, /nom du compte/);
  assert.match(validateBackupImport({ file, passphrase: 'assez-long-12', typedUsername: 'Alice.X' }).message, /minuscules|caractères/i);
  const ok = validateBackupImport({ file, passphrase: 'assez-long-12', fileUsername: 'alice' });
  assert.deepEqual(ok, { ok: true, message: '', username: 'alice' });
  assert.equal(readBackupUsername(JSON.stringify({ username: 'bob_1' })), 'bob_1');
  assert.equal(readBackupUsername('pas du json'), '');
});
