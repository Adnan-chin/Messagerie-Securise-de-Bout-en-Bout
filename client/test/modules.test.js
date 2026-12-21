import test from 'node:test';
import assert from 'node:assert/strict';
import { padPlaintext, unpadPlaintext, PAD_BLOCK } from '../src/crypto/padding.js';
import { identityMaterial, keyFingerprintHex, safetyNumber } from '../src/crypto/fingerprint.js';
import { generateIdentity } from '../src/crypto/keygen.js';
import { protectIdentity, unprotectIdentity, KeystoreError } from '../src/crypto/keystore.js';
import { acceptChangedPin, evaluatePin, setVerified } from '../src/services/contact-pins.js';
import { connectResilient } from '../src/services/resilient-socket.js';
import { decryptBytes, encryptBytes } from '../src/crypto/aead.js';
import { createRatchet, nextSendKey, stepTo } from '../src/crypto/ratchet.js';

const memoryStorage = () => { const m = new Map(); return { getItem: (k) => m.get(k) ?? null, setItem: (k, v) => m.set(k, String(v)) }; };
const FAST_KDF = { t: 1, m: 64, p: 1 };

test('padding : longueurs multiples de 256, aller-retour, canonique', () => {
  for (const n of [0, 1, 100, 251, 252, 253, 600]) {
    const data = new Uint8Array(n).fill(7);
    const padded = padPlaintext(data);
    assert.equal(padded.length % PAD_BLOCK, 0);
    assert.deepEqual(unpadPlaintext(padded), data);
  }
  assert.equal(padPlaintext(new Uint8Array(1)).length, padPlaintext(new Uint8Array(200)).length);
  const bad = padPlaintext(new Uint8Array(5));
  bad[bad.length - 1] = 1;
  assert.throws(() => unpadPlaintext(bad));
});

test('numéro de sécurité : symétrique, 12 groupes de 5 chiffres, change si une clé change', () => {
  const a = generateIdentity('alice'); const b = generateIdentity('bob'); const c = generateIdentity('carol');
  const n1 = safetyNumber(identityMaterial(a), identityMaterial(b));
  const n2 = safetyNumber(identityMaterial(b), identityMaterial(a));
  assert.equal(n1, n2);
  assert.match(n1, /^(\d{5} ?){12}$/);
  assert.notEqual(n1, safetyNumber(identityMaterial(a), identityMaterial(c)));
  assert.match(keyFingerprintHex(a.signPub), /^[0-9a-f]+$/);
});

test('keystore : aller-retour, mauvaise phrase, AAD liée au nom, phrase trop faible', async () => {
  const id = generateIdentity('alice');
  const record = await protectIdentity(id, 'phrase-secrete-longue', 'alice', FAST_KDF);
  const back = await unprotectIdentity(record, 'phrase-secrete-longue', 'alice');
  assert.deepEqual(back.signPriv, id.signPriv);
  await assert.rejects(unprotectIdentity(record, 'mauvaise-phrase-xx', 'alice'), (e) => e instanceof KeystoreError && e.code === 'BAD_PASSPHRASE');
  await assert.rejects(unprotectIdentity(record, 'phrase-secrete-longue', 'bob'), KeystoreError);
  await assert.rejects(protectIdentity(id, 'court', 'alice', FAST_KDF), (e) => e.code === 'WEAK_PASSPHRASE');
  assert.ok(!JSON.stringify(Array.from(record.ct)).includes(String(id.signPriv[0]) + ',' + String(id.signPriv[1]) + ',' + String(id.signPriv[2]) + ',' + String(id.signPriv[3])), 'clé privée absente du clair');
});

test('pins TOFU : new → match → changed, acceptation explicite, vérification', () => {
  const storage = memoryStorage();
  const a = generateIdentity('alice'); const b = generateIdentity('bob');
  assert.equal(evaluatePin({ owner: 'me', peer: 'bob', signPub: a.signPub, storage }).status, 'new');
  assert.equal(evaluatePin({ owner: 'me', peer: 'bob', signPub: a.signPub, storage }).status, 'match');
  setVerified({ owner: 'me', peer: 'bob', verified: true, storage });
  assert.equal(evaluatePin({ owner: 'me', peer: 'bob', signPub: a.signPub, storage }).pin.verified, true);
  const changed = evaluatePin({ owner: 'me', peer: 'bob', signPub: b.signPub, storage });
  assert.equal(changed.status, 'changed');
  assert.equal(evaluatePin({ owner: 'me', peer: 'bob', signPub: b.signPub, storage }).status, 'changed', 'pas écrasé sans acceptation');
  acceptChangedPin({ owner: 'me', peer: 'bob', signPub: b.signPub, storage });
  const after = evaluatePin({ owner: 'me', peer: 'bob', signPub: b.signPub, storage });
  assert.equal(after.status, 'match');
  assert.equal(after.pin.verified, false);
});

test('socket résilient : backoff, reconnexion, jeton rafraîchi sur 4401, abandon', () => {
  const timers = [];
  const opened = [];
  const calls = { reconnecting: [], expired: 0, giveUp: 0 };
  let token = 't1';
  const fakes = [];
  const connectFn = (tok, _onFrame, _url, cbs) => { opened.push(tok); const f = { cbs, send() {}, close() {}, ws: { readyState: 1 } }; fakes.push(f); return f; };
  const client = connectResilient({
    getToken: () => token, onFrame() {}, connectFn,
    delays: [10, 20], maxAttempts: 2,
    setTimer: (fn, d) => { timers.push({ fn, d }); return timers.length; }, clearTimer() {},
    callbacks: { onReconnecting: (x) => calls.reconnecting.push(x.delay), onAuthExpired: () => { calls.expired += 1; }, onGiveUp: () => { calls.giveUp += 1; } },
  });
  const drop = (i, code = 1006) => fakes[i].cbs.onClose({ code, wasClean: code === 4401 });
  drop(0);
  assert.deepEqual(calls.reconnecting, [10]);
  timers.shift().fn();
  assert.equal(opened.length, 2);
  token = 't2';
  drop(1, 4401);
  timers.shift().fn();
  assert.deepEqual(opened, ['t1', 't1', 't2'], 'nouveau jeton utilisé après 4401');
  drop(2, 4401);
  assert.equal(calls.expired, 1, 'pas de boucle sur 4401 sans jeton plus récent');
  assert.equal(timers.length, 0);
  client.close();

  // abandon après maxAttempts coupures consécutives
  const t2 = []; const f2 = []; let gave = 0;
  connectResilient({
    getToken: () => 'x', onFrame() {}, delays: [1], maxAttempts: 2,
    connectFn: (_t, _o, _u, cbs) => { const f = { cbs, send() {}, close() {}, ws: {} }; f2.push(f); return f; },
    setTimer: (fn) => { t2.push(fn); return 1; }, clearTimer() {}, callbacks: { onGiveUp: () => { gave += 1; } },
  });
  f2[0].cbs.onClose({ code: 1006, wasClean: false }); t2.shift()();
  f2[1].cbs.onClose({ code: 1006, wasClean: false }); t2.shift()();
  f2[2].cbs.onClose({ code: 1006, wasClean: false });
  assert.equal(gave, 1);
});

test('ratchet : les clés sautées sont conservées, bornées et consommées une fois', () => {
  const sid = new Uint8Array(16).fill(4);
  const sender = createRatchet(new Uint8Array(32).fill(1), { sid, isInitiator: true });
  const receiver = createRatchet(new Uint8Array(32).fill(1), { sid, isInitiator: false });
  const keys = [0, 1, 2].map(() => nextSendKey(sender));
  const k2 = stepTo(receiver, 2);
  assert.deepEqual(k2.key ?? k2, keys[2].key ?? keys[2]);
  assert.equal(receiver.skipped.size, 2);
  const k0 = stepTo(receiver, 0);
  assert.deepEqual(k0.key ?? k0, keys[0].key ?? keys[0]);
  assert.throws(() => stepTo(receiver, 0), undefined, 'clé consommée une seule fois');
  assert.throws(() => stepTo(receiver, 5000), undefined, 'saut borné');
});

test('AEAD noble ↔ libsodium : interopérabilité dans les deux sens', async () => {
  const sodium = (await import('libsodium-wrappers-sumo')).default;
  await sodium.ready;
  const key = new Uint8Array(32).fill(9);
  const meta = { sid: new Uint8Array(16).fill(3), epoch: 2, counter: 5 };
  const { buildAAD } = await import('../src/crypto/aead.js');
  const aad = buildAAD(meta);
  const mine = await encryptBytes(key, 'bonjour', meta);
  const viaSodium = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, mine.ct, aad, mine.nonce, key);
  assert.equal(new TextDecoder().decode(viaSodium), 'bonjour');
  const nonce = sodium.randombytes_buf(24);
  const theirs = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(new TextEncoder().encode('salut'), aad, null, nonce, key);
  assert.equal(new TextDecoder().decode(await decryptBytes(key, theirs, nonce, meta)), 'salut');
});

test('identity-cache : re-enregistrer le même objet ne met pas ses clés privées à zéro', async () => {
  const { setUnlockedIdentity, getUnlockedIdentity, lockIdentity } = await import('../src/crypto/identity-cache.js');
  const identity = { signPriv: new Uint8Array(32).fill(7), signPub: new Uint8Array(32), xPriv: new Uint8Array(32).fill(1), kemPriv: new Uint8Array(8).fill(2) };
  setUnlockedIdentity('cache_user', identity);
  setUnlockedIdentity('cache_user', identity); // login() le refait avec l'objet déjà en cache
  assert.equal(getUnlockedIdentity('cache_user').signPriv[0], 7);
  const replacement = { signPriv: new Uint8Array(32).fill(9), signPub: new Uint8Array(32), xPriv: new Uint8Array(32), kemPriv: new Uint8Array(8) };
  setUnlockedIdentity('cache_user', replacement); // un AUTRE objet efface bien l'ancien
  assert.equal(identity.signPriv[0], 0);
  assert.equal(getUnlockedIdentity('cache_user').signPriv[0], 9);
  lockIdentity('cache_user');
});
