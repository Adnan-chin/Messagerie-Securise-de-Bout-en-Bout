import { Buffer } from 'node:buffer';
import test from 'node:test';
import assert from 'node:assert/strict';
import { makePair } from './helpers/relay.js';

const SECRET = 'texte-secret-très-identifiable-123';

test('5 messages bidirectionnels : le relais ne voit jamais le clair et les clés de message diffèrent', async () => {
  const p = await makePair();
  try {
    await p.connect();
    for (let i = 0; i < 5; i += 1) {
      await p.sessions.alice.sendText(`${SECRET} A${i}`);
      await p.sessions.bob.sendText(`${SECRET} B${i}`);
    }
    assert.equal(p.received.bob.length, 5);
    assert.equal(p.received.alice.length, 5);
    assert.equal(p.received.bob[4].text, `${SECRET} A4`);
    const wire = JSON.stringify(p.log);
    assert.ok(!wire.includes('secret'), 'aucun fragment de clair dans les trames vues par le serveur');
    assert.ok(!wire.includes(Buffer.from(SECRET).toString('base64').slice(0, 12)));
    assert.equal(new Set(p.log.filter((f) => f.type === 'message').map((f) => f.ct ?? JSON.stringify(f))).size, 10, 'chaque ciphertext est distinct');
  } finally { p.cleanup(); }
});

test('messages sous le même texte : ciphertexts et tailles masquées par le padding', async () => {
  const p = await makePair();
  try {
    await p.connect();
    await p.sessions.alice.sendText('a');
    await p.sessions.alice.sendText('a');
    await p.sessions.alice.sendText('ab'.repeat(50));
    const msgs = p.log.filter((f) => f.type === 'message');
    const sizes = msgs.map((f) => (f.ct ?? '').length);
    assert.equal(sizes[0], sizes[2], 'un message court et un message de 100 caractères ont la même taille chiffrée');
    assert.notEqual(msgs[0].ct, msgs[1].ct);
  } finally { p.cleanup(); }
});

test('rotation manuelle : nouvelle époque des deux côtés, anciens messages inchangés', async () => {
  const p = await makePair();
  try {
    await p.connect();
    await p.sessions.alice.sendText('avant');
    await p.sessions.alice.rotateNow('manual');
    assert.equal(p.sessions.alice.getInfo().epoch, 1);
    assert.equal(p.sessions.bob.getInfo().epoch, 1);
    assert.equal(p.rotations.alice[0].reason, 'manual');
    await p.sessions.bob.sendText('après');
    assert.equal(p.received.alice.at(-1).epoch, 1);
    assert.equal(p.sessions.alice.getInfo().pq, true);
  } finally { p.cleanup(); }
});

test('rotation par compteur : déclenchée après N messages', async () => {
  const p = await makePair({ aliceOpts: { rotationPolicy: { maxMessages: 3 } }, bobOpts: { rotationPolicy: { maxMessages: 3 } } });
  try {
    await p.connect();
    for (let i = 0; i < 4; i += 1) await p.sessions.alice.sendText(`m${i}`);
    await new Promise((r) => setTimeout(r, 50));
    assert.ok(p.sessions.alice.getInfo().epoch >= 1 || p.sessions.bob.getInfo().epoch >= 1, 'une rotation a eu lieu');
    assert.equal(p.received.bob.length, 4, 'aucun message perdu');
  } finally { p.cleanup(); }
});

test('rotation simultanée : les deux pairs convergent sur la même époque', async () => {
  const p = await makePair();
  try {
    await p.connect();
    await Promise.allSettled([p.sessions.alice.rotateNow('manual'), p.sessions.bob.rotateNow('manual')]);
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(p.sessions.alice.getInfo().epoch, p.sessions.bob.getInfo().epoch);
    assert.equal(p.sessions.alice.getInfo().phase, 'secure');
    await p.sessions.alice.sendText('toujours là');
    assert.equal(p.received.bob.at(-1).text, 'toujours là');
  } finally { p.cleanup(); }
});

test('envoi autorisé pendant une rotation (non fatal)', async () => {
  const p = await makePair();
  try {
    await p.connect();
    const rotating = p.sessions.alice.rotateNow('manual');
    await p.sessions.alice.sendText('en vol').catch(() => {});
    await rotating;
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(p.errors.alice.length, 0);
    assert.equal(p.sessions.alice.getInfo().phase, 'secure');
  } finally { p.cleanup(); }
});

test('messages hors ordre : les clés sautées permettent le déchiffrement', async () => {
  const p = await makePair();
  try {
    await p.connect();
    const held = [];
    p.hooks.drop = (frame) => { if (frame.type === 'message' && held.length < 2) { held.push(frame); return true; } return false; };
    await p.sessions.alice.sendText('un');
    await p.sessions.alice.sendText('deux');
    p.hooks.drop = null;
    await p.sessions.alice.sendText('trois');
    assert.deepEqual(p.received.bob.map((m) => m.text), ['trois']);
    for (const frame of held.reverse()) await p.sessions.bob.handleFrame({ ...frame, from: 'alice' });
    assert.deepEqual(p.received.bob.map((m) => m.text).sort(), ['deux', 'trois', 'un']);
    // rejeu d'un message déjà consommé : rejeté, session intacte
    await p.sessions.bob.handleFrame({ ...held[0], from: 'alice' });
    assert.equal(p.received.bob.length, 3);
    assert.ok(p.notices.bob.length >= 1);
    assert.equal(p.sessions.bob.getInfo().phase, 'secure');
  } finally { p.cleanup(); }
});

test('PEER_OFFLINE est non fatal : la session survit, la rotation est différée puis relancée à la présence', async () => {
  const p = await makePair();
  try {
    await p.connect();
    p.online.bob = false;
    await p.sessions.alice.rotateNow('manual').catch(() => {});
    assert.equal(p.errors.alice.length, 0, 'aucune erreur fatale');
    assert.equal(p.sessions.alice.getInfo().phase, 'secure');
    assert.equal(p.sessions.alice.getInfo().pendingRotation, true);
    p.online.bob = true;
    await p.sessions.alice.handleFrame({ type: 'presence', user: 'bob', online: true });
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(p.sessions.alice.getInfo().epoch, 1);
    assert.equal(p.sessions.bob.getInfo().epoch, 1);
  } finally { p.cleanup(); }
});

test('PFS : le vol de toutes les clés long terme après coup ne déchiffre pas les anciens messages ; le contre-exemple naïf, si', async () => {
  const { hkdf } = await import('@noble/hashes/hkdf.js');
  const { sha256 } = await import('@noble/hashes/sha2.js');
  const { x25519 } = await import('@noble/curves/ed25519.js');
  const { ml_kem768 } = await import('@noble/post-quantum/ml-kem.js');
  const { decryptBytes, encryptBytes } = await import('../src/crypto/aead.js');
  const { fromB64 } = await import('../src/crypto/encoding.js');
  const p = await makePair();
  try {
    await p.connect();
    await p.sessions.alice.sendText('message historique');
    const wire = p.log.find((f) => f.type === 'message');
    const meta = { sid: fromB64(wire.sid), epoch: wire.epoch, counter: wire.counter };
    // L'attaquant a enregistré tout le trafic ET volé toutes les clés privées long terme des deux pairs.
    const stolen = [p.ids.alice, p.ids.bob];
    const hs = Object.fromEntries(p.log.filter((f) => f.type.startsWith('hs_')).map((f) => [f.type, f]));
    const info = new TextEncoder().encode('tentative');
    const candidates = [];
    for (const id of stolen) {
      for (const pub of [hs.hs_hello.eA_pub, hs.hs_response.eB_pub]) {
        candidates.push(x25519.getSharedSecret(id.xPriv, fromB64(pub)));
      }
      candidates.push(ml_kem768.decapsulate(fromB64(hs.hs_finish.ct), id.kemPriv)); // clé KEM long terme : sans rapport avec la clé éphémère ekB
    }
    for (const secret of candidates) {
      const key = hkdf(sha256, secret, undefined, info, 32);
      await assert.rejects(decryptBytes(key, fromB64(wire.ct), fromB64(wire.nonce), meta));
      await assert.rejects(decryptBytes(secret.length === 32 ? secret : key, fromB64(wire.ct), fromB64(wire.nonce), meta));
    }
    // Contre-exemple « naïf » : clé de message dérivée des seules clés statiques -> déchiffrement rétroactif après vol.
    const naiveKey = (priv, pub) => hkdf(sha256, x25519.getSharedSecret(priv, pub), undefined, info, 32);
    const box = await encryptBytes(naiveKey(p.ids.alice.xPriv, p.ids.bob.xPub), 'secret naïf', meta);
    const plain = await decryptBytes(naiveKey(p.ids.bob.xPriv, p.ids.alice.xPub), box.ct, box.nonce, meta);
    assert.equal(new TextDecoder().decode(plain).replace(/\0+$/, '').includes('secret naïf'), true);
  } finally { p.cleanup(); }
});
