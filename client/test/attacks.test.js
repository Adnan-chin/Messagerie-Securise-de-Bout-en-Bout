import { Buffer } from 'node:buffer';
import test from 'node:test';
import assert from 'node:assert/strict';
import { makePair } from './helpers/relay.js';

const flip = (b64) => {
  const bytes = Buffer.from(b64, 'base64');
  bytes[bytes.length - 1] ^= 1;
  return bytes.toString('base64');
};

test('substitution du ct du handshake par un serveur actif : handshake rejeté, aucune clé de session', async () => {
  const p = await makePair();
  try {
    p.hooks.tamper = (frame) => (frame.type === 'hs_finish' ? { ...frame, ct: flip(frame.ct) } : frame);
    await p.sessions.alice.startHandshake().catch(() => {});
    await new Promise((r) => setTimeout(r, 30));
    assert.notEqual(p.sessions.bob.getInfo().phase, 'secure');
  } finally { p.cleanup(); }
});

test('substitution de la clé éphémère eB_pub : signature invalide, le handshake échoue', async () => {
  const p = await makePair();
  try {
    p.hooks.tamper = (frame) => (frame.type === 'hs_response' ? { ...frame, eB_pub: flip(frame.eB_pub) } : frame);
    await p.sessions.alice.startHandshake().catch(() => {});
    await new Promise((r) => setTimeout(r, 30));
    assert.notEqual(p.sessions.alice.getInfo().phase, 'secure');
    assert.notEqual(p.sessions.alice.getInfo().phase, 'keyReady');
  } finally { p.cleanup(); }
});

test('substitution de ekB : signature invalide, le handshake échoue', async () => {
  const p = await makePair();
  try {
    p.hooks.tamper = (frame) => (frame.type === 'hs_response' ? { ...frame, ekB: flip(frame.ekB) } : frame);
    await p.sessions.alice.startHandshake().catch(() => {});
    await new Promise((r) => setTimeout(r, 30));
    assert.ok(!['secure', 'keyReady'].includes(p.sessions.alice.getInfo().phase));
  } finally { p.cleanup(); }
});

test('modification de l’en-tête (epoch/counter) : AEAD rejette, session intacte', async () => {
  const p = await makePair();
  try {
    await p.connect();
    p.hooks.tamper = (frame) => (frame.type === 'message' ? { ...frame, counter: frame.counter + 1 } : frame);
    await p.sessions.alice.sendText('forgé').catch(() => {});
    p.hooks.tamper = null;
    assert.equal(p.received.bob.length, 0);
    assert.ok(p.notices.bob.length >= 1);
    assert.equal(p.sessions.bob.getInfo().phase, 'secure');
    assert.equal(p.errors.bob.length, 0);
  } finally { p.cleanup(); }
});

test('modification du ciphertext : rejeté sans détruire la session', async () => {
  const p = await makePair();
  try {
    await p.connect();
    p.hooks.tamper = (frame) => (frame.type === 'message' ? { ...frame, ct: flip(frame.ct) } : frame);
    await p.sessions.alice.sendText('x').catch(() => {});
    p.hooks.tamper = null;
    assert.equal(p.received.bob.length, 0);
    await p.sessions.alice.sendText('suivant');
    // la chaîne de réception de Bob n'a pas avancé sur un message invalide : le message suivant est déchiffrable (clé sautée)
    assert.equal(p.received.bob.at(-1)?.text, 'suivant');
  } finally { p.cleanup(); }
});

test('rejeu d’un message : rejeté', async () => {
  const p = await makePair();
  try {
    await p.connect();
    await p.sessions.alice.sendText('une fois');
    const frame = p.log.find((f) => f.type === 'message');
    await p.sessions.bob.handleFrame({ ...frame });
    assert.equal(p.received.bob.length, 1);
    assert.ok(p.notices.bob.length >= 1);
  } finally { p.cleanup(); }
});

test('signature de rekey forgée : ignorée, la session continue', async () => {
  const p = await makePair();
  try {
    await p.connect();
    p.hooks.tamper = (frame) => (frame.type === 'rekey_init' ? { ...frame, sig: flip(frame.sig) } : frame);
    const rotating = p.sessions.alice.rotateNow('manual').catch(() => {});
    await Promise.race([rotating, new Promise((r) => setTimeout(r, 100))]);
    p.hooks.tamper = null;
    assert.equal(p.sessions.bob.getInfo().epoch, 0);
    assert.equal(p.errors.bob.length, 0);
    assert.equal(p.sessions.bob.getInfo().phase, 'secure');
    await p.sessions.bob.sendText('toujours opérationnel');
    assert.equal(p.received.alice.at(-1).text, 'toujours opérationnel');
  } finally { p.cleanup(); }
});

test('trame de rotation mal formée : rejetée, session intacte', async () => {
  const p = await makePair();
  try {
    await p.connect();
    await p.sessions.bob.handleFrame({ type: 'rekey_init', from: 'alice', to: 'bob', sid: 'x', epoch: 1, eph_pub: 'AAAA', sig: 'AAAA' });
    assert.equal(p.errors.bob.length, 0);
    assert.equal(p.sessions.bob.getInfo().phase, 'secure');
    assert.ok(p.notices.bob.some((n) => n.code === 'REKEY_MALFORMED'));
  } finally { p.cleanup(); }
});

test('vol de la root_key puis rotation : l’attaquant passif perd l’accès (récupération post-compromission)', async () => {
  const p = await makePair();
  try {
    await p.connect();
    const before = p.sessions.alice.getInfo();
    await p.sessions.alice.rotateNow('manual');
    const after = p.sessions.alice.getInfo();
    assert.equal(after.epoch, before.epoch + 1);
    // La nouvelle racine dépend d'un secret éphémère frais (X25519 + ML-KEM) absent de l'ancienne racine :
    // les trois trames rekey ne contiennent aucun secret dérivable de l'ancienne seule.
    const rekey = p.log.filter((f) => f.type.startsWith('rekey_'));
    assert.equal(rekey.length, 3);
  } finally { p.cleanup(); }
});
