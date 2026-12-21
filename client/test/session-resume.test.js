import test from 'node:test';
import assert from 'node:assert/strict';
import {
  clearPreviousSecureSession,
  hasPreviousSecureSession,
  markPreviousSecureSession,
} from '../src/services/session-resume.js';

function storageMock() {
  const values = new Map();
  return {
    getItem: (key) => values.has(key) ? values.get(key) : null,
    setItem: (key, value) => values.set(key, String(value)),
    removeItem: (key) => values.delete(key),
  };
}

test('le marqueur autorise la reprise automatique dans le même onglet', () => {
  const storage = storageMock();
  assert.equal(hasPreviousSecureSession({ owner: 'alice', peer: 'bob', storage }), false);
  assert.equal(markPreviousSecureSession({ owner: 'alice', peer: 'bob', storage }), true);
  assert.equal(hasPreviousSecureSession({ owner: 'alice', peer: 'bob', storage }), true);
});

test('le marqueur est isolé par paire d’utilisateurs', () => {
  const storage = storageMock();
  markPreviousSecureSession({ owner: 'alice', peer: 'bob', storage });
  assert.equal(hasPreviousSecureSession({ owner: 'alice', peer: 'carol', storage }), false);
  assert.equal(hasPreviousSecureSession({ owner: 'bob', peer: 'alice', storage }), false);
});

test('une déconnexion explicite efface le marqueur', () => {
  const storage = storageMock();
  markPreviousSecureSession({ owner: 'alice', peer: 'bob', storage });
  assert.equal(clearPreviousSecureSession({ owner: 'alice', peer: 'bob', storage }), true);
  assert.equal(hasPreviousSecureSession({ owner: 'alice', peer: 'bob', storage }), false);
});

test('le module tolère un stockage indisponible', () => {
  const blocked = {
    getItem() { throw new Error('blocked'); },
    setItem() { throw new Error('blocked'); },
    removeItem() { throw new Error('blocked'); },
  };
  assert.equal(hasPreviousSecureSession({ owner: 'alice', peer: 'bob', storage: blocked }), false);
  assert.equal(markPreviousSecureSession({ owner: 'alice', peer: 'bob', storage: blocked }), false);
  assert.equal(clearPreviousSecureSession({ owner: 'alice', peer: 'bob', storage: blocked }), false);
});

test('un handshake simultané garde son arbitrage déterministe', async () => {
  const { getIncomingHandshakeAction } = await import('../src/services/session-resume.js');
  assert.equal(getIncomingHandshakeAction({ localPhase: 'handshaking', previousSession: true }), 'simultaneous');
});

test('une ancienne session rend la reprise automatique, mais pas la première demande', async () => {
  const { getIncomingHandshakeAction } = await import('../src/services/session-resume.js');
  assert.equal(getIncomingHandshakeAction({ localPhase: 'waitingHandshake', previousSession: true }), 'accept');
  assert.equal(getIncomingHandshakeAction({ localPhase: 'waitingHandshake', previousSession: false }), 'manual');
  assert.equal(getIncomingHandshakeAction({ localPhase: 'secure', previousSession: false }), 'restart');
});

test('la clé du marqueur ne contient aucun nom d’utilisateur', () => {
  const values = new Map();
  const storage = { getItem: (k) => values.get(k) ?? null, setItem: (k, v) => values.set(k, String(v)), removeItem: (k) => values.delete(k) };
  markPreviousSecureSession({ owner: 'alice', peer: 'bob', storage });
  assert.doesNotMatch([...values.keys()].join('|'), /alice|bob/);
});
