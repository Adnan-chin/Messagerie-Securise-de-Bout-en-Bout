import test from 'node:test';
import assert from 'node:assert/strict';
import { AUTH_SESSION_STORAGE_KEY, clearAuthSession, purgeLegacySessionNames } from '../src/services/auth-storage.js';
import { saveChatView, CHAT_VIEW_STORAGE_KEY } from '../src/services/chat-view-storage.js';
import { markPreviousSecureSession } from '../src/services/session-resume.js';

function memoryStorage() {
  const values = new Map();
  return {
    get length() { return values.size; },
    key(i) { return [...values.keys()][i] ?? null; },
    getItem(key) { return values.has(key) ? values.get(key) : null; },
    setItem(key, value) { values.set(key, String(value)); },
    removeItem(key) { values.delete(key); },
    has(key) { return values.has(key); },
    dump() { return [...values.entries()].flat().join('|'); },
  };
}

test('purge supprime l\'ancien indice de compte, la vue v1 et les marqueurs v1', () => {
  const storage = memoryStorage();
  storage.setItem(AUTH_SESSION_STORAGE_KEY, JSON.stringify({ username: 'alice' }));
  storage.setItem('secureline.chat-view.v1', JSON.stringify({ username: 'alice', peer: 'bob', showChat: true }));
  storage.setItem('messagerie-e2e:session-resume:v1:alice:bob', '1');
  storage.setItem('autre-cle', 'garde');
  assert.equal(purgeLegacySessionNames(storage), 3);
  assert.equal(storage.has('autre-cle'), true);
  assert.equal(storage.length, 1);
});

test('les nouveaux marqueurs ne contiennent aucun nom et ne sont pas purgés', () => {
  const storage = memoryStorage();
  saveChatView({ username: 'alice_1', peer: 'bob_1', showChat: true }, storage);
  markPreviousSecureSession({ owner: 'alice_1', peer: 'bob_1', storage });
  assert.equal(purgeLegacySessionNames(storage), 0);
  assert.equal(storage.has(CHAT_VIEW_STORAGE_KEY), true);
  assert.doesNotMatch(storage.dump(), /alice|bob/);
});

test('clearAuthSession et la purge tolèrent un stockage bloqué', () => {
  const blocked = {
    get length() { throw new Error('blocked'); },
    key() { throw new Error('blocked'); },
    getItem() { throw new Error('blocked'); },
    setItem() { throw new Error('blocked'); },
    removeItem() { throw new Error('blocked'); },
  };
  assert.doesNotThrow(() => clearAuthSession(blocked));
  assert.equal(purgeLegacySessionNames(blocked), 0);
});
