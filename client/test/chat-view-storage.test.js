import test from 'node:test';
import assert from 'node:assert/strict';
import { CHAT_VIEW_STORAGE_KEY, clearChatView, readChatViewRecord, resolveChatView, saveChatView } from '../src/services/chat-view-storage.js';

function memoryStorage() {
  const values = new Map();
  return {
    getItem(key) { return values.has(key) ? values.get(key) : null; },
    setItem(key, value) { values.set(key, String(value)); },
    removeItem(key) { values.delete(key); },
    has(key) { return values.has(key); },
    raw(key) { return values.get(key); },
    dump() { return [...values.entries()].flat().join('|'); },
  };
}

test('retrouve le contact après rechargement sans écrire aucun nom', () => {
  const storage = memoryStorage();
  assert.equal(saveChatView({ username: 'alice', peer: 'bob_1', showChat: true }, storage), true);
  assert.doesNotMatch(storage.dump(), /alice|bob_1/);
  const record = readChatViewRecord(storage);
  assert.deepEqual(
    resolveChatView(record, { username: 'alice', candidates: ['carol', 'bob_1'] }, storage),
    { peer: 'bob_1', showChat: true },
  );
});

test('ne rouvre pas la conversation d\'un autre compte ni d\'un contact inconnu', () => {
  const storage = memoryStorage();
  saveChatView({ username: 'alice', peer: 'bob_1', showChat: true }, storage);
  const record = readChatViewRecord(storage);
  assert.equal(resolveChatView(record, { username: 'carol', candidates: ['bob_1'] }, storage), null);
  assert.equal(resolveChatView(record, { username: 'alice', candidates: ['dave'] }, storage), null);
});

test('refuse les pairs invalides et supprime les enregistrements mal formés', () => {
  const storage = memoryStorage();
  assert.equal(saveChatView({ username: 'alice', peer: 'ALICE', showChat: true }, storage), false);
  storage.setItem(CHAT_VIEW_STORAGE_KEY, '{invalid');
  assert.equal(readChatViewRecord(storage), null);
  assert.equal(storage.has(CHAT_VIEW_STORAGE_KEY), false);
});

test('la déconnexion efface la vue mémorisée', () => {
  const storage = memoryStorage();
  saveChatView({ username: 'alice', peer: 'bob_1', showChat: false }, storage);
  clearChatView(storage);
  assert.equal(readChatViewRecord(storage), null);
});
