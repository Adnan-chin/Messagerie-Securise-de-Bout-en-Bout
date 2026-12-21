// AJOUT : contacts ajoutés par recherche exacte (comptes privés).
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  addKnownContact, loadKnownContacts, mergeContacts, removeKnownContact,
} from '../src/services/contact-directory.js';

function memoryStorage() {
  const data = new Map();
  return {
    getItem: (key) => (data.has(key) ? data.get(key) : null),
    setItem: (key, value) => data.set(key, String(value)),
  };
}

test('stores names per account, sorted, without duplicates or invalid names', () => {
  const storage = memoryStorage();
  addKnownContact('alice', 'zoe', storage);
  addKnownContact('alice', 'bob', storage);
  addKnownContact('alice', 'bob', storage);          // duplicate
  addKnownContact('alice', 'Bad.Name', storage);     // invalid
  addKnownContact('alice', 'alice', storage);        // yourself
  assert.deepEqual(loadKnownContacts('alice', storage), ['bob', 'zoe']);
  assert.deepEqual(loadKnownContacts('carol', storage), []);   // other account
  assert.deepEqual(removeKnownContact('alice', 'bob', storage), ['zoe']);
});

test('merge keeps server contacts and adds saved private ones offline', () => {
  const server = [{ username: 'pub1', online: true, compatible: true }];
  const merged = mergeContacts(server, ['priv1', 'pub1'], 'alice');
  assert.deepEqual(merged, [
    { username: 'priv1', online: false, compatible: true, saved: true },
    { username: 'pub1', online: true, compatible: true, saved: true },
  ]);
});

test('merge never lists the current user', () => {
  const merged = mergeContacts([{ username: 'alice', online: true, compatible: true }], ['alice'], 'alice');
  assert.deepEqual(merged, []);
});
