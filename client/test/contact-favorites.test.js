import test from 'node:test';
import assert from 'node:assert/strict';
import { loadContactFavorites, toggleContactFavorite } from '../src/services/contact-favorites.js';

function memoryStorage() {
  const map = new Map();
  return {
    getItem: (key) => map.get(key) ?? null,
    setItem: (key, value) => map.set(key, String(value)),
  };
}

test('les favoris sont isolés par compte et dédupliqués', () => {
  const storage = memoryStorage();
  assert.deepEqual(toggleContactFavorite('alice', 'bob', storage), ['bob']);
  assert.deepEqual(toggleContactFavorite('alice', 'carol', storage), ['bob', 'carol']);
  assert.deepEqual(loadContactFavorites('alice', storage), ['bob', 'carol']);
  assert.deepEqual(loadContactFavorites('bob', storage), []);
  assert.deepEqual(toggleContactFavorite('alice', 'bob', storage), ['carol']);
});

test('un stockage local corrompu ne bloque pas l’ouverture des contacts', () => {
  const storage = memoryStorage();
  storage.setItem('secureline.contact-favorites.v1.alice', '{bad json');
  assert.deepEqual(loadContactFavorites('alice', storage), []);
});
