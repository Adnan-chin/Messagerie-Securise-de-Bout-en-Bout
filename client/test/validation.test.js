import test from 'node:test';
import assert from 'node:assert/strict';
import { isValidUsername, USERNAME_RULES_MESSAGE } from '../src/services/validation.js';

test('accepts usernames compatible with both the auth and users/key routes', () => {
  for (const name of ['alice', 'bob_2', 'a12', 'user_123456789012345']) {
    assert.equal(isValidUsername(name), true, name);
  }
});

test('rejects names the server key directory cannot look up', () => {
  for (const name of ['', 'ab', 'Alice', 'alice.test', 'alice-bob', 'two words', 'a'.repeat(21), null, 42]) {
    assert.equal(isValidUsername(name), false, String(name));
  }
  assert.match(USERNAME_RULES_MESSAGE, /3 à 20/);
});
