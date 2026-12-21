import test from 'node:test';
import assert from 'node:assert/strict';
import { applyPresenceFrame } from '../src/services/presence.js';

test('marks an existing contact online without mutating the previous array', () => {
  const contacts = [{ username: 'bob', online: false, compatible: true }];
  const next = applyPresenceFrame(contacts, { type: 'presence', user: 'bob', online: true }, 'alice');
  assert.deepEqual(next, [{ username: 'bob', online: true, compatible: true }]);
  assert.deepEqual(contacts, [{ username: 'bob', online: false, compatible: true }]);
  assert.notEqual(next, contacts);
});

test('adds a newly observed user and sorts contacts deterministically', () => {
  const contacts = [{ username: 'zoe', online: false, compatible: true }];
  const next = applyPresenceFrame(contacts, { type: 'presence', user: 'amy', online: true }, 'me');
  assert.deepEqual(next.map((contact) => contact.username), ['amy', 'zoe']);
  assert.deepEqual(next[0], { username: 'amy', online: true, compatible: true });
});

test('marks an existing contact offline when its last socket closes', () => {
  const contacts = [{ username: 'bob', online: true, compatible: true }];
  assert.deepEqual(
    applyPresenceFrame(contacts, { type: 'presence', user: 'bob', online: false }, 'alice'),
    [{ username: 'bob', online: false, compatible: true }],
  );
});

test('ignores own-user, malformed, and non-presence frames', () => {
  const contacts = [{ username: 'bob', online: false, compatible: true }];
  assert.equal(applyPresenceFrame(contacts, { type: 'presence', user: 'alice', online: true }, 'alice'), contacts);
  assert.equal(applyPresenceFrame(contacts, { type: 'presence', user: 'bob', online: 'yes' }, 'alice'), contacts);
  assert.equal(applyPresenceFrame(contacts, { type: 'message', user: 'bob', online: true }, 'alice'), contacts);
  assert.equal(applyPresenceFrame(contacts, null, 'alice'), contacts);
});

test('keeps incompatible legacy usernames visible but marks them unusable for key lookup', () => {
  const next = applyPresenceFrame([], { type: 'presence', user: 'Bob.Name', online: true }, 'alice');
  assert.deepEqual(next, [{ username: 'Bob.Name', online: true, compatible: false }]);
});

// AJOUT : compte passé en privé ({hidden:true}) -> retiré de la liste.
test('removes a contact that became private (hidden presence frame)', () => {
  const contacts = [
    { username: 'bob', online: true, compatible: true },
    { username: 'zoe', online: false, compatible: true },
  ];
  const next = applyPresenceFrame(contacts, { type: 'presence', user: 'bob', online: false, hidden: true }, 'alice');
  assert.deepEqual(next.map((contact) => contact.username), ['zoe']);
  assert.equal(contacts.length, 2); // previous array untouched
});

test('a hidden frame about an unknown user changes nothing', () => {
  const contacts = [{ username: 'zoe', online: false, compatible: true }];
  assert.equal(applyPresenceFrame(contacts, { type: 'presence', user: 'bob', online: false, hidden: true }, 'alice'), contacts);
});
