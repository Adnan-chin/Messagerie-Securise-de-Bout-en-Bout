import test from 'node:test';
import assert from 'node:assert/strict';
import { assessKeyVersion, describeKeyVersion, normalizeKeyVersion } from '../src/services/key-version.js';
import { acceptChangedPin, evaluatePin } from '../src/services/contact-pins.js';
import { depsChanged } from '../src/services/use-on-change.js';
import { MAX_KNOWN_CONTACTS, withKnownContact } from '../src/services/contact-directory.js';
import { isValidUsername } from '../src/services/validation.js';

function memoryStorage() {
  const map = new Map();
  return { getItem: (k) => map.get(k) ?? null, setItem: (k, v) => map.set(k, String(v)) };
}
const pub = (n) => new Uint8Array(32).fill(n);

test('normalizeKeyVersion : seuls les entiers >= 1 sont acceptés', () => {
  assert.equal(normalizeKeyVersion(1), 1);
  assert.equal(normalizeKeyVersion(7), 7);
  for (const bad of [0, -1, 1.5, '2', null, undefined, NaN, Infinity]) assert.equal(normalizeKeyVersion(bad), null);
});

test('assessKeyVersion : tous les états', () => {
  const st = (input) => assessKeyVersion(input).state;
  assert.equal(st({ pinnedVersion: 1, receivedVersion: undefined, keyChanged: false }), 'unavailable');
  assert.equal(st({ pinnedVersion: null, receivedVersion: 1, keyChanged: false }), 'baseline');
  assert.equal(st({ pinnedVersion: 2, receivedVersion: 2, keyChanged: false }), 'same');
  assert.equal(st({ pinnedVersion: 1, receivedVersion: 2, keyChanged: true }), 'recovered');
  assert.equal(st({ pinnedVersion: null, receivedVersion: 3, keyChanged: true }), 'recovered');
  assert.equal(st({ pinnedVersion: 1, receivedVersion: 2, keyChanged: false }), 'recovered_same_key');
  assert.equal(st({ pinnedVersion: 2, receivedVersion: 2, keyChanged: true }), 'unexpected_change');
  assert.equal(st({ pinnedVersion: null, receivedVersion: 1, keyChanged: true }), 'unexpected_change');
  assert.equal(st({ pinnedVersion: 1, receivedVersion: undefined, keyChanged: true }), 'unexpected_change');
  assert.equal(st({ pinnedVersion: 3, receivedVersion: 2, keyChanged: false }), 'rollback');
  assert.equal(assessKeyVersion({ pinnedVersion: 1, receivedVersion: 2, keyChanged: true }).recovered, true);
  assert.equal(assessKeyVersion({ pinnedVersion: 2, receivedVersion: 2, keyChanged: true }).recovered, false);
});

test('describeKeyVersion : message explicite « a récupéré son compte »', () => {
  const text = describeKeyVersion(assessKeyVersion({ pinnedVersion: 1, receivedVersion: 2, keyChanged: true }), 'bob');
  assert.match(text, /bob a récupéré son compte/);
  assert.match(text, /1 → 2/);
  assert.match(describeKeyVersion(assessKeyVersion({ pinnedVersion: 2, receivedVersion: 2, keyChanged: true }), 'bob'), /SANS récupération/);
  assert.equal(describeKeyVersion(assessKeyVersion({ pinnedVersion: 2, receivedVersion: 2, keyChanged: false }), 'bob'), null);
});

test('epinglage : la version est mémorisée, la récupération est signalée sans jamais accepter la clé', () => {
  const storage = memoryStorage();
  const first = evaluatePin({ owner: 'me', peer: 'bob', signPub: pub(1), keyVersion: 1, storage });
  assert.equal(first.status, 'new');
  assert.equal(first.pin.keyVersion, 1);

  const recovered = evaluatePin({ owner: 'me', peer: 'bob', signPub: pub(2), keyVersion: 2, storage });
  assert.equal(recovered.status, 'changed');            // la clé n'est PAS acceptée
  assert.equal(recovered.keyCheck.state, 'recovered');
  assert.equal(evaluatePin({ owner: 'me', peer: 'bob', signPub: pub(2), keyVersion: 2, storage }).status, 'changed');

  acceptChangedPin({ owner: 'me', peer: 'bob', signPub: pub(2), keyVersion: 2, storage });
  const after = evaluatePin({ owner: 'me', peer: 'bob', signPub: pub(2), keyVersion: 2, storage });
  assert.equal(after.status, 'match');
  assert.equal(after.keyCheck.state, 'same');
  assert.equal(after.pin.keyVersion, 2);
});

test('epinglage : ancien serveur (sans key_version) et ancienne épingle restent compatibles', () => {
  const storage = memoryStorage();
  evaluatePin({ owner: 'me', peer: 'bob', signPub: pub(1), storage });
  const again = evaluatePin({ owner: 'me', peer: 'bob', signPub: pub(1), storage });
  assert.equal(again.status, 'match');
  assert.equal(again.keyCheck.state, 'unavailable');
  assert.equal(again.pin.keyVersion, undefined);
  // Le serveur se met à envoyer la version : mesure de base, sans avertissement.
  const upgraded = evaluatePin({ owner: 'me', peer: 'bob', signPub: pub(1), keyVersion: 1, storage });
  assert.equal(upgraded.keyCheck.state, 'baseline');
  assert.equal(upgraded.pin.keyVersion, 1);
});

test('epinglage : retour en arrière de version signalé et non enregistré', () => {
  const storage = memoryStorage();
  evaluatePin({ owner: 'me', peer: 'bob', signPub: pub(1), keyVersion: 3, storage });
  const back = evaluatePin({ owner: 'me', peer: 'bob', signPub: pub(1), keyVersion: 2, storage });
  assert.equal(back.keyCheck.state, 'rollback');
  assert.equal(evaluatePin({ owner: 'me', peer: 'bob', signPub: pub(1), keyVersion: 3, storage }).keyCheck.state, 'same');
});

test('epinglage : version en hausse sans changement de clé, signalée une fois puis mémorisée', () => {
  const storage = memoryStorage();
  evaluatePin({ owner: 'me', peer: 'bob', signPub: pub(1), keyVersion: 1, storage });
  const odd = evaluatePin({ owner: 'me', peer: 'bob', signPub: pub(1), keyVersion: 2, storage });
  assert.equal(odd.status, 'match');
  assert.equal(odd.keyCheck.state, 'recovered_same_key');
  assert.equal(evaluatePin({ owner: 'me', peer: 'bob', signPub: pub(1), keyVersion: 2, storage }).keyCheck.state, 'same');
});

test('useOnChange : depsChanged compare comme React (Object.is)', () => {
  const first = Symbol('unset');
  assert.equal(depsChanged(first, [1]), true);
  assert.equal(depsChanged([1, 'a'], [1, 'a']), false);
  assert.equal(depsChanged([1, 'a'], [1, 'b']), true);
  assert.equal(depsChanged([NaN], [NaN]), false);
  assert.equal(depsChanged([1], [1, 2]), true);
});

test('withKnownContact : version pure d’addKnownContact', () => {
  assert.deepEqual(withKnownContact(['carol'], 'me', 'bob'), ['bob', 'carol']);
  const same = ['bob'];
  assert.equal(withKnownContact(same, 'me', 'bob'), same);
  assert.equal(withKnownContact(same, 'me', 'me'), same);
  assert.equal(withKnownContact(same, 'me', 'Bad Name'), same);
  const full = Array.from({ length: MAX_KNOWN_CONTACTS }, (_, i) => `u${String(i).padStart(4, '0')}`);
  assert.equal(withKnownContact(full, 'me', 'zed'), full);
});

test('validation : sous-ensemble sûr commun ^[a-z0-9_]{3,20}$', () => {
  for (const ok of ['bob', 'a_b', 'user_123', 'a'.repeat(20)]) assert.equal(isValidUsername(ok), true);
  for (const bad of ['', 'ab', 'a'.repeat(21), 'Alice', 'bob.smith', 'bob-smith', 'bob smith', 'bob\n', 'é_é_é']) assert.equal(isValidUsername(bad), false);
});
