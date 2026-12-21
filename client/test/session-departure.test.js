import test from 'node:test';
import assert from 'node:assert/strict';
import { canSendSessionDeparture, sendSessionDeparture } from '../src/services/session-departure.js';

test('le départ chiffré est envoyé une fois seulement quand session et transport sont actifs', async () => {
  let sent = 0;
  const session = {
    getState: () => ({ phase: 'secure' }),
    sendControl: async (kind) => { assert.equal(kind, 'bye'); sent += 1; },
  };
  assert.equal(canSendSessionDeparture(session, { isOpen: true }), true);
  assert.equal(await sendSessionDeparture(session, { isOpen: true }), true);
  assert.equal(sent, 1);
  assert.equal(await sendSessionDeparture(session, { isOpen: false }), false);
  assert.equal(await sendSessionDeparture({ getState: () => ({ phase: 'handshaking' }) }, { isOpen: true }), false);
  assert.equal(sent, 1);
});

test('une erreur du canal est absorbée : le nettoyage local peut continuer', async () => {
  const session = { getState: () => ({ phase: 'secure' }), sendControl: async () => { throw new Error('socket closed'); } };
  assert.equal(await sendSessionDeparture(session, { isOpen: true }), false);
});
