import test from 'node:test';
import assert from 'node:assert/strict';
import {
  canFlushOutbox,
  createPendingOutgoingMessage,
  getOutboxStatusLabel,
} from '../src/services/message-outbox.js';

test('un message en attente ne contient que les informations minimales de la file', () => {
  const item = createPendingOutgoingMessage({ id: 'm-1', peer: 'bob', text: '  bonjour  ', at: 10 });
  assert.deepEqual(item, {
    id: 'm-1', peer: 'bob', text: 'bonjour', at: 10, status: 'queued',
    epoch: null, counter: null, submittedAt: null, error: null,
  });
});

test('la file reste en attente sans présence ou sans session prête', () => {
  assert.equal(canFlushOutbox({ peerOnline: false, sessionStatus: 'secure' }), true, 'la boîte REST accepte le destinataire hors ligne');
  assert.equal(canFlushOutbox({ peerOnline: undefined, sessionStatus: 'secure' }), true);
  assert.equal(canFlushOutbox({ peerOnline: true, sessionStatus: 'waitingHandshake' }), false);
  assert.equal(canFlushOutbox({ peerOnline: true, sessionStatus: 'secure' }), true);
  assert.equal(canFlushOutbox({ peerOnline: true, sessionStatus: 'keyReady' }), true);
});

test('les libellés ne prétendent pas confirmer une livraison par le serveur', () => {
  assert.match(getOutboxStatusLabel('queued'), /En attente locale/);
  assert.match(getOutboxStatusLabel('submitted'), /réception en attente/);
  assert.match(getOutboxStatusLabel('error'), /nouvelle tentative prévue/);
});
