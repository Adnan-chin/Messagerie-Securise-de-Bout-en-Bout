import test from 'node:test';
import assert from 'node:assert/strict';
import { connectResilient } from '../src/services/resilient-socket.js';

test('renews an expired WebSocket JWT before reconnecting', async () => {
  let token = 'expired.jwt';
  const connections = [];
  const timers = [];
  const client = connectResilient({
    getToken: () => token,
    onFrame() {},
    callbacks: { onAuthExpired: async () => { token = 'renewed.jwt'; } },
    connectFn: (usedToken, _onFrame, _url, callbacks) => {
      const connection = {
        usedToken,
        callbacks,
        ws: { readyState: 1 },
        close() {},
        send() {},
      };
      connections.push(connection);
      return connection;
    },
    setTimer(fn, delay) {
      const timer = { fn, delay, cancelled: false };
      timers.push(timer);
      return timer;
    },
    clearTimer(timer) { timer.cancelled = true; },
  });

  assert.equal(connections.length, 1);
  assert.equal(connections[0].usedToken, 'expired.jwt');

  connections[0].callbacks.onClose({ code: 4401, wasClean: true, reason: 'token expired' });
  // Allow the async token refresh callback to settle.
  await new Promise((resolve) => setTimeout(resolve, 0));

  const reconnect = timers.find((timer) => !timer.cancelled && timer.delay === 0);
  assert.ok(reconnect, 'a zero-delay reconnect should be scheduled after renewal');
  reconnect.fn();
  assert.equal(connections.length, 2);
  assert.equal(connections[1].usedToken, 'renewed.jwt');
  client.close();
});

test('does not retry an unauthorized socket when no new JWT is available', async () => {
  const connections = [];
  const timers = [];
  const client = connectResilient({
    getToken: () => 'same.jwt',
    onFrame() {},
    connectFn: (usedToken, _onFrame, _url, callbacks) => {
      const connection = { usedToken, callbacks, ws: { readyState: 1 }, close() {}, send() {} };
      connections.push(connection);
      return connection;
    },
    setTimer(fn, delay) { const timer = { fn, delay }; timers.push(timer); return timer; },
    clearTimer() {},
  });
  connections[0].callbacks.onClose({ code: 4401, wasClean: true });
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(timers.length, 0);
  assert.equal(connections.length, 1);
  client.close();
});

test('suspend la boucle de reconnexion hors ligne et reprend au retour du réseau', () => {
  let online = true;
  const listeners = new Map();
  const eventTarget = {
    addEventListener(type, callback) {
      const set = listeners.get(type) ?? new Set();
      set.add(callback);
      listeners.set(type, set);
    },
    removeEventListener(type, callback) { listeners.get(type)?.delete(callback); },
    dispatch(type) { for (const callback of listeners.get(type) ?? []) callback(); },
  };
  const connections = [];
  const timers = [];
  const events = [];
  const client = connectResilient({
    getToken: () => 'valid.jwt',
    onFrame() {},
    eventTarget,
    isOnline: () => online,
    callbacks: { onOffline: () => events.push('offline'), onNetworkOnline: () => events.push('online') },
    connectFn: (usedToken, _onFrame, _url, callbacks) => {
      const connection = { usedToken, callbacks, ws: { readyState: 1 }, close() {}, send() {} };
      connections.push(connection);
      return connection;
    },
    setTimer(fn, delay) { const timer = { fn, delay, cancelled: false }; timers.push(timer); return timer; },
    clearTimer(timer) { timer.cancelled = true; },
  });

  assert.equal(connections.length, 1);
  online = false;
  eventTarget.dispatch('offline');
  connections[0].callbacks.onClose({ code: 1006, wasClean: false });
  assert.equal(timers.length, 0, 'aucun timer ne doit tourner hors ligne');
  assert.ok(events.includes('offline'));

  online = true;
  eventTarget.dispatch('online');
  const reconnect = timers.find((timer) => !timer.cancelled && timer.delay === 0);
  assert.ok(reconnect, 'le retour du réseau programme une reconnexion immédiate');
  reconnect.fn();
  assert.equal(connections.length, 2);
  assert.deepEqual(events.slice(-1), ['online']);

  client.close();
  assert.equal(listeners.get('online')?.size ?? 0, 0, 'le listener online est nettoyé à la fermeture');
  assert.equal(listeners.get('offline')?.size ?? 0, 0, 'le listener offline est nettoyé à la fermeture');
});
