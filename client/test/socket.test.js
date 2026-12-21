import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { connect, getDefaultWebSocketUrl } from '../src/services/socket.js';

const originalWebSocket = globalThis.WebSocket;
const originalWindow = globalThis.window;

class FakeWebSocket {
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSING = 2;
  static CLOSED = 3;
  static instances = [];

  constructor(url) {
    this.url = url;
    this.readyState = FakeWebSocket.CONNECTING;
    this.sent = [];
    this.listeners = new Map();
    this.closeArgs = null;
    FakeWebSocket.instances.push(this);
  }

  addEventListener(type, listener) {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type).add(listener);
  }

  removeEventListener(type, listener) { this.listeners.get(type)?.delete(listener); }

  dispatch(type, event = {}) {
    this[`on${type}`]?.(event);
    for (const listener of [...(this.listeners.get(type) || [])]) listener(event);
  }

  open() {
    this.readyState = FakeWebSocket.OPEN;
    this.dispatch('open', { type: 'open' });
  }

  send(data) {
    if (this.readyState !== FakeWebSocket.OPEN) throw new Error('not open');
    this.sent.push(data);
  }

  receive(data) { this.dispatch('message', { data }); }
  error() { this.dispatch('error', { type: 'error' }); }

  close(code = 1000, reason = '') {
    this.closeArgs = [code, reason];
    this.readyState = FakeWebSocket.CLOSED;
    this.dispatch('close', { code, reason, wasClean: code === 1000 });
  }
}

beforeEach(() => {
  FakeWebSocket.instances = [];
  globalThis.WebSocket = FakeWebSocket;
  delete globalThis.window;
});

afterEach(() => {
  if (originalWebSocket === undefined) delete globalThis.WebSocket;
  else globalThis.WebSocket = originalWebSocket;
  if (originalWindow === undefined) delete globalThis.window;
  else globalThis.window = originalWindow;
});

test('default URL targets same-origin /ws and falls back to the server port outside a browser', () => {
  assert.equal(getDefaultWebSocketUrl(), 'ws://localhost:4040/ws');
  globalThis.window = { location: { protocol: 'https:', host: 'chat.example.test' } };
  assert.equal(getDefaultWebSocketUrl(), 'wss://chat.example.test/ws');
  globalThis.window.location.protocol = 'http:';
  assert.equal(getDefaultWebSocketUrl(), 'ws://chat.example.test/ws');
});

test('requires a non-empty JWT and a frame callback before opening a socket', () => {
  assert.throws(() => connect('', () => {}), /JWT de session manquant/);
  assert.throws(() => connect('jwt', null), /onFrame/);
  assert.equal(FakeWebSocket.instances.length, 0);
});

test('sends the authentication object as the very first frame when the socket opens', () => {
  const received = [];
  let opened = false;
  const client = connect('example.jwt', (frame) => received.push(frame), 'ws://example.test/ws', { onOpen: () => { opened = true; } });
  const ws = client.ws;
  assert.equal(ws.url, 'ws://example.test/ws');
  assert.deepEqual(ws.sent, []);
  ws.open();
  assert.deepEqual(JSON.parse(ws.sent[0]), { type: 'auth', token: 'example.jwt' });
  assert.equal(ws.sent.length, 1);
  assert.equal(opened, true);
  assert.deepEqual(received, []);
});

test('adds non-secret channel and tab metadata to the first auth frame for per-tab handshake routing', () => {
  const client = connect('example.jwt', () => {}, 'ws://example.test/ws', {}, { channel: 'chat', peer: 'bob', tabId: 'a'.repeat(32) });
  client.ws.open();
  assert.deepEqual(JSON.parse(client.ws.sent[0]), {
    channel: 'chat', peer: 'bob', tabId: 'a'.repeat(32), type: 'auth', token: 'example.jwt',
  });
  client.close();
});

test('parses valid presence frames', () => {
  const frames = [];
  const client = connect('jwt', (frame) => frames.push(frame));
  client.ws.open();
  client.ws.receive(JSON.stringify({ type: 'presence', user: 'bob', online: true }));
  assert.deepEqual(frames, [{ type: 'presence', user: 'bob', online: true }]);
});

test('reports malformed JSON, binary data and missing type as protocol errors', () => {
  const frames = [];
  const client = connect('jwt', (frame) => frames.push(frame));
  client.ws.open();
  client.ws.receive('{broken');
  client.ws.receive(new Uint8Array([1, 2, 3]));
  client.ws.receive(JSON.stringify({ user: 'bob', online: true }));
  assert.deepEqual(frames.map((frame) => frame.code), ['INVALID_FRAME', 'INVALID_FRAME', 'INVALID_FRAME']);
});

test('send only accepts serializable objects with a non-empty type and an open socket', () => {
  const client = connect('jwt', () => {});
  assert.throws(() => client.send({ type: 'message' }), /WebSocket non ouvert/);
  client.ws.open();
  assert.throws(() => client.send(null), /objet JSON/);
  assert.throws(() => client.send({}), /champ type/);
  const frame = { type: 'message', to: 'bob', ct: 'base64' };
  client.send(frame);
  assert.deepEqual(JSON.parse(client.ws.sent[1]), frame);
});

test('intentional close does not emit an unexpected-close error', () => {
  const frames = [];
  const client = connect('jwt', (frame) => frames.push(frame));
  client.ws.open();
  client.close();
  assert.deepEqual(client.ws.closeArgs, [1000, 'client disconnect']);
  assert.deepEqual(frames, []);
});

test('unexpected unauthorized close is observable by lifecycle callbacks and consumers', () => {
  const frames = [];
  let closed;
  const client = connect('jwt', (frame) => frames.push(frame), undefined, { onClose: (event) => { closed = event; } });
  client.ws.open();
  client.ws.close(4401, 'token expired');
  assert.equal(closed.code, 4401);
  assert.equal(frames[0].code, 'WS_CLOSED_4401');
  assert.match(frames[0].message, /token expired/);
});

test('socket transport error is converted to a safe client-side error frame', () => {
  const frames = [];
  const client = connect('jwt', (frame) => frames.push(frame));
  client.ws.open();
  client.ws.error();
  assert.equal(frames[0].type, 'error');
  assert.equal(frames[0].code, 'WS_ERROR');
});

test('a throwing frame handler does not propagate outside the transport', () => {
  const frames = [];
  const client = connect('jwt', (frame) => {
    frames.push(frame);
    if (frame.type === 'presence') throw new Error('consumer bug');
  });
  client.ws.open();
  assert.doesNotThrow(() => client.ws.receive(JSON.stringify({ type: 'presence', user: 'alice', online: false })));
  assert.equal(frames[1].code, 'FRAME_HANDLER_ERROR');
});
