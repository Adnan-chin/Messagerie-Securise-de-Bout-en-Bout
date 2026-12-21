// test/unit/frames.test.js
// Unit tests of ws/frames.js: size/format checks of relayed frames
// (contract §6, rule 2: wrong size is refused before any processing).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { validateRelayFrame, FrameError, RELAY_TYPES } from '../../ws/frames.js';

const b64 = (n) => crypto.randomBytes(n).toString('base64');

// 16 random bytes with the UUID v4 version and variant bits set.
function sidB64() {
  const b = crypto.randomBytes(16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  return b.toString('base64');
}

const validHello = () => ({ type: 'hs_hello', to: 'bob', sid: sidB64(), eA_pub: b64(32), sigA: b64(64) });

function expectCode(fn, code) {
  assert.throws(fn, (e) => e instanceof FrameError && e.code === code);
}

test('every frame type of the contract is known', () => {
  for (const t of ['hs_hello', 'hs_response', 'hs_finish', 'hs_confirm', 'message',
    'rekey_init', 'rekey_response', 'rekey_finish', 'ack']) {
    assert.ok(RELAY_TYPES.has(t), t);
  }
});

test('a valid hs_hello passes and keeps only contract fields', () => {
  const f = { ...validHello(), extra: 'x' };
  const clean = validateRelayFrame(f);
  assert.deepEqual(Object.keys(clean).sort(), ['eA_pub', 'sid', 'sigA', 'to', 'type']);
});

test('a forged `from` is dropped (the gateway sets it from the socket)', () => {
  const clean = validateRelayFrame({ ...validHello(), from: 'mallory' });
  assert.equal(clean.from, undefined);
});

test('wrong key sizes -> INVALID_SIZE', () => {
  expectCode(() => validateRelayFrame({ ...validHello(), eA_pub: b64(31) }), 'INVALID_SIZE');
  expectCode(() => validateRelayFrame({ ...validHello(), sigA: b64(65) }), 'INVALID_SIZE');
  expectCode(() => validateRelayFrame({
    type: 'hs_response', to: 'bob', sid: sidB64(), eB_pub: b64(32), ekB: b64(1183), sigB: b64(64),
  }), 'INVALID_SIZE');
  expectCode(() => validateRelayFrame({
    type: 'hs_finish', to: 'bob', sid: sidB64(), ct: b64(1087), sigA2: b64(64),
  }), 'INVALID_SIZE');
});

test('hs_confirm requires a 32-byte root-key confirmation proof', () => {
  const valid = { type: 'hs_confirm', to: 'bob', sid: sidB64(), proof: b64(32) };
  assert.deepEqual(validateRelayFrame(valid), valid);
  expectCode(() => validateRelayFrame({ ...valid, proof: b64(31) }), 'INVALID_SIZE');
});

test('message: 24-byte nonce, ciphertext at least the 16-byte tag', () => {
  const ok = { type: 'message', to: 'bob', sid: sidB64(), epoch: 0, counter: 0, nonce: b64(24), ct: b64(16) };
  assert.doesNotThrow(() => validateRelayFrame(ok));
  expectCode(() => validateRelayFrame({ ...ok, nonce: b64(12) }), 'INVALID_SIZE');
  expectCode(() => validateRelayFrame({ ...ok, ct: b64(15) }), 'INVALID_SIZE');
  expectCode(() => validateRelayFrame({ ...ok, counter: -1 }), 'BAD_REQUEST');
  expectCode(() => validateRelayFrame({ ...ok, epoch: 2 ** 32 }), 'BAD_REQUEST');
});

test('sid must be a UUID v4, not just 16 bytes', () => {
  const b = Buffer.alloc(16);                   // version nibble 0
  expectCode(() => validateRelayFrame({ ...validHello(), sid: b.toString('base64') }), 'BAD_REQUEST');
});

test('missing field, bad username, non-base64 -> BAD_REQUEST', () => {
  const { sigA, ...noSig } = validHello();
  void sigA;
  expectCode(() => validateRelayFrame(noSig), 'BAD_REQUEST');
  expectCode(() => validateRelayFrame({ ...validHello(), to: 'Bob' }), 'BAD_REQUEST');
  expectCode(() => validateRelayFrame({ ...validHello(), eA_pub: 'not base64!' }), 'BAD_REQUEST');
});
