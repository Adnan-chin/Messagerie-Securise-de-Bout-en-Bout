import test from 'node:test';
import assert from 'node:assert/strict';
import { fromB64, fromWire, toB64, toWire, uuidToBytes } from '../src/crypto/encoding.js';

const UUID_V4 = '123e4567-e89b-42d3-a456-426614174000';

test('handshake sid uses the server contract: standard padded Base64 of 16 UUID-v4 bytes', () => {
  const sid = uuidToBytes(UUID_V4);
  const frame = toWire('hs_hello', 'bob', {
    sid,
    eA_pub: new Uint8Array(32).fill(7),
    sigA: new Uint8Array(64).fill(9),
  });

  assert.equal(frame.type, 'hs_hello');
  assert.equal(frame.to, 'bob');
  assert.equal(frame.sid, toB64(sid));
  assert.equal(frame.sid.length, 24);
  assert.ok(frame.sid.endsWith('=='));
  assert.doesNotMatch(frame.sid, /-/);
  assert.deepEqual(fromB64(frame.sid), sid);
  assert.equal(Object.hasOwn(frame, 'from'), false, 'from doit être ajouté par le serveur authentifié');
});

test('round-trips all binary handshake fields without converting sid to a dashed UUID', () => {
  const original = {
    sid: uuidToBytes(UUID_V4),
    eB_pub: new Uint8Array(32).fill(1),
    ekB: new Uint8Array(1184).fill(2),
    sigB: new Uint8Array(64).fill(3),
  };
  const wire = toWire('hs_response', 'alice', original);
  const decoded = fromWire(wire, ['sid', 'eB_pub', 'ekB', 'sigB']);

  for (const key of Object.keys(original)) assert.deepEqual(decoded[key], original[key], key);
  assert.equal(typeof wire.ekB, 'string');
  assert.ok(wire.ekB.length > 1500);
});

test('rejects non-standard Base64 values that the WebSocket gateway refuses', () => {
  for (const value of ['', 'abc', 'ab_c', 'ab-c', 'YQ', 'Y Q==', '%%%=', 'YQ===']) {
    assert.throws(() => fromB64(value), /Base64/i, `value=${value}`);
  }
});

test('rejects malformed or non-v4 session identifiers on the wire', () => {
  assert.throws(() => toWire('hs_hello', 'bob', {
    sid: new Uint8Array(16),
    eA_pub: new Uint8Array(32),
    sigA: new Uint8Array(64),
  }), /UUID v4/i);

  assert.throws(() => fromWire({ type: 'hs_hello', sid: toB64(new Uint8Array(16)), eA_pub: toB64(new Uint8Array(32)), sigA: toB64(new Uint8Array(64)) }, ['sid', 'eA_pub', 'sigA']), /UUID v4/i);
});

test('validates unsigned 32-bit fields and does not base64-decode them', () => {
  const sid = uuidToBytes(UUID_V4);
  const frame = toWire('message', 'bob', {
    sid,
    epoch: 0xffffffff,
    counter: 0,
    nonce: new Uint8Array(24).fill(4),
    ct: new Uint8Array(16).fill(5),
  });
  assert.equal(frame.epoch, 0xffffffff);
  assert.equal(frame.counter, 0);
  assert.equal(fromWire(frame, ['sid', 'epoch', 'counter']).epoch, 0xffffffff);
  assert.throws(() => toWire('message', 'bob', {
    sid, epoch: -1, counter: 0, nonce: new Uint8Array(24), ct: new Uint8Array(16),
  }), /entier non signé/);
  assert.throws(() => fromWire({
    type: 'message', sid: toB64(sid), epoch: 1.2, counter: 0,
    nonce: toB64(new Uint8Array(24)), ct: toB64(new Uint8Array(16)),
  }, ['epoch']), /entier non signé/);
});

test('enforces the exact server frame schema and each binary field size before sending', () => {
  const sid = uuidToBytes(UUID_V4);
  assert.throws(() => toWire('hs_hello', 'bob', {
    sid, eA_pub: new Uint8Array(31), sigA: new Uint8Array(64),
  }), /eA_pub.*32/);
  assert.throws(() => toWire('hs_hello', 'bob', {
    sid, eA_pub: new Uint8Array(32), sigA: new Uint8Array(64), from: 'alice',
  }), /Champs invalides/);
  assert.throws(() => toWire('hs_hello', 'bob', { sid, eA_pub: new Uint8Array(32) }), /manquants/);
  assert.throws(() => toWire('unknown', 'bob', {}), /Type de trame inconnu/);
});


test('encodes and decodes the fourth handshake confirmation flight', () => {
  const original = {
    sid: uuidToBytes(UUID_V4),
    proof: new Uint8Array(32).fill(0xa5),
  };
  const wire = toWire('hs_confirm', 'alice', original);
  assert.equal(wire.type, 'hs_confirm');
  assert.equal(wire.proof, toB64(original.proof));
  const decoded = fromWire(wire, ['sid', 'proof']);
  assert.deepEqual(decoded.sid, original.sid);
  assert.deepEqual(decoded.proof, original.proof);
  assert.throws(() => toWire('hs_confirm', 'alice', {
    sid: original.sid, proof: new Uint8Array(31),
  }), /proof.*32/);
});
