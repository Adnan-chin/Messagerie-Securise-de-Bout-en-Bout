// test/unit/validation.test.js
// Unit tests of lib/validation.js: the rules every route and the gateway share.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  isValidUsername, isUint31, decodeB64, INT32_MAX, normalizeEmail, maskEmail,
} from '../../lib/validation.js';

test('username: one rule, lowercase only (audit §4.3)', () => {
  for (const ok of ['alice', 'bob_2', 'abc', 'a'.repeat(20)]) {
    assert.equal(isValidUsername(ok), true, ok);
  }
  // Uppercase, dot and dash were accepted by the old auth.js only:
  // such accounts could never be found by /users or the gateway.
  for (const bad of ['Alice', 'a.b', 'a-b', 'ab', 'a'.repeat(21), '', ' alice', 'alice\n', null, 42]) {
    assert.equal(isValidUsername(bad), false, String(bad));
  }
});

test('uint31: fits a Postgres INT, never negative', () => {
  assert.equal(isUint31(0), true);
  assert.equal(isUint31(INT32_MAX), true);
  assert.equal(isUint31(INT32_MAX + 1), false);
  assert.equal(isUint31(-1), false);
  assert.equal(isUint31(1.5), false);
  assert.equal(isUint31('1'), false);
});

test('decodeB64: exact length', () => {
  const b = decodeB64(Buffer.alloc(32, 7).toString('base64'), 'k', { exact: 32 });
  assert.equal(b.length, 32);
  assert.throws(() => decodeB64(Buffer.alloc(31).toString('base64'), 'k', { exact: 32 }), /32 bytes/);
});

test('decodeB64: range', () => {
  assert.equal(decodeB64(Buffer.alloc(16).toString('base64'), 'ct', { min: 16, max: 64 }).length, 16);
  assert.throws(() => decodeB64(Buffer.alloc(15).toString('base64'), 'ct', { min: 16, max: 64 }));
  assert.throws(() => decodeB64(Buffer.alloc(65).toString('base64'), 'ct', { min: 16, max: 64 }));
});

test('decodeB64: refuses what Buffer.from would silently accept', () => {
  // Buffer.from('AAAA!!!!', 'base64') returns 3 bytes without complaining.
  for (const bad of ['AAAA!!!!', 'AA', 'AAA', 'AA-_', ' AAAA', 'AAAA\n', '']) {
    assert.throws(() => decodeB64(bad, 'x'), /base64/, JSON.stringify(bad));
  }
  assert.throws(() => decodeB64(undefined, 'x'));
  assert.throws(() => decodeB64(123, 'x'));
});

test('decodeB64: the error message only names the field (safe to return)', () => {
  try {
    decodeB64('???', 'sign_pub', { exact: 32 });
    assert.fail('should throw');
  } catch (e) {
    assert.match(e.message, /^sign_pub /);
    assert.doesNotMatch(e.message, /\?\?\?/);  // the input is not echoed
  }
});

test('email: normalised to lowercase, strict enough to never break a mail header', () => {
  assert.equal(normalizeEmail('  Alice.B+tag@Example.COM '), 'alice.b+tag@example.com');
  assert.equal(normalizeEmail('a@sub.example.org'), 'a@sub.example.org');
  assert.equal(normalizeEmail('é@müller.de'), 'é@müller.de');
  const bad = [
    '', 'a', 'a@b', 'a@b.c', '@b.com', 'a@.com', 'a@b..com', 'a..b@c.com', '.a@c.com', 'a.@c.com',
    'a@-b.com', 'a@b-.com', 'a b@c.com', 'a@b.com,c@d.com', 'a@b.com;c@d.com', '"a"@b.com',
    'a@b.com\r\nBcc: x@y.z', '<a@b.com>', 'a@b@c.com', null, undefined, 42, {},
    `${'a'.repeat(65)}@example.com`, `a@${'b'.repeat(250)}.com`,
  ];
  for (const e of bad) assert.equal(normalizeEmail(e), null, JSON.stringify(e));
});

test('email: mask keeps the domain and two characters of the local part', () => {
  assert.equal(maskEmail('alice@example.com'), 'a***e@example.com');
  assert.equal(maskEmail('ab@example.com'), 'a***@example.com');
  assert.equal(maskEmail('a@example.com'), 'a***@example.com');
});
