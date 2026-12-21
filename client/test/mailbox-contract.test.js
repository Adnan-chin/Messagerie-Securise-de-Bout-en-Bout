import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import {
  acknowledgeMailboxMessages,
  discoverPendingMailboxSenders,
  fetchMailboxMessages,
  MAILBOX_HEADER_B64,
  storeMailboxMessage,
} from '../src/services/api.js';
import { toB64, uuidToBytes } from '../src/crypto/encoding.js';

const originalFetch = globalThis.fetch;
const sessionId = '6b7f7e3a-2a8f-4c2b-9a3e-3b1b2f4a5c6d';
const sessionBytes = uuidToBytes(sessionId);
const nonce = toB64(new Uint8Array(24).fill(7));
const ciphertext = toB64(new Uint8Array(32).fill(9));
const sid = toB64(sessionBytes);
const token = 'contract-test.jwt';
const baseUrl = 'https://api.example.test';

function response(payload, status = 200) {
  return { ok: status >= 200 && status < 300, status, headers: { get: () => null }, json: async () => payload };
}

afterEach(() => {
  if (originalFetch === undefined) delete globalThis.fetch;
  else globalThis.fetch = originalFetch;
});

test('POST /messages suit le contrat serveur et dépose un ciphertext même si le contact est hors ligne', async () => {
  const calls = [];
  globalThis.fetch = async (url, options) => {
    calls.push({ url: String(url), options, body: JSON.parse(options.body) });
    return response({ id: '9007199254740993', created_at: '2026-10-30T10:00:00.000Z' }, 201);
  };

  const result = await storeMailboxMessage({
    baseUrl, token, to: 'bob',
    frame: { type: 'message', sid, epoch: 2, counter: 4, nonce, ct: ciphertext },
  });

  assert.equal(result.id, '9007199254740993', 'BIGINT ids must remain strings');
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, `${baseUrl}/messages`);
  assert.equal(calls[0].options.method, 'POST');
  assert.equal(calls[0].options.credentials, 'include');
  assert.equal(calls[0].options.headers.Authorization, `Bearer ${token}`);
  assert.deepEqual(calls[0].body, {
    to: 'bob', session_id: sessionId, epoch: 2, counter: 4,
    header: MAILBOX_HEADER_B64, nonce, ciphertext,
  });
});

test('POST /messages reconnaît une réponse idempotente HTTP 200', async () => {
  globalThis.fetch = async () => response({ id: '42', duplicate: true }, 200);
  const result = await storeMailboxMessage({ baseUrl, token, to: 'bob',
    frame: { type: 'message', sid, epoch: 0, counter: 1, nonce, ct: ciphertext } });
  assert.deepEqual(result, { id: '42', duplicate: true, createdAt: null });
});

test('POST /messages refuse une trame qui ne respecte pas nonce/ciphertext/sid', async () => {
  let fetchCalled = false;
  globalThis.fetch = async () => { fetchCalled = true; return response({ id: '1' }, 201); };
  await assert.rejects(storeMailboxMessage({ baseUrl, token, to: 'bob',
    frame: { type: 'message', sid, epoch: 0, counter: 1, nonce: toB64(new Uint8Array(12)), ct: ciphertext } }));
  await assert.rejects(storeMailboxMessage({ baseUrl, token, to: 'bob',
    frame: { type: 'message', sid: toB64(new Uint8Array(5)), epoch: 0, counter: 1, nonce, ct: ciphertext } }));
  assert.equal(fetchCalled, false);
});

test('GET /messages valide la page du serveur et garde les ids BIGINT en chaînes', async () => {
  let calledUrl = '';
  globalThis.fetch = async (url, options) => {
    calledUrl = String(url);
    assert.equal(options.method, 'GET');
    assert.equal(options.credentials, 'include');
    return response({
      messages: [{ id: '9007199254740993', from: 'alice', session_id: sessionId, epoch: 2,
        counter: 4, header: MAILBOX_HEADER_B64, nonce, ciphertext, created_at: '2026-10-30T10:00:00.000Z' }],
      next_after: '9007199254740993', more: false,
    });
  };
  const page = await fetchMailboxMessages({ baseUrl, token, after: '0', limit: 50 });
  assert.equal(calledUrl, `${baseUrl}/messages?after=0&limit=50`);
  assert.equal(page.messages[0].id, '9007199254740993');
  assert.equal(page.messages[0].from, 'alice');
  assert.equal(page.messages[0].ciphertext, ciphertext);
  assert.equal(page.next_after, '9007199254740993');
  assert.equal(page.more, false);
});

test('GET /messages rejette un contrat incompatible avant le module cryptographique', async () => {
  globalThis.fetch = async () => response({ messages: [{ id: 1, from: 'alice', session_id: sessionId,
    epoch: 0, counter: 0, header: 'wrong', nonce, ciphertext }], more: false, next_after: '1' });
  await assert.rejects(fetchMailboxMessages({ baseUrl, token }), /non conforme au contrat client/);
});

test('POST /messages/ack envoie uniquement les identifiants confirmés après traitement local', async () => {
  let called;
  globalThis.fetch = async (url, options) => {
    called = { url: String(url), options, body: JSON.parse(options.body) };
    return response({ deleted: 2 });
  };
  const deleted = await acknowledgeMailboxMessages({ baseUrl, token, ids: ['12', '13'] });
  assert.equal(deleted, 2);
  assert.equal(called.url, `${baseUrl}/messages/ack`);
  assert.equal(called.options.method, 'POST');
  assert.deepEqual(called.body, { ids: ['12', '13'] });
  await assert.rejects(acknowledgeMailboxMessages({ baseUrl, token, ids: ['12', '12'] }));
});


test('la découverte de boîte parcourt les pages et déduplique les expéditeurs après reconnexion', async () => {
  const calls = [];
  globalThis.fetch = async (url) => {
    calls.push(String(url));
    const parsed = new URL(String(url));
    const after = parsed.searchParams.get('after');
    if (after === '0') return response({
      messages: [
        { id: '1', from: 'alice', session_id: sessionId, epoch: 0, counter: 0, header: MAILBOX_HEADER_B64, nonce, ciphertext },
        { id: '2', from: 'bob', session_id: sessionId, epoch: 0, counter: 1, header: MAILBOX_HEADER_B64, nonce, ciphertext },
      ], next_after: '2', more: true,
    });
    if (after === '2') return response({
      messages: [
        { id: '3', from: 'alice', session_id: sessionId, epoch: 0, counter: 2, header: MAILBOX_HEADER_B64, nonce, ciphertext },
        { id: '4', from: 'carol', session_id: sessionId, epoch: 0, counter: 3, header: MAILBOX_HEADER_B64, nonce, ciphertext },
      ], next_after: '4', more: false,
    });
    throw new Error(`unexpected cursor ${after}`);
  };

  const result = await discoverPendingMailboxSenders({ baseUrl, token, limit: 2, maxPages: 3 });
  assert.deepEqual(result, { senders: ['alice', 'bob', 'carol'], scanned: 4, more: false });
  assert.deepEqual(calls, [
    `${baseUrl}/messages?after=0&limit=2`,
    `${baseUrl}/messages?after=2&limit=2`,
  ]);
});

test('la découverte respecte la limite de pages et signale le backlog restant', async () => {
  globalThis.fetch = async (url) => {
    const after = new URL(String(url)).searchParams.get('after');
    const start = Number(after);
    return response({
      messages: [{ id: String(start + 1), from: start === 0 ? 'alice' : 'bob', session_id: sessionId,
        epoch: 0, counter: start, header: MAILBOX_HEADER_B64, nonce, ciphertext }],
      next_after: String(start + 1), more: true,
    });
  };
  const result = await discoverPendingMailboxSenders({ baseUrl, token, limit: 1, maxPages: 2 });
  assert.deepEqual(result, { senders: ['alice', 'bob'], scanned: 2, more: true });
  await assert.rejects(discoverPendingMailboxSenders({ baseUrl, token, maxPages: 21 }), /Nombre de pages/);
});
