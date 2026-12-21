import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { registerAndLogin, login, logout as logoutApi, getUsers, getPublicBundle, getCurrentUser, refreshAccessToken, ApiError, getMyVisibility, setMyVisibility,
  normalizeEmailInput, normalizeOtpInput, getEmailStatus, confirmEmail, resendEmailCode, startRecovery, recoverAndLogin, setRecoveryEmail } from '../src/services/api.js';
import { saveIdentity, loadIdentity, identityStatus, exportIdentity, importIdentity, protectIdentity, EXPORT_FORMAT } from '../src/crypto/keystore.js';
import { generateIdentity } from '../src/crypto/keygen.js';
import { fromB64, toB64 } from '../src/crypto/encoding.js';
import { verifyChallenge, verifyBundle, signEmailChange } from '../src/crypto/signatures.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { lockAllIdentities } from '../src/crypto/identity-cache.js';

const identityStore = new Map();
const metaStore = new Map();
const originalFetch = globalThis.fetch;
const originalIndexedDB = globalThis.indexedDB;

function clone(value) { return value === undefined ? undefined : structuredClone(value); }

class MemoryDatabase {
  constructor() {
    this.objectStoreNames = { contains: (name) => name === 'identity' || name === 'meta' };
  }
  transaction(storeName) {
    const tx = { error: null, oncomplete: null, onerror: null, onabort: null };
    const data = storeName === 'meta' ? metaStore : identityStore;
    tx.objectStore = () => ({
      get(key) {
        const request = {};
        queueMicrotask(() => { request.result = clone(data.get(key)); tx.oncomplete?.(); });
        return request;
      },
      put(value, key) {
        const request = {};
        queueMicrotask(() => { data.set(key, clone(value)); request.result = key; tx.oncomplete?.(); });
        return request;
      },
      add(value, key) {
        const request = {};
        queueMicrotask(() => {
          if (data.has(key)) {
            request.error = new Error('ConstraintError'); tx.error = request.error; tx.onerror?.();
          } else { data.set(key, clone(value)); request.result = key; tx.oncomplete?.(); }
        });
        return request;
      },
      delete(key) {
        const request = {};
        queueMicrotask(() => { data.delete(key); request.result = undefined; tx.oncomplete?.(); });
        return request;
      },
    });
    return tx;
  }
  close() {}
}

function jsonResponse(payload, status = 200) {
  return { ok: status >= 200 && status < 300, status, json: async () => payload };
}

function setupIndexedDB() {
  globalThis.indexedDB = {
    open() {
      const request = {};
      queueMicrotask(() => {
        request.result = new MemoryDatabase();
        request.onsuccess?.();
      });
      return request;
    },
  };
}

function setAuthFetch({ identity, onRequest, token = 'test.jwt', nonce = new Uint8Array(32).fill(7) } = {}) {
  const calls = [];
  globalThis.fetch = async (url, options = {}) => {
    const body = options.body ? JSON.parse(options.body) : undefined;
    const call = { url: String(url), options, body };
    calls.push(call);
    if (onRequest) {
      const result = await onRequest(call, calls);
      if (result !== undefined) return result;
    }
    if (String(url).endsWith('/auth/challenge')) {
      return jsonResponse({ nonce: toB64(nonce), expires_in: 300, username: body.username });
    }
    if (String(url).endsWith('/auth/verify')) {
      const selected = identity || await loadIdentity(body.username);
      const valid = selected && verifyChallenge(fromB64(body.signature), fromB64(body.nonce), body.username, selected.signPub);
      assert.equal(valid, true, 'server simulation should verify the auth-v1 challenge signature');
      return jsonResponse({ token });
    }
    return jsonResponse({ error: 'not_found' }, 404);
  };
  return calls;
}

beforeEach(() => {
  lockAllIdentities();
  identityStore.clear();
  metaStore.clear();
  setupIndexedDB();
  globalThis.fetch = async () => { throw new Error('test did not configure fetch'); };
});

afterEach(() => {
  if (originalFetch === undefined) delete globalThis.fetch;
  else globalThis.fetch = originalFetch;
  if (originalIndexedDB === undefined) delete globalThis.indexedDB;
  else globalThis.indexedDB = originalIndexedDB;
  identityStore.clear();
  metaStore.clear();
});

test('login uses the server challenge-response contract and keeps the JWT in the result only', async () => {
  const identity = generateIdentity('alice');
  await saveIdentity('alice', identity);
  const calls = setAuthFetch({ identity, token: 'signed.jwt' });

  const result = await login({ baseUrl: '', username: 'alice' });
  assert.equal(result.authenticated, true);
  assert.equal(result.token, 'signed.jwt');
  assert.equal(result.expiresIn, 900);
  assert.equal(result.authType, 'bearer-jwt');
  assert.deepEqual(calls.map((call) => [call.options.method, new URL(call.url, 'http://local').pathname]), [
    ['POST', '/auth/challenge'], ['POST', '/auth/verify'],
  ]);
  assert.deepEqual(calls[0].body, { username: 'alice' });
  assert.equal(calls[1].body.username, 'alice');
  assert.equal(typeof calls[1].body.nonce, 'string');
  assert.equal(typeof calls[1].body.signature, 'string');
  assert.equal(calls[1].options.credentials, 'include');
  assert.equal(calls[1].options.headers['Content-Type'], 'application/json');
});

test('login fails locally without a private identity and does not call the network', async () => {
  let fetchCalled = false;
  globalThis.fetch = async () => { fetchCalled = true; return jsonResponse({}); };
  await assert.rejects(login({ username: 'alice' }), (error) => error instanceof ApiError && error.code === 'IDENTITY_NOT_FOUND');
  assert.equal(fetchCalled, false);
});

test('registration publishes only Base64 public keys and verifies the bundle signature', async () => {
  let registeredPublicIdentity;
  const nonce = new Uint8Array(32).fill(12);
  const calls = setAuthFetch({ nonce, onRequest: async (call) => {
    if (call.url.endsWith('/auth/register')) {
      assert.equal(call.options.method, 'POST');
      assert.equal(call.body.username, 'new_user');
      assert.equal(typeof call.body.sign_pub, 'string');
      assert.equal(typeof call.body.x25519_pub, 'string');
      assert.equal(typeof call.body.kem_pub, 'string');
      assert.equal(typeof call.body.bundle_sig, 'string');
      assert.equal('signPriv' in call.body, false);
      assert.equal(call.body.is_public, true); // AJOUT : profil public par défaut
      registeredPublicIdentity = {
        username: call.body.username,
        signPub: fromB64(call.body.sign_pub),
        xPub: fromB64(call.body.x25519_pub),
        kemPub: fromB64(call.body.kem_pub),
        bundleSig: fromB64(call.body.bundle_sig),
      };
      assert.equal(verifyBundle(registeredPublicIdentity), true);
      return jsonResponse({ username: 'new_user' }, 201);
    }
    if (call.url.endsWith('/auth/challenge')) return jsonResponse({ nonce: toB64(nonce), expires_in: 300 });
    if (call.url.endsWith('/auth/verify')) {
      assert.equal(verifyChallenge(fromB64(call.body.signature), nonce, 'new_user', registeredPublicIdentity.signPub), true);
      return jsonResponse({ token: 'created.jwt' });
    }
    return jsonResponse({}, 404);
  } });
  const result = await registerAndLogin({ username: 'new_user' });
  assert.equal(result.authenticated, true);
  assert.equal(result.token, 'created.jwt');
  assert.deepEqual(calls.map((call) => new URL(call.url, 'http://local').pathname), ['/auth/register', '/auth/challenge', '/auth/verify']);
  const stored = await loadIdentity('new_user');
  assert.ok(stored.signPriv instanceof Uint8Array);
  assert.ok(stored.kemPriv instanceof Uint8Array);
});

test('registration removes its fresh local key after an explicit server rejection', async () => {
  globalThis.fetch = async (url) => String(url).endsWith('/auth/register')
    ? jsonResponse({ error: 'conflict', message: 'username already registered' }, 409)
    : jsonResponse({});
  await assert.rejects(registerAndLogin({ username: 'duplicate_user' }), (error) => error.status === 409 && /already registered/.test(error.message));
  assert.equal(await loadIdentity('duplicate_user'), undefined);
});

test('registration preserves the local key after an ambiguous network failure', async () => {
  globalThis.fetch = async () => { throw new TypeError('socket reset'); };
  await assert.rejects(registerAndLogin({ username: 'pending_user' }), (error) => error instanceof ApiError && error.status === 0);
  const stored = await loadIdentity('pending_user');
  assert.ok(stored.signPriv instanceof Uint8Array);
});

test('rejects usernames incompatible with the server user/key directory before network access', async () => {
  let fetchCalled = false;
  globalThis.fetch = async () => { fetchCalled = true; return jsonResponse({}); };
  await assert.rejects(login({ username: 'Alice.Name' }), (error) => error instanceof ApiError && error.code === 'INVALID_USERNAME');
  await assert.rejects(registerAndLogin({ username: 'alice-name' }), (error) => error instanceof ApiError && error.code === 'INVALID_USERNAME');
  assert.equal(fetchCalled, false);
});

test('rejects malformed Base64 and wrong-size auth nonces before signing', async () => {
  await saveIdentity('alice', generateIdentity('alice'));
  globalThis.fetch = async () => jsonResponse({ nonce: '%%%not-base64%%%' });
  await assert.rejects(login({ username: 'alice' }), /Base64 valide/);

  globalThis.fetch = async () => jsonResponse({ nonce: toB64(new Uint8Array(31)) });
  await assert.rejects(login({ username: 'alice' }), /32 octets/);
});

test('rejects a successful verify response without a token', async () => {
  const identity = generateIdentity('alice');
  await saveIdentity('alice', identity);
  setAuthFetch({ identity, onRequest: async (call) => {
    if (call.url.endsWith('/auth/verify')) return jsonResponse({ expires_in: 900 });
    return undefined;
  } });
  await assert.rejects(login({ username: 'alice' }), /JWT attendu/);
});

test('normalizes HTTP errors from the server and includes status and code', async () => {
  globalThis.fetch = async () => jsonResponse({ error: { code: 'NOT_FOUND', message: 'user not found' } }, 404);
  await assert.rejects(getUsers({ token: 'jwt' }), (error) => error instanceof ApiError && error.status === 404 && error.code === 'NOT_FOUND' && error.message === 'user not found');
});

test('lists contacts with Bearer auth and flags usernames incompatible with the server key route', async () => {
  let request;
  globalThis.fetch = async (url, options) => {
    request = { url, options };
    return jsonResponse([{ username: 'bob_2', online: true }, { username: 'Bob.Name', online: false }]);
  };
  const users = await getUsers({ baseUrl: '', token: 'my.jwt' });
  assert.equal(request.url, '/users');
  assert.equal(request.options.headers.Authorization, 'Bearer my.jwt');
  assert.deepEqual(users, [
    { username: 'bob_2', online: true, compatible: true },
    { username: 'Bob.Name', online: false, compatible: false },
  ]);
});

test('rejects malformed /users data and a missing Bearer token', async () => {
  globalThis.fetch = async () => jsonResponse({ users: [] });
  await assert.rejects(getUsers({ token: 'jwt' }), /tableau de contacts/);
  await assert.rejects(getUsers({ token: '' }), (error) => error.code === 'TOKEN_MISSING');
  globalThis.fetch = async () => jsonResponse([{ username: 'bob', online: 'yes' }]);
  await assert.rejects(getUsers({ token: 'jwt' }), /mal formé/);
});

test('fetches public key bundle using encoded path and Bearer auth', async () => {
  let request;
  const bundle = { username: 'bob_2', sign_pub: 's', x25519_pub: 'x', kem_pub: 'k', bundle_sig: 'b' };
  globalThis.fetch = async (url, options) => { request = { url, options }; return jsonResponse(bundle); };
  assert.deepEqual(await getPublicBundle({ token: 'jwt', username: 'bob_2' }), bundle);
  assert.equal(request.url, '/users/bob_2/keys');
  assert.equal(request.options.headers.Authorization, 'Bearer jwt');
  await assert.rejects(getPublicBundle({ token: '', username: 'bob' }), (error) => error.code === 'TOKEN_MISSING');
});

test('turns network failure and invalid successful JSON into actionable ApiErrors', async () => {
  globalThis.fetch = async () => { throw new Error('offline'); };
  await assert.rejects(getUsers({ token: 'jwt' }), (error) => error instanceof ApiError && error.status === 0 && /API inaccessible/.test(error.message));
  globalThis.fetch = async () => ({ ok: true, status: 200, json: async () => { throw new Error('bad json'); } });
  await assert.rejects(getUsers({ token: 'jwt' }), (error) => error instanceof ApiError && /Réponse JSON invalide/.test(error.message));
});


test('logout revokes the refresh-cookie family without exposing a token to JavaScript', async () => {
  let request;
  globalThis.fetch = async (url, options) => {
    request = { url: String(url), options };
    return { ok: true, status: 204, json: async () => { throw new Error('No Content'); } };
  };
  assert.equal(await logoutApi({ baseUrl: '' }), null);
  assert.equal(request.url, '/auth/logout');
  assert.equal(request.options.method, 'POST');
  assert.equal(request.options.headers.Authorization, undefined);
  assert.equal(request.options.credentials, 'include');
});


test('restores an access token through the HttpOnly refresh-cookie endpoint', async () => {
  let request;
  globalThis.fetch = async (url, options) => {
    request = { url: String(url), options };
    return jsonResponse({ token: 'fresh.access.jwt' });
  };
  const result = await refreshAccessToken({ baseUrl: '' });
  assert.equal(result.authenticated, true);
  assert.equal(result.token, 'fresh.access.jwt');
  assert.equal(result.expiresIn, 900);
  assert.equal(request.url, '/auth/refresh');
  assert.equal(request.options.method, 'POST');
  assert.equal(request.options.credentials, 'include');
  assert.equal(request.options.headers.Authorization, undefined);
});

test('retries a concurrent refresh response (409 refresh_in_progress)', async () => {
  let requests = 0;
  globalThis.fetch = async () => {
    requests += 1;
    return requests === 1
      ? jsonResponse({ error: 'refresh_in_progress', message: 'retry shortly' }, 409)
      : jsonResponse({ token: 'rotated.access.jwt' });
  };
  const result = await refreshAccessToken({ baseUrl: '' });
  assert.equal(result.token, 'rotated.access.jwt');
  assert.equal(requests, 2);
});

test('reads authenticated account identity from /auth/me', async () => {
  let request;
  globalThis.fetch = async (url, options) => {
    request = { url: String(url), options };
    return jsonResponse({ userId: 7, username: 'alice' });
  };
  assert.deepEqual(await getCurrentUser({ token: 'fresh.jwt' }), { userId: 7, username: 'alice' });
  assert.equal(request.url, '/auth/me');
  assert.equal(request.options.headers.Authorization, 'Bearer fresh.jwt');
});

test('stockage local : AES-GCM, version 3 et clé Web Crypto non extractible', async () => {
  const identity = generateIdentity('local_user');
  await saveIdentity('local_user', identity);
  const record = identityStore.get('local_user');
  const localKey = metaStore.get('identity-aes-gcm-key-v1');
  assert.equal(record.version, 3);
  assert.equal(record.cipher, 'AES-GCM');
  assert.ok(record.ct instanceof Uint8Array);
  assert.equal('signPriv' in record, false);
  assert.equal('xPriv' in record, false);
  assert.equal('kemPriv' in record, false);
  assert.equal(await identityStatus('local_user'), 'local');
  assert.equal(localKey.extractable, false);
  assert.deepEqual((await loadIdentity('local_user')).signPriv, identity.signPriv);
});

test('migration des anciens enregistrements en clair et protégés vers le magasin local', async () => {
  const plain = generateIdentity('legacy_plain');
  identityStore.set('legacy_plain', clone(plain));
  assert.equal(await identityStatus('legacy_plain'), 'plain');
  assert.deepEqual((await loadIdentity('legacy_plain')).signPub, plain.signPub);
  assert.equal(identityStore.get('legacy_plain').version, 3);

  const protectedIdentity = generateIdentity('legacy_box');
  const legacyRecord = await protectIdentity(protectedIdentity, 'mot-de-passe-ancien', 'legacy_box', { t: 1, m: 64, p: 1 });
  identityStore.set('legacy_box', clone(legacyRecord));
  await assert.rejects(loadIdentity('legacy_box'), (error) => error.code === 'PASSPHRASE_REQUIRED');
  assert.deepEqual((await loadIdentity('legacy_box', { passphrase: 'mot-de-passe-ancien' })).signPriv, protectedIdentity.signPriv);
  assert.equal(identityStore.get('legacy_box').version, 3);
});

test('export v2/import nouveau navigateur, mot de passe incorrect, corruption et version inconnue', async () => {
  const identity = generateIdentity('backup_user');
  await saveIdentity('backup_user', identity);
  const json = await exportIdentity('backup_user', 'mot-de-passe-export-long');
  const parsed = JSON.parse(json);
  assert.equal(parsed.version, 2);
  assert.equal(parsed.kdf, 'PBKDF2-SHA-256');
  assert.equal(parsed.cipher, 'AES-256-GCM');
  assert.equal(parsed.iterations, 600_000);

  identityStore.delete('backup_user');
  metaStore.clear(); // la machine cible possède une nouvelle clé AES-GCM locale
  const imported = await importIdentity('backup_user', json, 'mot-de-passe-export-long');
  assert.deepEqual(imported.signPriv, identity.signPriv);
  assert.equal(identityStore.get('backup_user').version, 3, 'après import, IndexedDB utilise le chiffrement machine');
  await assert.rejects(importIdentity('backup_user', json, 'mauvais-mot-de-passe'), (error) => error.code === 'BAD_PASSPHRASE');
  await assert.rejects(importIdentity('backup_user', '{pas du json', 'mot-de-passe-export-long'), (error) => error.code === 'CORRUPT_FILE');
  await assert.rejects(importIdentity('backup_user', JSON.stringify({ ...parsed, version: 999 }), 'mot-de-passe-export-long'), (error) => error.code === 'UNKNOWN_VERSION');
});


test('une identité restaurée depuis une sauvegarde peut immédiatement signer le défi Ed25519', async () => {
  const original = generateIdentity('restored_user');
  await saveIdentity('restored_user', original);
  const backup = await exportIdentity('restored_user', 'mot-de-passe-sauvegarde-long');

  // Simule un navigateur neuf : aucune clé locale et une nouvelle clé AES-GCM IndexedDB.
  identityStore.clear();
  metaStore.clear();
  const restored = await importIdentity('restored_user', backup, 'mot-de-passe-sauvegarde-long', { overwrite: false });
  assert.deepEqual(restored.signPub, original.signPub);
  const calls = setAuthFetch({ identity: restored, token: 'restored.jwt' });
  const session = await login({ username: 'restored_user' });
  assert.equal(session.authenticated, true);
  assert.equal(session.token, 'restored.jwt');
  assert.deepEqual(calls.map((call) => new URL(call.url, 'http://local').pathname), ['/auth/challenge', '/auth/verify']);
  assert.equal(verifyChallenge(fromB64(calls[1].body.signature), fromB64(calls[1].body.nonce), 'restored_user', restored.signPub), true);
});

test('import rétrocompatible d’un export v1 non versionné (Argon2id/XChaCha)', async () => {
  const identity = generateIdentity('restore_user');
  const legacy = await protectIdentity(identity, 'ancien-mot-de-passe-long', 'restore_user', { t: 1, m: 64, p: 1 });
  const jsonV1 = JSON.stringify({
    format: EXPORT_FORMAT,
    username: 'restore_user',
    kdf: legacy.kdf,
    t: legacy.t, m: legacy.m, p: legacy.p,
    salt: toB64(legacy.salt), nonce: toB64(legacy.nonce), ct: toB64(legacy.ct),
  });
  // Représente une nouvelle machine : aucune identité et aucune clé de stockage ne sont présentes.
  identityStore.clear();
  metaStore.clear();
  const restored = await importIdentity('restore_user', jsonV1, 'ancien-mot-de-passe-long');
  assert.deepEqual(restored.signPriv, identity.signPriv);
  assert.equal(identityStore.get('restore_user').version, 3);
  assert.equal(metaStore.get('identity-aes-gcm-key-v1').extractable, false);
});


test('le stockage local refuse une identité déplacée vers un autre compte ou altérée', async () => {
  await saveIdentity('owner_user', generateIdentity('owner_user'));
  const record = clone(identityStore.get('owner_user'));
  identityStore.set('other_user', record);
  await assert.rejects(loadIdentity('other_user'), (error) => error.code === 'LOCAL_DECRYPT_FAILED');
  record.ct[0] ^= 1;
  identityStore.set('owner_user', record);
  await assert.rejects(loadIdentity('owner_user'), (error) => error.code === 'LOCAL_DECRYPT_FAILED');
});

// AJOUT : recherche par nom exact (comptes privés) et réglage de visibilité.
test('getUsers sends q for an exact-name search and refuses an invalid q', async () => {
  let request;
  globalThis.fetch = async (url, options) => {
    request = { url, options };
    return jsonResponse([{ username: 'secret_bob', online: false }]);
  };
  const users = await getUsers({ token: 'my.jwt', q: 'secret_bob' });
  assert.equal(request.url, '/users?q=secret_bob');
  assert.deepEqual(users, [{ username: 'secret_bob', online: false, compatible: true }]);
  await assert.rejects(getUsers({ token: 'my.jwt', q: 'Bad Name' }), (error) => error.code === 'INVALID_USERNAME');
});

test('reads and changes the profile visibility', async () => {
  const requests = [];
  globalThis.fetch = async (url, options) => {
    requests.push({ url, method: options.method, body: options.body });
    return jsonResponse({ is_public: options.method === 'PATCH' ? JSON.parse(options.body).is_public : true });
  };
  assert.equal(await getMyVisibility({ token: 'my.jwt' }), true);
  assert.equal(await setMyVisibility({ token: 'my.jwt', isPublic: false }), false);
  assert.deepEqual(requests.map((r) => [r.url, r.method]), [['/users/me/visibility', 'GET'], ['/users/me/visibility', 'PATCH']]);
  assert.equal(requests[1].body, JSON.stringify({ is_public: false }));
  await assert.rejects(setMyVisibility({ token: 'my.jwt', isPublic: 'no' }), /booléen/);
});


// ---------------------------------------------------------------------------
// AJOUT : e-mail de récupération et récupération de compte
// ---------------------------------------------------------------------------
test('normalizes recovery emails and one-time codes like the server', () => {
  assert.equal(normalizeEmailInput(''), '');
  assert.equal(normalizeEmailInput('  Alice@Example.COM '), 'alice@example.com');
  assert.equal(normalizeEmailInput('not-an-email'), null);
  assert.equal(normalizeOtpInput('k7m-4p2'), 'K7M4P2');
  assert.equal(normalizeOtpInput('K7M 4P2'), 'K7M4P2');
  assert.equal(normalizeOtpInput('KOM4P2'), null);   // O exclu
  assert.equal(normalizeOtpInput('ABCD12'), null);   // 4 lettres
});

test('registration sends the optional recovery email and reports that a code was sent', async () => {
  let registerBody;
  setAuthFetch({ onRequest: async (call) => {
    if (call.url.endsWith('/auth/register')) {
      registerBody = call.body;
      return jsonResponse({ username: 'mail_user', is_public: true, email_verification: 'sent' }, 201);
    }
    return undefined;
  } });
  const result = await registerAndLogin({ username: 'mail_user', email: ' Mail.User@Example.com ' });
  assert.equal(registerBody.email, 'mail.user@example.com');
  assert.equal(result.emailVerification, 'sent');
});

test('registration without email does not send the field, and a bad email is refused before any key or request', async () => {
  let registerBody;
  setAuthFetch({ onRequest: async (call) => {
    if (call.url.endsWith('/auth/register')) { registerBody = call.body; return jsonResponse({ username: 'plain_user', email_verification: 'none' }, 201); }
    return undefined;
  } });
  const result = await registerAndLogin({ username: 'plain_user' });
  assert.equal('email' in registerBody, false);
  assert.equal(result.emailVerification, 'none');

  let fetchCalled = false;
  globalThis.fetch = async () => { fetchCalled = true; return jsonResponse({}); };
  await assert.rejects(registerAndLogin({ username: 'bad_mail', email: 'nope' }), (error) => error.code === 'INVALID_EMAIL');
  assert.equal(fetchCalled, false);
  assert.equal(await identityStatus('bad_mail'), 'none');
});

test('reads the masked email status and confirms / resends the code with Bearer auth', async () => {
  const calls = [];
  globalThis.fetch = async (url, options = {}) => {
    const body = options.body ? JSON.parse(options.body) : undefined;
    calls.push({ url: String(url), options, body });
    if (String(url).endsWith('/auth/email')) return jsonResponse({ has_email: true, email_verified: false, email_masked: 'a***e@example.com' });
    if (String(url).endsWith('/auth/email/confirm')) return body.code === 'K7M4P2' ? jsonResponse({ email_verified: true }) : jsonResponse({ error: 'invalid_code', message: 'code invalid, used or expired' }, 401);
    if (String(url).endsWith('/auth/email/resend')) return jsonResponse({ error: 'cooldown', message: 'wait before resending' }, 429);
    return jsonResponse({}, 404);
  };
  assert.deepEqual(await getEmailStatus({ token: 't' }), { hasEmail: true, emailVerified: false, emailMasked: 'a***e@example.com' });
  assert.equal(await confirmEmail({ token: 't', code: 'k7m-4p2' }), true);
  assert.equal(calls[1].options.headers.Authorization, 'Bearer t');
  await assert.rejects(confirmEmail({ token: 't', code: 'ABC123' }), (error) => error.code === 'invalid_code' && /invalide/.test(error.message));
  await assert.rejects(confirmEmail({ token: 't', code: '12' }), (error) => error.code === 'INVALID_CODE_FORMAT');
  await assert.rejects(resendEmailCode({ token: 't' }), (error) => error.code === 'cooldown');
});

test('recovery start sends username + email; recovery replaces the local identity only after the server accepts', async () => {
  const oldIdentity = generateIdentity('lost_user');
  await saveIdentity('lost_user', oldIdentity);
  const oldSignPub = toB64(oldIdentity.signPub);

  let startBody;
  let recoveredPublic;
  const nonce = new Uint8Array(32).fill(3);
  globalThis.fetch = async (url, options = {}) => {
    const body = options.body ? JSON.parse(options.body) : undefined;
    const path = new URL(String(url), 'http://local').pathname;
    if (path === '/auth/recovery/start') { startBody = body; return jsonResponse({ message: 'ok', expires_in: 600 }, 202); }
    if (path === '/auth/recovery/complete') {
      if (body.code !== 'K7M4P2') return jsonResponse({ error: 'invalid_code', message: 'code invalid, used or expired' }, 401);
      recoveredPublic = { username: body.username, signPub: fromB64(body.sign_pub), xPub: fromB64(body.x25519_pub), kemPub: fromB64(body.kem_pub), bundleSig: fromB64(body.bundle_sig) };
      assert.equal(verifyBundle(recoveredPublic), true);
      assert.equal('signPriv' in body, false);
      return jsonResponse({ username: body.username, recovered: true });
    }
    if (path === '/auth/challenge') return jsonResponse({ nonce: toB64(nonce), expires_in: 60 });
    if (path === '/auth/verify') {
      assert.equal(verifyChallenge(fromB64(body.signature), nonce, 'lost_user', recoveredPublic.signPub), true);
      return jsonResponse({ token: 'recovered.jwt' });
    }
    return jsonResponse({}, 404);
  };

  assert.deepEqual(await startRecovery({ username: 'lost_user', email: 'Lost@Example.com' }), { expiresIn: 600 });
  assert.deepEqual(startBody, { username: 'lost_user', email: 'lost@example.com' });
  await assert.rejects(startRecovery({ username: 'lost_user', email: '' }), (error) => error.code === 'INVALID_EMAIL');

  // Wrong code: the existing local identity must be untouched.
  await assert.rejects(recoverAndLogin({ username: 'lost_user', code: 'ABC-123' }), (error) => error.code === 'invalid_code');
  assert.equal(toB64((await loadIdentity('lost_user')).signPub), oldSignPub);

  // Right code: new keys stored locally, login done with them.
  const result = await recoverAndLogin({ username: 'lost_user', code: 'k7m-4p2' });
  assert.equal(result.token, 'recovered.jwt');
  const stored = await loadIdentity('lost_user');
  assert.notEqual(toB64(stored.signPub), oldSignPub);
  assert.equal(toB64(stored.signPub), toB64(recoveredPublic.signPub));
});

// ---------------------------------------------------------------------------
// E-mail de récupération défini / modifié / supprimé APRÈS connexion (PUT /auth/email).
// ---------------------------------------------------------------------------
function emailChangeBytes(nonce, username, email) {
  return new Uint8Array([
    ...new TextEncoder().encode('email-v1'), ...nonce, ...new TextEncoder().encode(username),
    0, ...new TextEncoder().encode(email),
  ]);
}

test('signEmailChange signs email-v1 || nonce || username || 0x00 || email (and only that)', () => {
  const identity = generateIdentity('alice');
  const nonce = new Uint8Array(32).fill(5);
  const sig = signEmailChange(nonce, 'alice', 'a@example.com', identity.signPriv);
  assert.equal(ed25519.verify(sig, emailChangeBytes(nonce, 'alice', 'a@example.com'), identity.signPub), true);
  // Liée à l'adresse, au nom, au nonce et au domaine « email-v1 » (≠ signature de connexion).
  assert.equal(ed25519.verify(sig, emailChangeBytes(nonce, 'alice', 'b@example.com'), identity.signPub), false);
  assert.equal(ed25519.verify(sig, emailChangeBytes(nonce, 'bob', 'a@example.com'), identity.signPub), false);
  assert.equal(ed25519.verify(sig, emailChangeBytes(new Uint8Array(32).fill(6), 'alice', 'a@example.com'), identity.signPub), false);
  assert.equal(verifyChallenge(sig, nonce, 'alice', identity.signPub), false);
  // Suppression : adresse vide, valide aussi.
  const removal = signEmailChange(nonce, 'alice', '', identity.signPriv);
  assert.equal(ed25519.verify(removal, emailChangeBytes(nonce, 'alice', ''), identity.signPub), true);
  assert.throws(() => signEmailChange(nonce, 'alice', null, identity.signPriv), TypeError);
  assert.throws(() => signEmailChange(new Uint8Array(31), 'alice', 'a@example.com', identity.signPriv));
});

test('setRecoveryEmail: fresh challenge, signature over the NORMALISED address, JWT sent, key never sent', async () => {
  const identity = generateIdentity('alice');
  await saveIdentity('alice', identity);
  const nonce = new Uint8Array(32).fill(9);
  const calls = [];
  globalThis.fetch = async (url, options = {}) => {
    const body = options.body ? JSON.parse(options.body) : undefined;
    const path = new URL(String(url), 'http://local').pathname;
    calls.push({ path, method: options.method, body, headers: options.headers });
    if (path === '/auth/challenge') return jsonResponse({ nonce: toB64(nonce), expires_in: 60, username: 'alice' });
    if (path === '/auth/email') {
      const expected = body.email === null ? '' : body.email;
      assert.equal(ed25519.verify(fromB64(body.signature), emailChangeBytes(nonce, 'alice', expected), identity.signPub), true,
        'server simulation should verify the email-v1 proof');
      return jsonResponse({ has_email: body.email !== null, email_verified: false, email_masked: body.email === null ? null : 'a***e@example.com', email_verification: body.email === null ? 'none' : 'sent' });
    }
    return jsonResponse({}, 404);
  };

  const set = await setRecoveryEmail({ token: 'jwt', username: 'alice', email: '  Alice@Example.COM ' });
  assert.deepEqual(set, { hasEmail: true, emailVerified: false, emailMasked: 'a***e@example.com', emailVerification: 'sent' });
  assert.deepEqual(calls.map((c) => [c.method, c.path]), [['POST', '/auth/challenge'], ['PUT', '/auth/email']]);
  assert.equal(calls[1].headers.Authorization, 'Bearer jwt');
  assert.equal(calls[1].body.email, 'alice@example.com');
  assert.deepEqual(Object.keys(calls[1].body).sort(), ['email', 'nonce', 'signature']);   // aucune clé privée

  for (const empty of ['', null, undefined]) {
    const removed = await setRecoveryEmail({ token: 'jwt', username: 'alice', email: empty });
    assert.deepEqual(removed, { hasEmail: false, emailVerified: false, emailMasked: '', emailVerification: 'none' });
    assert.equal(calls.at(-1).body.email, null);
  }
});

test('setRecoveryEmail refuses locally: bad address, missing token, no local identity (no network call)', async () => {
  let fetched = 0;
  globalThis.fetch = async () => { fetched += 1; return jsonResponse({}); };
  await saveIdentity('alice', generateIdentity('alice'));
  await assert.rejects(setRecoveryEmail({ token: 'jwt', username: 'alice', email: 'not-an-email' }), (e) => e.code === 'INVALID_EMAIL');
  await assert.rejects(setRecoveryEmail({ token: '', username: 'alice', email: 'a@example.com' }), (e) => e.code === 'TOKEN_MISSING');
  await assert.rejects(setRecoveryEmail({ token: 'jwt', username: 'Bad Name', email: 'a@example.com' }), (e) => e.code === 'INVALID_USERNAME');
  await assert.rejects(setRecoveryEmail({ token: 'jwt', username: 'ghost', email: 'a@example.com' }), (e) => e.code === 'IDENTITY_NOT_FOUND');
  assert.equal(fetched, 0);
});

test('setRecoveryEmail reports server refusals and a mail outage in French, with the right codes', async () => {
  await saveIdentity('alice', generateIdentity('alice'));
  const respond = (status, payload) => {
    globalThis.fetch = async (url) => (String(url).endsWith('/auth/challenge')
      ? jsonResponse({ nonce: toB64(new Uint8Array(32)), expires_in: 60 })
      : jsonResponse(payload, status));
  };
  respond(401, { error: 'invalid_challenge', message: 'challenge unknown, used or expired: request a new one' });
  await assert.rejects(setRecoveryEmail({ token: 'jwt', username: 'alice', email: 'a@example.com' }), (e) => e.status === 401 && e.code === 'invalid_challenge');
  respond(503, { error: 'mail_unavailable', message: 'the email could not be sent, try again later' });
  await assert.rejects(setRecoveryEmail({ token: 'jwt', username: 'alice', email: 'a@example.com' }), (e) => e.code === 'mail_unavailable' && /courriel/.test(e.message));
});

test('resendEmailCode maps a mail outage (503) to an explicit message', async () => {
  globalThis.fetch = async () => jsonResponse({ error: 'mail_unavailable', message: 'x' }, 503);
  await assert.rejects(resendEmailCode({ token: 't' }), (e) => e.code === 'mail_unavailable' && /courriel/.test(e.message));
});

test('registerAndLogin passes through the real e-mail outcome: sent | pending | failed | none', async () => {
  for (const [serverValue, expected] of [['sent', 'sent'], ['pending', 'pending'], ['failed', 'failed'], ['none', 'none'], ['???', 'none']]) {
    identityStore.clear(); metaStore.clear(); lockAllIdentities();
    setAuthFetch({
      onRequest: (call) => (call.url.endsWith('/auth/register')
        ? jsonResponse({ username: 'alice', is_public: true, email_verification: serverValue }, 201)
        : undefined),
      identity: undefined,
    });
    const result = await registerAndLogin({ baseUrl: '', username: 'alice', email: 'a@example.com' });
    assert.equal(result.emailVerification, expected, serverValue);
  }
});

test('normalizeEmailInput mirrors the server rule', () => {
  assert.equal(normalizeEmailInput(' Alice.B+x@Example.COM '), 'alice.b+x@example.com');
  assert.equal(normalizeEmailInput(''), '');
  for (const bad of ['a@b', 'a@b.c', 'a..b@c.com', '.a@c.com', 'a@-b.com', 'a b@c.com', 'a@b.com,c@d.com', '"a"@b.com', 'a@b..com', `${'a'.repeat(65)}@example.com`]) {
    assert.equal(normalizeEmailInput(bad), null, bad);
  }
});
