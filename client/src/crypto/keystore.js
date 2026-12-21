// Magasin local des identités : IndexedDB + clé AES-GCM Web Crypto non extractible.
// Le mot de passe n'est jamais utilisé pour chiffrer l'identité locale courante.
// Les formats Argon2id/XChaCha20-Poly1305 historiques restent lisibles pour la migration
// et pour les anciens exports JSON ; les nouvelles sauvegardes utilisent PBKDF2 + AES-GCM.
import { argon2idAsync } from '@noble/hashes/argon2.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { fromB64, toB64 } from './encoding.js';
import { SIZES } from './keygen.js';
import { verifyBundle } from './signatures.js';

const DB_NAME = 'secure-messenger';
const DB_VERSION = 2;
const STORE = 'identity';
const META_STORE = 'meta';
const STORAGE_KEY_ID = 'identity-aes-gcm-key-v1';
export const EXPORT_FORMAT = 'secureline-identity';
export const EXPORT_VERSION = 2;
export const EXPORT_PBKDF2_ITERATIONS = 600_000;

// Compatibilité des anciens formats. Ces paramètres ne servent plus au stockage local.
export const KDF_DEFAULTS = Object.freeze({ t: 2, m: 19_456, p: 1 });
const KDF_LIMITS = Object.freeze({ t: 10, m: 262_144, p: 4 });
export const MIN_PASSPHRASE_LENGTH = 10;
const FIELDS = [
  ['signPriv', SIZES.ED_PRIV], ['signPub', SIZES.ED_PUB],
  ['xPriv', SIZES.X_PRIV], ['xPub', SIZES.X_PUB],
  ['kemPriv', SIZES.KEM_PRIV], ['kemPub', SIZES.KEM_PUB],
  ['bundleSig', SIZES.ED_SIG],
];
const PRIVATE_FIELDS = ['signPriv', 'xPriv', 'kemPriv'];

/** Effacement best-effort des champs secrets d'un objet temporaire. */
function wipePrivateFields(identity) {
  for (const field of PRIVATE_FIELDS) identity?.[field]?.fill?.(0);
}

export class KeystoreError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'KeystoreError';
    this.code = code;
  }
}

function webCrypto() {
  if (!globalThis.crypto?.subtle || !globalThis.crypto?.getRandomValues) {
    throw new KeystoreError('WEBCRYPTO_UNAVAILABLE', 'Web Crypto indisponible : utilisez un navigateur moderne dans un contexte sécurisé (HTTPS ou localhost).');
  }
  return globalThis.crypto;
}

function openDb() {
  if (typeof indexedDB === 'undefined') {
    return Promise.reject(new KeystoreError('INDEXEDDB_UNAVAILABLE', 'IndexedDB est indisponible dans cet environnement.'));
  }
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE);
      if (!db.objectStoreNames.contains(META_STORE)) db.createObjectStore(META_STORE);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error('Ouverture IndexedDB impossible.'));
    req.onblocked = () => reject(new KeystoreError('DB_BLOCKED', 'La migration IndexedDB est bloquée par un autre onglet. Fermez les autres onglets Secureline puis réessayez.'));
  });
}

function run(storeName, mode, fn) {
  return openDb().then((db) => new Promise((resolve, reject) => {
    let req;
    let settled = false;
    const finish = (error) => {
      if (settled) return;
      settled = true;
      db.close();
      if (error) reject(error);
      else resolve(req?.result);
    };
    let tx;
    try {
      tx = db.transaction(storeName, mode);
      req = fn(tx.objectStore(storeName));
    } catch (error) {
      db.close();
      reject(error);
      return;
    }
    tx.oncomplete = () => finish();
    tx.onerror = () => finish(tx.error || req?.error || new Error('Échec de transaction IndexedDB.'));
    tx.onabort = () => finish(tx.error || new Error('Transaction IndexedDB annulée.'));
  }));
}

const isPlain = (record) => record && record.signPriv instanceof Uint8Array;
const isLegacyProtected = (record) => record && record.v === 2 && record.ct instanceof Uint8Array;
const isLocalEncrypted = (record) => record && record.version === 3 && record.cipher === 'AES-GCM';

function checkPassphrase(passphrase) {
  if (typeof passphrase !== 'string' || passphrase.length < MIN_PASSPHRASE_LENGTH) {
    throw new KeystoreError('WEAK_PASSPHRASE', `La phrase de sauvegarde doit contenir au moins ${MIN_PASSPHRASE_LENGTH} caractères.`);
  }
}

function checkKdfParams({ t, m, p }) {
  for (const [name, value] of Object.entries({ t, m, p })) {
    if (!Number.isInteger(value) || value < 1 || value > KDF_LIMITS[name]) {
      throw new KeystoreError('BAD_RECORD', `Paramètre Argon2id « ${name} » hors limites.`);
    }
  }
}

const legacyAadFor = (username, { t, m, p }, salt) =>
  concatBytes(utf8ToBytes(`secure-messenger/v1/keystore|${username}|argon2id|${t}|${m}|${p}|`), salt);

function serialize(identity) {
  return concatBytes(...FIELDS.map(([name, length]) => {
    const value = identity[name];
    if (!(value instanceof Uint8Array) || value.length !== length) {
      throw new KeystoreError('BAD_IDENTITY', `Identité incomplète : champ ${name}.`);
    }
    return value;
  }));
}

function deserialize(bytes) {
  const total = FIELDS.reduce((sum, [, length]) => sum + length, 0);
  if (bytes.length !== total) throw new KeystoreError('BAD_RECORD', 'Contenu de l’identité de taille inattendue.');
  const identity = {};
  let offset = 0;
  for (const [name, length] of FIELDS) {
    identity[name] = bytes.slice(offset, offset + length);
    offset += length;
  }
  return identity;
}

async function deriveLegacyKey(passphrase, salt, params) {
  const passphraseBytes = utf8ToBytes(passphrase.normalize('NFKC'));
  try { return await argon2idAsync(passphraseBytes, salt, { ...params, dkLen: 32 }); }
  finally { passphraseBytes.fill(0); }
}

function validateStorageKey(key) {
  if (!key || key.type !== 'secret' || key.extractable !== false
    || key.algorithm?.name !== 'AES-GCM'
    || !key.usages?.includes('encrypt') || !key.usages?.includes('decrypt')) {
    throw new KeystoreError('BAD_STORAGE_KEY', 'Clé de stockage locale invalide ou extractible.');
  }
  return key;
}

/** Ouvre ou crée la CryptoKey locale. Sa propriété extractable vaut false. */
async function getStorageKey() {
  const existing = await run(META_STORE, 'readonly', (store) => store.get(STORAGE_KEY_ID));
  if (existing) return validateStorageKey(existing);

  const key = await webCrypto().subtle.generateKey(
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
  );
  try {
    // add(), plutôt que put(), empêche deux onglets de remplacer une clé utilisée.
    await run(META_STORE, 'readwrite', (store) => store.add(key, STORAGE_KEY_ID));
    return validateStorageKey(key);
  } catch (error) {
    const winner = await run(META_STORE, 'readonly', (store) => store.get(STORAGE_KEY_ID)).catch(() => null);
    if (winner) return validateStorageKey(winner);
    throw error;
  }
}


// Ratchet snapshots and prepared outgoing ciphertexts are encrypted at rest with
// the same non-extractable browser key as the local identity. They never contain
// plaintext messages or exportable private keys.
const SESSION_STATE_PREFIX = 'secureline/session-state/v1/';
const OUTGOING_ENVELOPE_PREFIX = 'secureline/outgoing-envelope/v1/';
const PENDING_MESSAGE_PREFIX = 'secureline/pending-message/v1/';
const sessionWriteQueues = new Map();
const metaEncoder = new TextEncoder();

function sessionRecordKey(owner, peer) {
  return `${SESSION_STATE_PREFIX}${encodeURIComponent(owner)}/${encodeURIComponent(peer)}`;
}
function sessionRecordAad(owner, peer) {
  return metaEncoder.encode(`${SESSION_STATE_PREFIX}${owner}|${peer}`);
}
function envelopeRecordKey(owner, peer, id) {
  return `${OUTGOING_ENVELOPE_PREFIX}${encodeURIComponent(owner)}/${encodeURIComponent(peer)}/${encodeURIComponent(id)}`;
}
function envelopeRecordAad(owner, peer, id) {
  return metaEncoder.encode(`${OUTGOING_ENVELOPE_PREFIX}${owner}|${peer}|${id}`);
}
function pendingRecordKey(owner, peer, id) {
  return `${PENDING_MESSAGE_PREFIX}${encodeURIComponent(owner)}/${encodeURIComponent(peer)}/${encodeURIComponent(id)}`;
}
function pendingRecordAad(owner, peer, id) {
  return metaEncoder.encode(`${PENDING_MESSAGE_PREFIX}${owner}|${peer}|${id}`);
}

async function encryptMetaRecord(key, aad, value) {
  const crypto = webCrypto();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const clear = metaEncoder.encode(JSON.stringify(value));
  try {
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, key, clear);
    return { v: 1, cipher: 'AES-GCM', iv, ct: new Uint8Array(ct), updatedAt: Date.now() };
  } finally { clear.fill(0); }
}

async function decryptMetaRecord(key, aad, record) {
  if (!record || record.v !== 1 || record.cipher !== 'AES-GCM'
    || !(record.iv instanceof Uint8Array) || record.iv.length !== 12
    || !(record.ct instanceof Uint8Array) || record.ct.length < 16) {
    throw new KeystoreError('BAD_RECORD', 'État local chiffré invalide ou incomplet.');
  }
  const buffer = await webCrypto().subtle.decrypt(
    { name: 'AES-GCM', iv: record.iv, additionalData: aad, tagLength: 128 }, key, record.ct,
  );
  const clear = new Uint8Array(buffer);
  try { return JSON.parse(new TextDecoder().decode(clear)); }
  finally { clear.fill(0); }
}

/** Enregistre le snapshot cryptographique chiffré au repos. Les écritures sont sérialisées par conversation. */
export function saveSessionState(owner, peer, state) {
  if (typeof owner !== 'string' || !owner || typeof peer !== 'string' || !peer || !state || state.v !== 1) {
    return Promise.reject(new KeystoreError('BAD_SESSION_STATE', 'Paramètres de session locale invalides.'));
  }
  const recordId = sessionRecordKey(owner, peer);
  const previous = sessionWriteQueues.get(recordId) ?? Promise.resolve();
  const write = previous.catch(() => {}).then(async () => {
    const key = await getStorageKey();
    const record = await encryptMetaRecord(key, sessionRecordAad(owner, peer), state);
    await run(META_STORE, 'readwrite', (store) => store.put(record, recordId));
    return true;
  });
  sessionWriteQueues.set(recordId, write);
  return write.finally(() => {
    if (sessionWriteQueues.get(recordId) === write) sessionWriteQueues.delete(recordId);
  });
}

/** Restaure un snapshot seulement après vérification de son tag AES-GCM et de son AAD owner/peer. */
export async function loadSessionState(owner, peer) {
  if (typeof owner !== 'string' || !owner || typeof peer !== 'string' || !peer) return null;
  const keyName = sessionRecordKey(owner, peer);
  const record = await run(META_STORE, 'readonly', (store) => store.get(keyName));
  if (!record) return null;
  try {
    const key = await getStorageKey();
    const state = await decryptMetaRecord(key, sessionRecordAad(owner, peer), record);
    return state?.v === 1 ? state : null;
  } catch {
    await run(META_STORE, 'readwrite', (store) => store.delete(keyName)).catch(() => {});
    return null;
  }
}

export async function clearSessionState(owner, peer) {
  if (typeof owner !== 'string' || !owner || typeof peer !== 'string' || !peer) return false;
  await run(META_STORE, 'readwrite', (store) => store.delete(sessionRecordKey(owner, peer)));
  return true;
}

/** Stocke une trame message déjà chiffrée pour que POST /messages puisse être retenté à l'identique. */
export async function saveOutgoingEnvelope(owner, peer, envelope) {
  if (typeof owner !== 'string' || !owner || typeof peer !== 'string' || !peer
    || typeof envelope?.id !== 'string' || !envelope.id || envelope?.frame?.type !== 'message') {
    throw new KeystoreError('BAD_OUTBOX_RECORD', 'Enveloppe sortante invalide.');
  }
  const keyName = envelopeRecordKey(owner, peer, envelope.id);
  const key = await getStorageKey();
  const record = await encryptMetaRecord(key, envelopeRecordAad(owner, peer, envelope.id), envelope);
  await run(META_STORE, 'readwrite', (store) => store.put(record, keyName));
  return true;
}

export async function loadOutgoingEnvelopes(owner, peer) {
  if (typeof owner !== 'string' || !owner || typeof peer !== 'string' || !peer) return [];
  const prefix = `${OUTGOING_ENVELOPE_PREFIX}${encodeURIComponent(owner)}/${encodeURIComponent(peer)}/`;
  const records = await new Promise((resolve, reject) => {
    openDb().then((db) => {
      const tx = db.transaction(META_STORE, 'readonly');
      const found = [];
      const request = tx.objectStore(META_STORE).openCursor();
      request.onsuccess = () => {
        const cursor = request.result;
        if (!cursor) return;
        if (typeof cursor.key === 'string' && cursor.key.startsWith(prefix)) found.push({ key: cursor.key, record: cursor.value });
        cursor.continue();
      };
      tx.oncomplete = () => { db.close(); resolve(found); };
      tx.onerror = () => { db.close(); reject(tx.error || new Error('Lecture de la file chiffrée impossible.')); };
      tx.onabort = () => { db.close(); reject(tx.error || new Error('Lecture de la file chiffrée annulée.')); };
    }).catch(reject);
  });
  const key = await getStorageKey();
  const output = [];
  for (const item of records) {
    const id = decodeURIComponent(item.key.slice(prefix.length));
    try {
      const envelope = await decryptMetaRecord(key, envelopeRecordAad(owner, peer, id), item.record);
      if (envelope?.id === id && envelope?.frame?.type === 'message') output.push(envelope);
    } catch {
      await run(META_STORE, 'readwrite', (store) => store.delete(item.key)).catch(() => {});
    }
  }
  return output.sort((a, b) => (a.createdAt ?? 0) - (b.createdAt ?? 0));
}

export async function deleteOutgoingEnvelope(owner, peer, id) {
  if (typeof owner !== 'string' || !owner || typeof peer !== 'string' || !peer || typeof id !== 'string' || !id) return false;
  await run(META_STORE, 'readwrite', (store) => store.delete(envelopeRecordKey(owner, peer, id)));
  return true;
}

export async function clearOutgoingEnvelopes(owner, peer) {
  if (typeof owner !== 'string' || !owner || typeof peer !== 'string' || !peer) return;
  const prefix = `${OUTGOING_ENVELOPE_PREFIX}${encodeURIComponent(owner)}/${encodeURIComponent(peer)}/`;
  await new Promise((resolve, reject) => {
    openDb().then((db) => {
      const tx = db.transaction(META_STORE, 'readwrite');
      const request = tx.objectStore(META_STORE).openCursor();
      request.onsuccess = () => {
        const cursor = request.result;
        if (!cursor) return;
        if (typeof cursor.key === 'string' && cursor.key.startsWith(prefix)) cursor.delete();
        cursor.continue();
      };
      tx.oncomplete = () => { db.close(); resolve(); };
      tx.onerror = () => { db.close(); reject(tx.error || new Error('Nettoyage des enveloppes sortantes impossible.')); };
      tx.onabort = () => { db.close(); reject(tx.error || new Error('Nettoyage des enveloppes sortantes annulé.')); };
    }).catch(reject);
  });
}

/** Persists a not-yet-encryptable message locally, encrypted with the non-extractable device key. */
export async function savePendingMessage(owner, peer, message) {
  if (typeof owner !== 'string' || !owner || typeof peer !== 'string' || !peer
    || typeof message?.id !== 'string' || !message.id || typeof message.text !== 'string' || !message.text.trim()) {
    throw new KeystoreError('BAD_PENDING_MESSAGE', 'Message en attente invalide.');
  }
  const keyName = pendingRecordKey(owner, peer, message.id);
  const key = await getStorageKey();
  const record = await encryptMetaRecord(key, pendingRecordAad(owner, peer, message.id), {
    v: 1, id: message.id, text: message.text, createdAt: Number.isFinite(message.at) ? message.at : Date.now(),
  });
  await run(META_STORE, 'readwrite', (store) => store.put(record, keyName));
  return true;
}

export async function loadPendingMessages(owner, peer) {
  if (typeof owner !== 'string' || !owner || typeof peer !== 'string' || !peer) return [];
  const prefix = `${PENDING_MESSAGE_PREFIX}${encodeURIComponent(owner)}/${encodeURIComponent(peer)}/`;
  const records = await new Promise((resolve, reject) => {
    openDb().then((db) => {
      const tx = db.transaction(META_STORE, 'readonly');
      const found = [];
      const request = tx.objectStore(META_STORE).openCursor();
      request.onsuccess = () => {
        const cursor = request.result;
        if (!cursor) return;
        if (typeof cursor.key === 'string' && cursor.key.startsWith(prefix)) found.push({ key: cursor.key, record: cursor.value });
        cursor.continue();
      };
      tx.oncomplete = () => { db.close(); resolve(found); };
      tx.onerror = () => { db.close(); reject(tx.error || new Error('Lecture des messages en attente impossible.')); };
      tx.onabort = () => { db.close(); reject(tx.error || new Error('Lecture des messages en attente annulée.')); };
    }).catch(reject);
  });
  const key = await getStorageKey();
  const output = [];
  for (const item of records) {
    const id = decodeURIComponent(item.key.slice(prefix.length));
    try {
      const message = await decryptMetaRecord(key, pendingRecordAad(owner, peer, id), item.record);
      if (message?.id === id && typeof message.text === 'string') output.push({ id, text: message.text, at: message.createdAt });
    } catch {
      await run(META_STORE, 'readwrite', (store) => store.delete(item.key)).catch(() => {});
    }
  }
  return output.sort((a, b) => (a.at ?? 0) - (b.at ?? 0));
}

export async function deletePendingMessage(owner, peer, id) {
  if (typeof owner !== 'string' || !owner || typeof peer !== 'string' || !peer || typeof id !== 'string' || !id) return false;
  await run(META_STORE, 'readwrite', (store) => store.delete(pendingRecordKey(owner, peer, id)));
  return true;
}

export async function clearAllSessionDataForUser(owner) {
  if (typeof owner !== 'string' || !owner) return;
  const sessionPrefix = `${SESSION_STATE_PREFIX}${encodeURIComponent(owner)}/`;
  const envelopePrefix = `${OUTGOING_ENVELOPE_PREFIX}${encodeURIComponent(owner)}/`;
  const pendingPrefix = `${PENDING_MESSAGE_PREFIX}${encodeURIComponent(owner)}/`;
  await new Promise((resolve, reject) => {
    openDb().then((db) => {
      const tx = db.transaction(META_STORE, 'readwrite');
      const request = tx.objectStore(META_STORE).openCursor();
      request.onsuccess = () => {
        const cursor = request.result;
        if (!cursor) return;
        if (typeof cursor.key === 'string' && (cursor.key.startsWith(sessionPrefix) || cursor.key.startsWith(envelopePrefix) || cursor.key.startsWith(pendingPrefix))) cursor.delete();
        cursor.continue();
      };
      tx.oncomplete = () => { db.close(); resolve(); };
      tx.onerror = () => { db.close(); reject(tx.error || new Error('Nettoyage des sessions impossible.')); };
      tx.onabort = () => { db.close(); reject(tx.error || new Error('Nettoyage des sessions annulé.')); };
    }).catch(reject);
  });
}

const localAad = (username) => new TextEncoder().encode(`secureline/local-identity/v3|${username}`);

async function encryptForLocalStorage(username, identity) {
  const crypto = webCrypto();
  const key = await getStorageKey();
  if (key.extractable !== false) throw new KeystoreError('BAD_STORAGE_KEY', 'La clé de chiffrement locale doit être non extractible.');
  const clear = serialize(identity);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  try {
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: localAad(username), tagLength: 128 }, key, clear);
    return { version: 3, cipher: 'AES-GCM', iv, ct: new Uint8Array(ciphertext) };
  } finally {
    // Effacement best-effort : le navigateur/JIT peut conserver des copies internes.
    clear.fill(0);
  }
}

async function decryptFromLocalStorage(username, record) {
  if (!(record.iv instanceof Uint8Array) || record.iv.length !== 12
    || !(record.ct instanceof Uint8Array) || record.ct.length < 16) {
    throw new KeystoreError('BAD_RECORD', 'Enregistrement local chiffré corrompu.');
  }
  const key = await getStorageKey();
  try {
    const clearBuffer = await webCrypto().subtle.decrypt(
      { name: 'AES-GCM', iv: record.iv, additionalData: localAad(username), tagLength: 128 }, key, record.ct,
    );
    const clear = new Uint8Array(clearBuffer);
    try { return deserialize(clear); }
    finally { clear.fill(0); }
  } catch (cause) {
    if (cause instanceof KeystoreError) throw cause;
    throw new KeystoreError('LOCAL_DECRYPT_FAILED', 'Impossible de déchiffrer l’identité locale : la clé de stockage est absente ou les données sont corrompues.');
  }
}

/** API historique conservée pour les anciens tests et les exports version 1. */
export async function protectIdentity(identity, passphrase, username, kdfParams = KDF_DEFAULTS) {
  checkPassphrase(passphrase);
  checkKdfParams(kdfParams);
  const crypto = webCrypto();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const nonce = crypto.getRandomValues(new Uint8Array(24));
  const key = await deriveLegacyKey(passphrase, salt, kdfParams);
  const clear = serialize(identity);
  try {
    const ct = xchacha20poly1305(key, nonce, legacyAadFor(username, kdfParams, salt)).encrypt(clear);
    return { v: 2, kdf: 'argon2id', t: kdfParams.t, m: kdfParams.m, p: kdfParams.p, salt, nonce, ct };
  } finally {
    key.fill(0);
    clear.fill(0);
  }
}

/** Déchiffre l'ancien format protégé par phrase utilisateur (migration uniquement). */
export async function unprotectIdentity(record, passphrase, username) {
  if (!isLegacyProtected(record) || record.kdf !== 'argon2id'
    || !(record.salt instanceof Uint8Array) || record.salt.length !== 16
    || !(record.nonce instanceof Uint8Array) || record.nonce.length !== 24) {
    throw new KeystoreError('BAD_RECORD', 'Enregistrement d’identité historique illisible.');
  }
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new KeystoreError('PASSPHRASE_REQUIRED', 'L’ancienne phrase de chiffrement est nécessaire pour migrer cette identité une seule fois.');
  }
  const params = { t: record.t, m: record.m, p: record.p };
  checkKdfParams(params);
  const key = await deriveLegacyKey(passphrase, record.salt, params);
  try {
    let clear;
    try { clear = xchacha20poly1305(key, record.nonce, legacyAadFor(username, params, record.salt)).decrypt(record.ct); }
    catch { throw new KeystoreError('BAD_PASSPHRASE', 'Ancienne phrase incorrecte (ou identité modifiée).'); }
    try { return deserialize(clear); }
    finally { clear.fill(0); }
  } finally { key.fill(0); }
}

export async function identityStatus(username) {
  const record = await run(STORE, 'readonly', (store) => store.get(username));
  if (!record) return 'none';
  if (isLocalEncrypted(record)) return 'local';
  if (isLegacyProtected(record)) return 'protected';
  return isPlain(record) ? 'plain' : 'none';
}

/** Les nouvelles identités locales sont toujours chiffrées par la CryptoKey machine. */
export async function saveIdentity(username, identity) {
  if (typeof username !== 'string' || !username) throw new KeystoreError('BAD_IDENTITY', 'Nom d’utilisateur manquant.');
  const record = await encryptForLocalStorage(username, identity);
  return run(STORE, 'readwrite', (store) => store.put(record, username));
}

/** Lit et migre à la volée les anciens formats en clair ou Argon2id/XChaCha. */
export async function loadIdentity(username, { passphrase } = {}) {
  const record = await run(STORE, 'readonly', (store) => store.get(username));
  if (!record) return undefined;
  if (isLocalEncrypted(record)) return decryptFromLocalStorage(username, record);
  if (isLegacyProtected(record)) {
    const identity = await unprotectIdentity(record, passphrase, username);
    try { await saveIdentity(username, identity); return identity; }
    catch (error) { wipePrivateFields(identity); throw error; }
  }
  if (isPlain(record)) {
    // Le contenu en clair n'est jamais écrit de nouveau : ré-chiffrement dès la lecture.
    try { await saveIdentity(username, record); return record; }
    catch (error) { wipePrivateFields(record); throw error; }
  }
  throw new KeystoreError('BAD_RECORD', 'Format d’identité locale inconnu ou corrompu.');
}

export async function deleteIdentity(username) {
  await run(STORE, 'readwrite', (store) => store.delete(username));
  await clearAllSessionDataForUser(username).catch(() => {});
}


/** Migre une identité historique vers la CryptoKey locale (pas de phrase pour les suivantes). */
export async function protectExistingIdentity(username, passphrase) {
  const identity = await loadIdentity(username, { passphrase });
  if (!identity) throw new KeystoreError('NO_IDENTITY', 'Aucune identité locale à migrer.');
  return identity;
}

async function deriveExportKey(passphrase, salt, iterations) {
  checkPassphrase(passphrase);
  if (!Number.isInteger(iterations) || iterations < 100_000 || iterations > 2_000_000) {
    throw new KeystoreError('BAD_RECORD', 'Nombre d’itérations PBKDF2 hors limites.');
  }
  const crypto = webCrypto();
  const passphraseBytes = new TextEncoder().encode(passphrase.normalize('NFKC'));
  try {
    const material = await crypto.subtle.importKey('raw', passphraseBytes, 'PBKDF2', false, ['deriveKey']);
    return await crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  } finally { passphraseBytes.fill(0); }
}

const exportAad = (username) => new TextEncoder().encode(`secureline/identity-export/v2|${username}`);

/** Export JSON autonome ; le mot de passe ne sert qu'à ce fichier, jamais au stockage local. */
export async function exportIdentity(username, passphrase, options = {}) {
  checkPassphrase(passphrase);
  const identity = await loadIdentity(username);
  if (!identity) throw new KeystoreError('NO_IDENTITY', 'Aucune identité locale valide à exporter.');
  let clear;
  try {
    if (!verifyBundle(identity,username )) throw new KeystoreError('NO_IDENTITY', 'Aucune identité locale valide à exporter.');
    const iterations = options.iterations ?? EXPORT_PBKDF2_ITERATIONS;
    const crypto = webCrypto();
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveExportKey(passphrase, salt, iterations);
    clear = serialize(identity);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: exportAad(username), tagLength: 128 }, key, clear));
    return JSON.stringify({
      version: EXPORT_VERSION,
      format: EXPORT_FORMAT,
      username,
      kdf: 'PBKDF2-SHA-256',
      iterations,
      cipher: 'AES-256-GCM',
      salt: toB64(salt),
      iv: toB64(iv),
      ct: toB64(ct),
    }, null, 2);
  } finally {
    clear?.fill(0);
    // L'identité déchiffrée était une copie temporaire ; la vider même en cas d'échec d'export.
    wipePrivateFields(identity);
  }
}

function parseJson(text) {
  try { return JSON.parse(text); }
  catch { throw new KeystoreError('CORRUPT_FILE', 'Fichier JSON illisible ou corrompu.'); }
}

/** Importe v2 (PBKDF2/AES-GCM) et v1 (Argon2id/XChaCha), puis re-chiffre localement. */
export async function importIdentity(username, text, passphrase, { overwrite = false } = {}) {
  const payload = parseJson(text);
  if (payload?.format !== EXPORT_FORMAT || typeof payload.username !== 'string') {
    throw new KeystoreError('BAD_RECORD', 'Ce fichier n’est pas une sauvegarde d’identité Secureline.');
  }
  const version = payload.version ?? 1; // compatibilité des exports anciens non versionnés
  if (version !== 1 && version !== 2) {
    throw new KeystoreError('UNKNOWN_VERSION', `Version de sauvegarde inconnue : ${String(version)}.`);
  }
  if (payload.username !== username) {
    throw new KeystoreError('USERNAME_MISMATCH', `Cette sauvegarde appartient à « ${payload.username} », pas à « ${username} ».`);
  }

  let identity;
  let imported = false;
  try {
    try {
      if (version === 1) {
        let record;
        try {
          record = {
            v: 2,
            kdf: payload.kdf,
            t: payload.t,
            m: payload.m,
            p: payload.p,
            salt: fromB64(payload.salt),
            nonce: fromB64(payload.nonce),
            ct: fromB64(payload.ct),
          };
        } catch {
          throw new KeystoreError('CORRUPT_FILE', 'Fichier de sauvegarde corrompu (encodage invalide).');
        }
        identity = await unprotectIdentity(record, passphrase, username);
      } else {
        if (payload.kdf !== 'PBKDF2-SHA-256' || payload.cipher !== 'AES-256-GCM') {
          throw new KeystoreError('BAD_RECORD', 'Algorithme de sauvegarde non pris en charge.');
        }
        let salt; let iv; let ct;
        try {
          salt = fromB64(payload.salt);
          iv = fromB64(payload.iv);
          ct = fromB64(payload.ct);
        } catch {
          throw new KeystoreError('CORRUPT_FILE', 'Fichier de sauvegarde corrompu (encodage invalide).');
        }
        if (salt.length !== 16 || iv.length !== 12 || ct.length < 16) {
          throw new KeystoreError('CORRUPT_FILE', 'Fichier de sauvegarde corrompu (taille inattendue).');
        }
        const key = await deriveExportKey(passphrase, salt, payload.iterations);
        let clear;
        try {
          try {
            clear = new Uint8Array(await webCrypto().subtle.decrypt(
              { name: 'AES-GCM', iv, additionalData: exportAad(username), tagLength: 128 }, key, ct,
            ));
          } catch {
            throw new KeystoreError('BAD_PASSPHRASE', 'Mot de passe de sauvegarde incorrect ou fichier modifié/corrompu.');
          }
          identity = deserialize(clear);
        } finally { clear?.fill(0); }
      }
    } catch (error) {
      if (error instanceof KeystoreError) throw error;
      throw new KeystoreError('CORRUPT_FILE', 'Fichier de sauvegarde corrompu ou incomplet.');
    }

    if (!verifyBundle(identity ,username )) throw new KeystoreError('BAD_RECORD', 'La sauvegarde contient un bundle de clés incohérent.');
    if (!overwrite && (await identityStatus(username)) !== 'none') {
      throw new KeystoreError('ALREADY_EXISTS', 'Une identité existe déjà dans ce navigateur pour ce compte.');
    }
    await saveIdentity(username, identity);
    // A restored identity may be different from the one previously stored on this
    // device: discard all ratchet snapshots and pending envelopes bound to it.
    await clearAllSessionDataForUser(username).catch(() => {});
    imported = true;
    return identity;
  } finally {
    if (!imported) wipePrivateFields(identity);
  }
}
