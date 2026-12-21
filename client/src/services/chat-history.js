/**
 * Historique de la connexion en cours, conservé uniquement pour survivre à un rechargement de page.
 * - sessionStorage : propre à l'onglet, effacé à sa fermeture (jamais d'historique « pour toujours »).
 * - Chiffré (XChaCha20-Poly1305) avec une clé dérivée de la clé privée d'identité déverrouillée :
 *   illisible sans la phrase secrète.
 * - Effacé quand la conversation se termine volontairement (Déconnecter, retour aux contacts, déconnexion,
 *   « bye » du contact, absence prolongée du contact).
 */
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { fromB64, toB64 } from '../crypto/encoding.js';

export const MAX_HISTORY_ITEMS = 200;
const PREFIX = 'secureline.history.v1.';
const enc = new TextEncoder();

const storageKey = (owner, peer) => `${PREFIX}${owner}.${peer}`;

function defaultStorage() {
  try { return typeof window === 'undefined' ? null : window.sessionStorage; } catch { return null; }
}

function deriveKey(identity, owner, peer) {
  // Work on a disposable secret copy; the persistent identity key remains untouched.
  const ikm = identity.signPriv.slice();
  const salt = enc.encode('secureline/history/v1');
  const info = enc.encode(`${owner}|${peer}`);
  try {
    return hkdf(sha256, ikm, salt, info, 32);
  } finally {
    ikm.fill(0);
    salt.fill(0);
    info.fill(0);
  }
}

export function saveHistory(owner, peer, identity, items, storage = defaultStorage()) {
  if (!storage || !(identity?.signPriv instanceof Uint8Array)) return false;
  const trimmed = items.filter((item) => item && (item.kind === 'message' || item.kind === 'system')).slice(-MAX_HISTORY_ITEMS);
  if (trimmed.length === 0) { clearHistory(owner, peer, storage); return true; }
  const key = deriveKey(identity, owner, peer);
  let plain;
  let aad;
  try {
    const nonce = globalThis.crypto.getRandomValues(new Uint8Array(24));
    aad = enc.encode(`${owner}|${peer}`);
    plain = enc.encode(JSON.stringify(trimmed));
    const ct = xchacha20poly1305(key, nonce, aad).encrypt(plain);
    storage.setItem(storageKey(owner, peer), JSON.stringify({ v: 1, nonce: toB64(nonce), ct: toB64(ct) }));
    return true;
  } catch {
    return false;
  } finally {
    plain?.fill(0);
    aad?.fill(0);
    key.fill(0);
  }
}

export function loadHistory(owner, peer, identity, storage = defaultStorage()) {
  if (!storage || !(identity?.signPriv instanceof Uint8Array)) return [];
  const raw = (() => { try { return storage.getItem(storageKey(owner, peer)); } catch { return null; } })();
  if (!raw) return [];
  const key = deriveKey(identity, owner, peer);
  let plain;
  let aad;
  try {
    const record = JSON.parse(raw);
    aad = enc.encode(`${owner}|${peer}`);
    plain = xchacha20poly1305(key, fromB64(record.nonce), aad).decrypt(fromB64(record.ct));
    const items = JSON.parse(new TextDecoder().decode(plain));
    return Array.isArray(items) ? items.slice(-MAX_HISTORY_ITEMS) : [];
  } catch {
    clearHistory(owner, peer, storage); // illisible (autre identité, corrompu) : on l'efface
    return [];
  } finally {
    plain?.fill(0);
    aad?.fill(0);
    key.fill(0);
  }
}

export function clearHistory(owner, peer, storage = defaultStorage()) {
  try { storage?.removeItem(storageKey(owner, peer)); } catch { /* stockage indisponible */ }
}

export function clearAllHistory(storage = defaultStorage()) {
  if (!storage) return;
  try {
    for (const key of Object.keys(storage)) if (key.startsWith(PREFIX)) storage.removeItem(key);
  } catch { /* stockage indisponible */ }
}
