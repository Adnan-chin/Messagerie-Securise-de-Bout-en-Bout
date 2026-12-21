import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';

/**
 * Étiquettes opaques pour les marqueurs de sessionStorage.
 *
 * But : ne plus écrire de nom d'utilisateur (ni le sien, ni celui d'un contact) dans
 * le stockage de l'onglet. Un marqueur « cette paire (compte, contact) a déjà une
 * session » devient HMAC-SHA256(sel d'onglet, domaine | compte | contact).
 *
 * - Le sel est aléatoire (16 octets), propre à l'onglet, stocké à côté des étiquettes :
 *   il ne sert pas à cacher quoi que ce soit à un script de la même origine (qui peut déjà
 *   appeler l'application), mais à ce qu'AUCUN nom ne figure en clair dans le stockage
 *   (export de profil, outils de développement, captures d'écran, extensions de support).
 * - Une étiquette ne se « relit » pas : on la RECALCULE à partir de noms déjà connus
 *   (compte authentifié, liste de contacts) et on compare.
 * - Sans sessionStorage (mode privé strict), le sel reste en mémoire : les marqueurs
 *   sont alors simplement perdus au rechargement, ce qui est le comportement sûr.
 */
export const TAB_SALT_STORAGE_KEY = 'secureline.tab-salt.v1';

const SALT_RE = /^[0-9a-f]{32}$/;
let memorySalt = null;

function getDefaultStorage() {
  try {
    if (typeof window === 'undefined') return null;
    return window.sessionStorage;
  } catch {
    return null;
  }
}

function randomSalt() {
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  const hex = bytesToHex(bytes);
  bytes.fill(0);
  return hex;
}

/** Sel de l'onglet : relu du stockage s'il est valide, sinon créé (et stocké si possible). */
export function getTabSalt(storage = getDefaultStorage()) {
  if (storage) {
    try {
      const existing = storage.getItem(TAB_SALT_STORAGE_KEY);
      if (existing && SALT_RE.test(existing)) return existing;
      const created = randomSalt();
      storage.setItem(TAB_SALT_STORAGE_KEY, created);
      return created;
    } catch {
      /* stockage bloqué : repli en mémoire */
    }
  }
  memorySalt ??= randomSalt();
  return memorySalt;
}

/** Étiquette hexadécimale (64 car.) d'un tuple de noms, séparés par un octet nul. */
export function opaqueTag(domain, parts, storage) {
  const salt = getTabSalt(storage);
  const message = utf8ToBytes([domain, ...parts].join('\0'));
  return bytesToHex(hmac(sha256, utf8ToBytes(salt), message));
}

export function clearTabSalt(storage = getDefaultStorage()) {
  memorySalt = null;
  if (!storage) return;
  try { storage.removeItem(TAB_SALT_STORAGE_KEY); } catch { /* stockage bloqué */ }
}
