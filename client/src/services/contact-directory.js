/**
 * AJOUT — Contacts ajoutés par recherche exacte (comptes privés).
 *
 * Pourquoi : un compte PRIVÉ n'apparaît jamais dans GET /users sans son nom
 * exact. Si on le trouve une fois par recherche, il disparaîtrait de la liste
 * au prochain rechargement. On garde donc localement, par compte connecté, la
 * liste des noms ajoutés ainsi :
 *   - ils sont réinjectés dans la liste des contacts (mergeContacts) ;
 *   - ils sont envoyés au serveur dans la trame {type:"watch"} pour recevoir
 *     leur présence en ligne / hors ligne.
 *
 * Stockage : localStorage, comme les favoris (contact-favorites.js). Seuls des
 * noms d'utilisateur y sont écrits, jamais de clé ni de jeton.
 */
import { isValidUsername } from './validation.js';

const PREFIX = 'secureline.known-contacts.v1.';
export const MAX_KNOWN_CONTACTS = 500; // même limite que la trame "watch" côté serveur

function storageOrNull() {
  try { return typeof window === 'undefined' ? null : window.localStorage; } catch { return null; }
}

const keyFor = (owner) => `${PREFIX}${encodeURIComponent(owner)}`;

/** Noms enregistrés pour `owner` (triés, sans doublon, uniquement des noms valides). */
export function loadKnownContacts(owner, storage = storageOrNull()) {
  if (!owner || !storage) return [];
  try {
    const parsed = JSON.parse(storage.getItem(keyFor(owner)) || '[]');
    if (!Array.isArray(parsed)) return [];
    return [...new Set(parsed.filter((name) => isValidUsername(name) && name !== owner))]
      .sort((a, b) => a.localeCompare(b))
      .slice(0, MAX_KNOWN_CONTACTS);
  } catch { return []; }
}

function save(owner, names, storage) {
  try { storage.setItem(keyFor(owner), JSON.stringify(names)); } catch { /* préférence facultative */ }
  return names;
}

/** Version PURE d'addKnownContact (aucun stockage) : nouvelle liste triée, ou `current` inchangée. */
export function withKnownContact(current, owner, peer) {
  if (!isValidUsername(peer) || peer === owner || current.includes(peer)) return current;
  if (current.length >= MAX_KNOWN_CONTACTS) return current;
  return [...current, peer].sort((a, b) => a.localeCompare(b));
}

/** Ajoute `peer` (ignoré s'il est invalide, déjà présent ou = owner). Renvoie la nouvelle liste. */
export function addKnownContact(owner, peer, storage = storageOrNull()) {
  if (!owner || !storage) return [];
  const current = loadKnownContacts(owner, storage);
  if (!isValidUsername(peer) || peer === owner || current.includes(peer)) return current;
  if (current.length >= MAX_KNOWN_CONTACTS) return current;
  return save(owner, [...current, peer].sort((a, b) => a.localeCompare(b)), storage);
}

/** Retire `peer` de la liste. Renvoie la nouvelle liste. */
export function removeKnownContact(owner, peer, storage = storageOrNull()) {
  if (!owner || !storage) return [];
  return save(owner, loadKnownContacts(owner, storage).filter((name) => name !== peer), storage);
}

/**
 * Fusionne la liste du serveur (comptes publics) avec les contacts enregistrés.
 * - un contact enregistré absent de la réponse serveur est ajouté, hors ligne
 *   par défaut : la trame "watch" corrigera sa présence ;
 * - `saved: true` marque les contacts ajoutés par recherche (affichage) ;
 * - le compte connecté n'apparaît jamais dans sa propre liste.
 */
export function mergeContacts(serverContacts, knownNames, currentUsername) {
  const byName = new Map();
  for (const contact of serverContacts ?? []) {
    if (contact?.username && contact.username !== currentUsername) byName.set(contact.username, { ...contact });
  }
  for (const name of knownNames ?? []) {
    if (name === currentUsername) continue;
    const existing = byName.get(name);
    byName.set(name, existing
      ? { ...existing, saved: true }
      : { username: name, online: false, compatible: isValidUsername(name), saved: true });
  }
  return [...byName.values()].sort((a, b) => a.username.localeCompare(b.username));
}
