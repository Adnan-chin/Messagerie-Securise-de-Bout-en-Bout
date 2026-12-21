import { isValidUsername } from './validation.js';
import { opaqueTag } from './opaque-tag.js';

/**
 * Mémorise la conversation visible pour la rouvrir après un rechargement. Jamais de clés, de
 * messages en clair ni d'état de handshake.
 *
 * v2 : AUCUN nom n'est écrit. On stocke une étiquette opaque (HMAC, voir opaque-tag.js) de la
 * paire (compte connecté, contact) et le booléen showChat. Au rechargement, le compte est connu
 * (déduit de /users/me) et le contact est retrouvé en recalculant l'étiquette de chaque candidat
 * connu : contacts publics chargés, contacts ajoutés par recherche exacte, favoris. Un contact
 * qui n'est dans aucune de ces listes n'est pas rouvert (on revient au tableau de bord).
 * La v1 (`secureline.chat-view.v1`, avec noms en clair) est purgée au démarrage.
 */
export const CHAT_VIEW_STORAGE_KEY = 'secureline.chat-view.v2';

const TAG_RE = /^[0-9a-f]{64}$/;

function getDefaultStorage() {
  try {
    if (typeof window === 'undefined') return null;
    return window.sessionStorage;
  } catch {
    return null;
  }
}

function viewTag(owner, peer, storage) {
  return opaqueTag('chat-view', [owner, peer], storage);
}

/**
 * Lit l'enregistrement tel quel (sans nom) : {tag, showChat} ou null. À lire UNE fois au
 * démarrage ; `resolveChatView` l'associe ensuite à un contact quand les candidats sont connus.
 */
export function readChatViewRecord(storage = getDefaultStorage()) {
  if (!storage) return null;
  try {
    const serialized = storage.getItem(CHAT_VIEW_STORAGE_KEY);
    if (!serialized) return null;
    const record = JSON.parse(serialized);
    if (typeof record?.tag !== 'string' || !TAG_RE.test(record.tag) || typeof record.showChat !== 'boolean') {
      storage.removeItem(CHAT_VIEW_STORAGE_KEY);
      return null;
    }
    return { tag: record.tag, showChat: record.showChat };
  } catch {
    try { storage.removeItem(CHAT_VIEW_STORAGE_KEY); } catch { /* Storage may be blocked. */ }
    return null;
  }
}

/**
 * Retrouve le contact d'un enregistrement parmi des candidats (noms de contacts connus).
 * Retourne {peer, showChat} ou null si aucun candidat ne correspond (ou compte différent :
 * l'étiquette dépend du compte, donc la vue d'un autre compte ne correspond jamais).
 */
export function resolveChatView(record, { username, candidates = [] } = {}, storage = getDefaultStorage()) {
  if (!record || !username) return null;
  for (const peer of candidates) {
    if (!isValidUsername(peer) || peer === username) continue;
    if (viewTag(username, peer, storage) === record.tag) return { peer, showChat: record.showChat };
  }
  return null;
}

export function saveChatView(view, storage = getDefaultStorage()) {
  if (!storage || !view?.username || !isValidUsername(view.peer) || view.peer === view.username
    || typeof view.showChat !== 'boolean') return false;
  try {
    storage.setItem(CHAT_VIEW_STORAGE_KEY, JSON.stringify({
      tag: viewTag(view.username, view.peer, storage),
      showChat: view.showChat,
    }));
    return true;
  } catch {
    return false;
  }
}

export function clearChatView(storage = getDefaultStorage()) {
  if (!storage) return;
  try { storage.removeItem(CHAT_VIEW_STORAGE_KEY); } catch { /* Storage may be blocked. */ }
}
