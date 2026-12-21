/**
 * Plus AUCUN nom de compte dans le stockage Web.
 *
 * Avant : sessionStorage gardait {"username": "..."} (clé secureline.auth-session.v1) comme
 * indice pour reprendre le bon compte après un rechargement. Cet indice est supprimé : au
 * chargement, le compte est déduit du serveur (POST /auth/refresh avec le cookie HttpOnly, puis
 * GET /auth/me). Voir use-auth-session.js pour le traitement du cas multi-comptes.
 *
 * Ce module ne sert plus qu'à NETTOYER les anciennes clés laissées par une version précédente
 * du client dans un onglet déjà ouvert : sans cela, un ancien nom resterait dans l'onglet.
 * Les jetons d'accès restent en mémoire et le jeton de rafraîchissement est un cookie HttpOnly.
 */
export const AUTH_SESSION_STORAGE_KEY = 'secureline.auth-session.v1'; // ancienne clé, jamais réécrite

/** Marqueurs hérités qui contenaient des noms en clair (voir chat-view-storage.js / session-resume.js). */
const LEGACY_EXACT_KEYS = [AUTH_SESSION_STORAGE_KEY, 'secureline.chat-view.v1'];
const LEGACY_PREFIXES = ['messagerie-e2e:session-resume:v1:'];

function getDefaultStorage() {
  try {
    if (typeof window === 'undefined') return null;
    return window.sessionStorage;
  } catch {
    return null;
  }
}

/** Supprime l'ancien indice de compte (et seulement lui). */
export function clearAuthSession(storage = getDefaultStorage()) {
  if (!storage) return;
  try { storage.removeItem(AUTH_SESSION_STORAGE_KEY); } catch { /* stockage indisponible */ }
}

/**
 * Efface toutes les clés de sessionStorage des versions précédentes qui contenaient un nom
 * (indice de compte, vue de conversation v1, marqueurs de reprise v1). À appeler une fois au
 * démarrage. Retourne le nombre de clés supprimées.
 */
export function purgeLegacySessionNames(storage = getDefaultStorage()) {
  if (!storage) return 0;
  let removed = 0;
  try {
    const keys = [];
    for (let i = 0; i < storage.length; i += 1) {
      const key = storage.key(i);
      if (typeof key === 'string') keys.push(key);
    }
    for (const key of keys) {
      if (LEGACY_EXACT_KEYS.includes(key) || LEGACY_PREFIXES.some((prefix) => key.startsWith(prefix))) {
        storage.removeItem(key);
        removed += 1;
      }
    }
  } catch {
    /* stockage indisponible ou interdit : rien à nettoyer */
  }
  return removed;
}
