/**
 * Points d'extension versionnés pour les limites qui dépassent le protocole actuel.
 * Aucun fournisseur n'est activé par défaut : brancher un algorithme ici sans faire
 * évoluer et tester le protocole réseau serait dangereux et casserait la compatibilité.
 */
export class ExtensionUnavailableError extends Error {
  constructor(extension, method) {
    super(`Extension « ${extension}.${method} » non configurée ; le protocole courant ne la prend pas en charge.`);
    this.name = 'ExtensionUnavailableError';
    this.code = 'EXTENSION_UNAVAILABLE';
    this.extension = extension;
    this.method = method;
  }
}

function createExtension(name, methods, implementation = null) {
  return Object.freeze({
    name,
    available: Boolean(implementation && methods.every((method) => typeof implementation[method] === 'function')),
    async invoke(method, ...args) {
      if (!methods.includes(method)) throw new TypeError(`Méthode inconnue pour l’extension « ${name} » : ${method}.`);
      if (!implementation || typeof implementation[method] !== 'function') {
        throw new ExtensionUnavailableError(name, method);
      }
      return implementation[method](...args);
    },
  });
}

/** Futur fournisseur de prekeys signé pour un handshake asynchrone type PQXDH. */
export const createPrekeyExtension = (provider = null) =>
  createExtension('prekeys', ['publishSignedPrekeys', 'claimOneTimePrekey'], provider);

/** Futur ratchet DH par message, distinct du ratchet symétrique actuellement en production. */
export const createDoubleRatchetExtension = (provider = null) =>
  createExtension('double-ratchet', ['advanceDhRatchet', 'exportPublicState'], provider);

/** Fournisseur de signatures post-quantiques pour les bundles d'identité et l'authentification. */
export const createPostQuantumSignatureExtension = (provider = null) =>
  createExtension('pq-signatures', ['signBundle', 'verifyBundle'], provider);

/** Registre client isolé permettant de préparer plusieurs sessions sans persister les secrets. */
export function createConversationRegistry() {
  const sessions = new Map();
  return Object.freeze({
    get size() { return sessions.size; },
    get(id) { return sessions.get(id) ?? null; },
    set(id, session) {
      if (typeof id !== 'string' || !id) throw new TypeError('Identifiant de conversation manquant.');
      if (!session || typeof session.close !== 'function') throw new TypeError('Une session doit exposer close().');
      sessions.set(id, session);
      return session;
    },
    close(id) {
      const session = sessions.get(id);
      if (!session) return false;
      sessions.delete(id);
      session.close();
      return true;
    },
    closeAll() {
      for (const session of sessions.values()) session.close();
      sessions.clear();
    },
  });
}
