// Identité déchiffrée gardée en mémoire pour la durée de la session de l'onglet.
// Au repos, le bundle est chiffré dans IndexedDB ; après F5, Web Crypto le déchiffre avec
// la CryptoKey non extractible. Seuls les enregistrements historiques demandent leur ancienne phrase.
import { identityStatus, loadIdentity } from './keystore.js';

const unlocked = new Map();
const PRIVATE_FIELDS = ['signPriv', 'xPriv', 'kemPriv'];

export function setUnlockedIdentity(username, identity) {
  // Même objet déjà en cache : ne rien effacer. Sinon lockIdentity() mettait à zéro les clés privées
  // de l'objet qu'on s'apprête à (re)stocker, et la signature du défi Ed25519 suivant était invalide
  // (401 « authentication failed » à la 2e tentative de connexion, ou après une restauration JSON).
  if (unlocked.get(username) === identity) return;
  lockIdentity(username);
  unlocked.set(username, identity);
}

export const getUnlockedIdentity = (username) => unlocked.get(username) ?? null;

/** Efface (au mieux) les clés privées en mémoire. */
export function lockIdentity(username) {
  const identity = unlocked.get(username);
  if (identity) for (const field of PRIVATE_FIELDS) identity[field]?.fill?.(0);
  unlocked.delete(username);
}

export function lockAllIdentities() {
  for (const username of [...unlocked.keys()]) lockIdentity(username);
}

/** 'unlocked' | 'needs-passphrase' | 'missing' ; migration automatique vers AES-GCM local. */
export async function ensureUnlocked(username) {
  if (unlocked.has(username)) return 'unlocked';
  const status = await identityStatus(username);
  if (status === 'none') return 'missing';
  if (status === 'local' || status === 'plain') {
    setUnlockedIdentity(username, await loadIdentity(username));
    return 'unlocked';
  }
  return 'needs-passphrase';
}

export async function unlockIdentity(username, passphrase) {
  const identity = await loadIdentity(username, { passphrase });
  if (!identity) throw new Error('Aucune identité locale pour ce compte.');
  setUnlockedIdentity(username, identity);
  return identity;
}
