import { opaqueTag } from './opaque-tag.js';

/**
 * Marqueur non secret, limité à l'onglet : indique qu'une session E2E a déjà été
 * établie avec ce contact. Il autorise uniquement la reprise automatique d'un
 * handshake signé ; il ne restaure ni ne persiste aucune clé de session.
 *
 * v2 : la clé ne contient plus aucun nom. Elle est dérivée par HMAC (voir opaque-tag.js) ;
 * la v1 (`...:v1:<compte>:<contact>`) est purgée au démarrage (auth-storage.js).
 */
const PREFIX = 'messagerie-e2e:session-resume:v2';

function storageOrNull(storage) {
  if (storage !== undefined) return storage;
  try {
    return globalThis.sessionStorage ?? null;
  } catch {
    // Certains modes privés interdisent l'accès au stockage de session.
    return null;
  }
}

function markerKey(owner, peer, storage) {
  return `${PREFIX}:${opaqueTag('session-resume', [owner, peer], storage)}`;
}

export function hasPreviousSecureSession({ owner, peer, storage } = {}) {
  const target = storageOrNull(storage);
  if (!target || typeof owner !== 'string' || typeof peer !== 'string') return false;
  try {
    return target.getItem(markerKey(owner, peer, target)) === '1';
  } catch {
    return false;
  }
}

export function markPreviousSecureSession({ owner, peer, storage } = {}) {
  const target = storageOrNull(storage);
  if (!target || typeof owner !== 'string' || typeof peer !== 'string') return false;
  try {
    target.setItem(markerKey(owner, peer, target), '1');
    return true;
  } catch {
    return false;
  }
}

export function clearPreviousSecureSession({ owner, peer, storage } = {}) {
  const target = storageOrNull(storage);
  if (!target || typeof owner !== 'string' || typeof peer !== 'string') return false;
  try {
    target.removeItem(markerKey(owner, peer, target));
    return true;
  } catch {
    return false;
  }
}


/**
 * Choisit le traitement d'un hello entrant sans lever la validation manuelle initiale.
 * Le marqueur indique uniquement une session antérieure dans cet onglet, pas une clé réutilisable.
 */
export function getIncomingHandshakeAction({ localPhase, previousSession }) {
  if (localPhase === 'handshaking') return 'simultaneous';
  if (['keyReady', 'secure', 'rotating'].includes(localPhase)) return 'restart';
  if (previousSession && localPhase === 'waitingHandshake') return 'accept';
  if (previousSession) return 'restart';
  return 'manual';
}
