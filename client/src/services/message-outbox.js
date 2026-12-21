/**
 * File d'attente d'envoi. Le texte en attente est chiffré au repos dans IndexedDB
 * par keystore.js ; dès qu'un ratchet est prêt, le ciphertext est déposé dans la
 * boîte REST serveur, même si le destinataire est hors ligne.
 */
export const OUTBOX_READY_PHASES = new Set(['keyReady', 'secure', 'rotating']);

export function createPendingOutgoingMessage({ id, peer, text, at = Date.now() }) {
  if (typeof id !== 'string' || !id) throw new TypeError('Identifiant de message invalide.');
  if (typeof peer !== 'string' || !peer) throw new TypeError('Destinataire invalide.');
  if (typeof text !== 'string' || !text.trim()) throw new TypeError('Le message est vide.');
  return { id, peer, text: text.trim(), at, status: 'queued', epoch: null, counter: null, submittedAt: null, error: null };
}

/** La présence n'est pas requise : la boîte serveur accepte les destinataires hors ligne. */
export function canFlushOutbox({ sessionStatus }) {
  return OUTBOX_READY_PHASES.has(sessionStatus);
}

export function getOutboxStatusLabel(status) {
  switch (status) {
    case 'sending': return 'Chiffrement et dépôt sécurisé en cours…';
    case 'stored': return 'Déposé dans la boîte chiffrée · récupération à la prochaine connexion';
    case 'submitted': return 'Déposé dans la boîte chiffrée · réception en attente';
    case 'error': return 'Dépôt momentanément impossible · nouvelle tentative prévue';
    default: return 'En attente locale chiffrée · session sécurisée requise';
  }
}
