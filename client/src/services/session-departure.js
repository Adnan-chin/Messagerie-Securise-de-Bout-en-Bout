/** Signal de fin de session E2E déjà défini par le protocole courant (`message` chiffré). */
const DEPARTURE_PHASES = new Set(['secure', 'rotating', 'keyReady']);

export function canSendSessionDeparture(session, transport) {
  return Boolean(
    session
    && DEPARTURE_PHASES.has(session.getState?.()?.phase)
    && transport?.isOpen === true,
  );
}

/**
 * Envoie le contrôle bye de façon best-effort. L'appelant doit garder le transport ouvert
 * jusqu'à la résolution ou à son propre timeout ; le navigateur ne garantit pas les promesses
 * lancées pendant `beforeunload` / `pagehide`.
 */
export function sendSessionDeparture(session, transport) {
  if (!canSendSessionDeparture(session, transport)) return Promise.resolve(false);
  try {
    return Promise.resolve(session.sendControl('bye')).then(() => true, () => false);
  } catch {
    return Promise.resolve(false);
  }
}
