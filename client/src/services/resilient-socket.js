/**
 * Enveloppe de socket.js : reconnexion automatique avec délai croissant.
 *
 * - Une session E2E déjà établie conserve son ratchet lors d'une reconnexion.
 *   Un handshake encore en cours efface ses secrets éphémères ; l'initiateur le
 *   recommence ensuite avec un nouveau SID.
 * - Le JWT est renouvelé via le cookie HttpOnly lorsque le serveur ferme le
 *   socket avec 4401.
 * - Après épuisement des tentatives, l'événement `online` relance le transport.
 * - Aucun timer de reconnexion n'est entretenu lorsque le navigateur se sait offline.
 */
import { connect } from './socket.js';

export const RECONNECT_DELAYS_MS = Object.freeze([1_000, 2_000, 4_000, 8_000, 15_000]);

export function connectResilient({
  getToken,
  onFrame,
  url,
  callbacks = {},
  delays = RECONNECT_DELAYS_MS,
  maxAttempts = 8,
  connectFn = connect,
  setTimer = setTimeout,
  clearTimer = clearTimeout,
  eventTarget = globalThis.window,
  isOnline = () => globalThis.navigator?.onLine !== false,
  authContext = {},
}) {
  if (typeof getToken !== 'function') throw new TypeError('getToken doit être une fonction.');
  let inner = null;
  let usedToken = null;
  let intentionalClose = false;
  let attempts = 0;
  let retryTimer = null;
  let opened = false;

  const clearRetry = () => {
    if (retryTimer !== null) clearTimer(retryTimer);
    retryTimer = null;
  };

  const open = () => {
    if (intentionalClose) return;
    if (!isOnline()) {
      opened = false;
      callbacks.onOffline?.();
      return;
    }
    usedToken = getToken();
    if (typeof usedToken !== 'string' || !usedToken) {
      callbacks.onAuthRefreshFailed?.(new Error('JWT de session manquant.'));
      return;
    }
    opened = false;
    inner = connectFn(usedToken, onFrame, url, {
      onOpen: (event) => {
        opened = true;
        attempts = 0;
        callbacks.onOpen?.(event);
      },
      onError: (event) => callbacks.onError?.(event),
      onClose: (event) => {
        opened = false;
        callbacks.onClose?.(event);
        if (intentionalClose) return;
        if (event.code === 4401) {
          const fresh = getToken();
          if (fresh && fresh !== usedToken) { schedule(0); return; }
          // Let the owner renew the HttpOnly refresh cookie and update getToken().
          // onAuthExpired est appelé de façon SYNCHRONE (le propriétaire démarre son renouvellement
          // immédiatement) ; seule sa résolution éventuelle est attendue.
          let renewal;
          try { renewal = Promise.resolve(callbacks.onAuthExpired?.(event)); } catch (error) { renewal = Promise.reject(error); }
          renewal
            .then(() => {
              if (intentionalClose) return;
              const renewed = getToken();
              if (renewed && renewed !== usedToken) schedule(0);
              else callbacks.onAuthRefreshFailed?.(event);
            })
            .catch((error) => callbacks.onAuthRefreshFailed?.(error));
          return;
        }
        if (event.code === 1000 && event.wasClean) return;
        schedule();
      },
    }, authContext);
  };

  function schedule(forcedDelay) {
    if (intentionalClose || retryTimer !== null) return;
    if (!isOnline()) {
      callbacks.onOffline?.();
      return;
    }
    if (forcedDelay === undefined && attempts >= maxAttempts) {
      callbacks.onGiveUp?.({ attempts });
      return;
    }
    const delay = forcedDelay ?? delays[Math.min(attempts, delays.length - 1)];
    if (forcedDelay === undefined) attempts += 1;
    callbacks.onReconnecting?.({ attempt: attempts, delay });
    retryTimer = setTimer(() => {
      retryTimer = null;
      if (intentionalClose || !isOnline()) {
        if (!intentionalClose) callbacks.onOffline?.();
        return;
      }
      try { open(); } catch { schedule(); }
    }, delay);
  }

  const handleOffline = () => {
    callbacks.onOffline?.();
  };
  const handleOnline = () => {
    if (intentionalClose) return;
    callbacks.onNetworkOnline?.();
    // Do not create a second socket if a connection is still live.
    if (opened && inner?.ws?.readyState === 1) return;
    clearRetry();
    attempts = 0;
    schedule(0);
  };

  eventTarget?.addEventListener?.('offline', handleOffline);
  eventTarget?.addEventListener?.('online', handleOnline);

  open();

  return {
    send(frame) {
      if (!inner || !opened) throw new Error('WebSocket non ouvert : trame non envoyée.');
      inner.send(frame);
    },
    close() {
      intentionalClose = true;
      clearRetry();
      eventTarget?.removeEventListener?.('offline', handleOffline);
      eventTarget?.removeEventListener?.('online', handleOnline);
      inner?.close();
    },
    get ws() { return inner?.ws; },
    get isOpen() { return opened && inner?.ws?.readyState === 1; },
  };
}
