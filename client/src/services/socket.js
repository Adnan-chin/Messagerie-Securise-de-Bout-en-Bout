/** Transport WebSocket authentifié par JWT : présence et relais de trames du protocole. */
export function getDefaultWebSocketUrl() {
  if (typeof window !== 'undefined' && window.location?.host) {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    return `${protocol}//${window.location.host}/ws`;
  }
  return 'ws://localhost:4040/ws';
}

function validFrame(frame) {
  return frame !== null
    && typeof frame === 'object'
    && !Array.isArray(frame)
    && typeof frame.type === 'string'
    && frame.type.length > 0;
}

/**
 * Opens /ws and sends auth as the first frame, as required by the server.
 * The optional lifecycle callbacks are additive and keep the old 3-argument API.
 */
export function connect(token, onFrame, url = getDefaultWebSocketUrl(), callbacks = {}, authContext = {}) {
  if (typeof token !== 'string' || token.length === 0) throw new TypeError('JWT de session manquant.');
  if (typeof onFrame !== 'function') throw new TypeError('onFrame doit être une fonction.');
  if (typeof url !== 'string' || !url) throw new TypeError('URL WebSocket invalide.');

  const ws = new WebSocket(url);
  let intentionalClose = false;

  const dispatch = (frame) => {
    try {
      onFrame(frame);
    } catch {
      try {
        onFrame({
          type: 'error',
          code: 'FRAME_HANDLER_ERROR',
          message: 'La trame reçue n’a pas pu être traitée.',
        });
      } catch {
        // A consumer callback must not crash the WebSocket event loop.
      }
    }
  };

  ws.onopen = (event) => {
    try {
      if (ws.readyState === WebSocket.OPEN) {
        const context = authContext && typeof authContext === 'object' && !Array.isArray(authContext) ? authContext : {};
        ws.send(JSON.stringify({ ...context, type: 'auth', token }));
        callbacks.onOpen?.(event);
      }
    } catch {
      dispatch({ type: 'error', code: 'WS_AUTH_SEND_FAILED', message: 'Impossible d’envoyer l’authentification WebSocket.' });
    }
  };

  ws.onmessage = (event) => {
    if (typeof event.data !== 'string') {
      dispatch({ type: 'error', code: 'INVALID_FRAME', message: 'Le serveur a envoyé une trame non textuelle.' });
      return;
    }
    let frame;
    try {
      frame = JSON.parse(event.data);
    } catch {
      dispatch({ type: 'error', code: 'INVALID_FRAME', message: 'Le serveur a envoyé une trame JSON invalide.' });
      return;
    }
    if (!validFrame(frame)) {
      dispatch({ type: 'error', code: 'INVALID_FRAME', message: 'La trame reçue ne contient pas de champ type valide.' });
      return;
    }
    dispatch(frame);
  };

  ws.onerror = (event) => {
    if (intentionalClose) return;
    callbacks.onError?.(event);
    dispatch({ type: 'error', code: 'WS_ERROR', message: 'Erreur du transport WebSocket.' });
  };

  ws.onclose = (event) => {
    callbacks.onClose?.(event);
    if (!intentionalClose && event.code !== 1000) {
      dispatch({
        type: 'error',
        code: `WS_CLOSED_${event.code}`,
        message: `WebSocket fermé (${event.code}${event.reason ? ` : ${event.reason}` : ''}).`,
      });
    }
  };

  return {
    send(frame) {
      if (!validFrame(frame)) throw new TypeError('Une trame doit être un objet JSON avec un champ type non vide.');
      if (ws.readyState !== WebSocket.OPEN) throw new Error('WebSocket non ouvert : trame non envoyée.');
      let serialized;
      try {
        serialized = JSON.stringify(frame);
      } catch {
        throw new TypeError('La trame WebSocket ne peut pas être sérialisée en JSON.');
      }
      if (typeof serialized !== 'string') throw new TypeError('La trame WebSocket ne peut pas être sérialisée en JSON.');
      ws.send(serialized);
    },
    close() {
      intentionalClose = true;
      if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
        ws.close(1000, 'client disconnect');
      }
    },
    ws,
  };
}
