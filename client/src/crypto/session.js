import { decryptBytes, encryptBytes } from './aead.js';
import { fromB64, fromWire, toB64, toWire } from './encoding.js';
import {
  HS_FIELDS,
  initiatorHello,
  responderOnHello,
  initiatorOnResponse,
  responderOnFinish, createHandshakeConfirmation, verifyHandshakeConfirmation,
} from './handshake.js';
import {
  cloneReceiveState, commitReceiveState, createRatchet, discardReceiveState,
  nextSendKey, stepTo, wipeRatchet,
} from './ratchet.js';
import {
  REKEY_FIELDS,
  startRotation,
  respondToRotation,
  finishRotation,
  completeRotation,
  wipeRotationState,
} from './rotation.js';
import { padPlaintext, unpadPlaintext } from './padding.js';
import {
  acceptOfflineInit, createOfflineInit, isOfflineHeaderB64, OFFLINE_HEADER_LENGTH,
} from './offline-init.js';
import { shortHash } from './shorthash.js';
import { same } from './transcript.js';

export const HANDSHAKE_TIMEOUT_MS = 12_000;
export const HANDSHAKE_MAX_ATTEMPTS = 3;
const HANDSHAKE_FRAME_TYPES = new Set(['hs_hello', 'hs_response', 'hs_finish', 'hs_confirm']);
const READY_PHASES = new Set(['keyReady', 'secure']);
const RECEIVE_PHASES = new Set(['keyReady', 'secure', 'rotating']);
const SEND_PHASES = RECEIVE_PHASES;

/** Borne basse de l'intervalle de rotation (guide §6.6) : en dessous, l'intérêt est nul et la charge inutile. */
export const MIN_ROTATION_INTERVAL_MS = 30_000;
export const MAX_ROTATION_INTERVAL_MS = 3_600_000;
export const PREVIOUS_EPOCH_WINDOW_MS = 30_000;
/** Une rotation non terminée au bout de ce délai est abandonnée (pair muet, trame perdue). */
export const ROTATION_TIMEOUT_MS = 20_000;
export const HYBRID_SUITE = 'X25519MLKEM768';

/**
 * Erreur « récupérable » : la trame fautive est rejetée et journalisée, mais la session
 * (et ses clés) reste intacte. Seules les erreurs cryptographiques du handshake sont fatales.
 */
/** Préfixe réservé (caractère NUL) : jamais produit par `sendText`, donc non forgeable par saisie. */
export const CONTROL_PREFIX = '\u0000sl-ctl:';
const CONTROL_KINDS = new Set(['bye']);

class RecoverableError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'RecoverableError';
    this.code = code;
  }
}

/** Trame de rotation mal formée : rejetée sans détruire la session. */
function parseRekey(frame, fields) {
  try {
    return fromWire(frame, fields);
  } catch (error) {
    throw new RecoverableError('REKEY_MALFORMED', `Trame de rotation mal formée rejetée : ${error.message}`);
  }
}

function wipeHandshakeState(active) {
  if (!active) return;
  if (active.sid instanceof Uint8Array) active.sid.fill(0);
  if (!active.state) return;
  for (const name of ['eA', 'eB', 'dkB', 'sid']) {
    const value = active.state[name];
    if (value instanceof Uint8Array) value.fill(0);
  }
}

function decodeMessage(frame) {
  try {
    return fromWire(frame, ['sid', 'epoch', 'counter', 'nonce', 'ct']);
  } catch (error) {
    throw new RecoverableError('BAD_MESSAGE_FRAME', `Trame de message invalide rejetée : ${error.message}`);
  }
}

function normalizePolicy(base, patch = {}) {
  const policy = {
    enabled: patch.enabled ?? base.enabled ?? true,
    intervalMs: patch.intervalMs ?? base.intervalMs ?? 300_000,
    maxMessages: patch.maxMessages ?? base.maxMessages ?? 100,
  };
  if (typeof policy.enabled !== 'boolean'
    || !Number.isInteger(policy.intervalMs)
    || policy.intervalMs < MIN_ROTATION_INTERVAL_MS || policy.intervalMs > MAX_ROTATION_INTERVAL_MS
    || !Number.isInteger(policy.maxMessages) || policy.maxMessages < 1 || policy.maxMessages > 0xffffffff) {
    throw new TypeError('Politique de rotation invalide (intervalle 30 s–1 h, compteur 1–2^32−1).');
  }
  return policy;
}

/**
 * Machine d’état de session : handshake hybride, chiffrement AEAD, ratchet symétrique
 * et rotation hybride manuelle/automatique. Le module est indépendant de React et du réseau.
 * `send` reçoit une trame JSON prête à être transmise par le WebSocket.
 *
 * Événements : state, error (fatale), message, sent, rotation, notice (non fatal),
 * policy, devlog (journal de développement : identifiants et empreintes courtes uniquement).
 */
export function createSession({
  identity, peer, send, role: initialRole = 'auto', username, maxSkipped = 200,
  rotationPolicy: providedRotationPolicy = {},
  persistState = async () => {},
  onOutgoingPrepared = async () => {},
  onOutgoingStored = async () => {},
  onIncomingPrepared = async () => {},
  handshakeTimeoutMs = HANDSHAKE_TIMEOUT_MS,
  handshakeMaxAttempts = HANDSHAKE_MAX_ATTEMPTS,
  // false : jamais de handshake relancé tout seul (retour du contact, reconnexion). Seul l'utilisateur en démarre un.
  autoResumeHandshake = true,
}) {
  if (!identity?.signPriv || !identity?.signPub) throw new TypeError('Identité locale incomplète.');
  if (!peer?.signPub) throw new TypeError('Clé publique Ed25519 du contact manquante.');
  if (typeof send !== 'function') throw new TypeError('send doit être une fonction.');
  if (!Number.isInteger(handshakeTimeoutMs) || handshakeTimeoutMs < 1
    || !Number.isInteger(handshakeMaxAttempts) || handshakeMaxAttempts < 1 || handshakeMaxAttempts > 10) {
    throw new TypeError('Configuration de retry du handshake invalide.');
  }
  if (!['initiator', 'responder', 'auto'].includes(initialRole)) throw new TypeError('Rôle de session invalide.');
  let role = initialRole;
  const peerName = peer.username ?? peer.user ?? peer.name;
  if (typeof peerName !== 'string' || !peerName) throw new TypeError('Nom du contact manquant.');
  const localName = typeof username === 'string' ? username : '';

  const listeners = new Map();
  let phase = 'pending';
  let sid = null;
  let epoch = 0;
  let rootKey = null;
  let ratchet = null;
  // Seule la chaîne de réception de l'époque précédente est conservée brièvement :
  // un message de l'ancienne époque peut arriver juste après le rekey_finish.
  let previousRatchet = null;
  let previousRatchetExpiresAt = 0;
  let previousRatchetTimer = null;
  let activeHandshake = null;
  let handshakeTimer = null;
  let handshakeAttempts = 0;
  let resumeHandshakeAfterReconnect = false;
  let resumeHandshakeWhenPeerOnline = false;
  const retiredHandshakeSids = new Set();
  let activeRotation = null;
  // Le pair qui a initié l'époque courante pilote la rotation par intervalle.
  let localInitiatesCurrentEpoch = false;
  let closed = false;
  let rotationTimer = null;
  let rotationTimeoutTimer = null;
  let nextRotationAt = null;
  let epochStartedAt = null;
  let lastRotationAt = null;
  let lastRotationReason = null;
  let pendingRotation = false; // rotation différée : pair hors ligne ou trame perdue
  let anomalies = 0;
  // Dernier message de boîte dont le ratchet et le traitement local ont été
  // durablement sauvegardés. Permet de rejouer un ACK perdu sans redéchiffrer.
  let lastMailboxId = null;
  // Ouverture hors ligne : en-tête (SLM2) joint à chaque message tant que le contact n'a pas
  // prouvé qu'il a établi la session (premier message reçu de sa part ou rotation terminée).
  let offlineHeader = null;
  let rotationPolicy = normalizePolicy({}, providedRotationPolicy);

  const unref = (timer) => { timer?.unref?.(); return timer; };

  const emit = (event, value) => {
    for (const callback of listeners.get(event) ?? []) {
      try { callback(value); } catch { /* Une UI défaillante ne doit pas casser l’état crypto. */ }
    }
  };
  const devlog = (entry) => emit('devlog', { at: Date.now(), sid: sid ? shortHash(sid) : null, ...entry });
  const notice = (code, message, level = 'warn') => emit('notice', { code, message, level });
  const reject = (error) => {
    anomalies += 1;
    notice(error.code ?? 'REJECTED', error.message);
    devlog({ kind: 'rejected', code: error.code ?? 'REJECTED', anomalies });
  };

  const rememberHandshakeSid = (value) => {
    if (!(value instanceof Uint8Array) || value.length !== 16) return;
    const encoded = toB64(value);
    retiredHandshakeSids.add(encoded);
    while (retiredHandshakeSids.size > 32) retiredHandshakeSids.delete(retiredHandshakeSids.values().next().value);
  };

  const stopRotationTimer = () => {
    if (rotationTimer !== null) clearTimeout(rotationTimer);
    rotationTimer = null;
    nextRotationAt = null;
  };
  const stopRotationTimeout = () => {
    if (rotationTimeoutTimer !== null) clearTimeout(rotationTimeoutTimer);
    rotationTimeoutTimer = null;
  };

  const stopHandshakeTimer = () => {
    if (handshakeTimer !== null) clearTimeout(handshakeTimer);
    handshakeTimer = null;
  };

  const scheduleRotationTimer = () => {
    stopRotationTimer();
    if (closed || !rotationPolicy.enabled || !localInitiatesCurrentEpoch || !READY_PHASES.has(phase)) return;
    nextRotationAt = Date.now() + rotationPolicy.intervalMs;
    rotationTimer = unref(setTimeout(() => {
      rotationTimer = null;
      nextRotationAt = null;
      if (closed || !rotationPolicy.enabled || !localInitiatesCurrentEpoch || !READY_PHASES.has(phase) || activeRotation) return;
      void rotateNow('interval').catch(() => {});
    }, rotationPolicy.intervalMs));
  };

  const maybeRotateByCounter = () => {
    if (!rotationPolicy.enabled || !READY_PHASES.has(phase) || !ratchet || activeRotation) return;
    if (ratchet.sendCounter + ratchet.receiveCounter >= rotationPolicy.maxMessages) {
      void rotateNow('counter').catch(() => {});
    }
  };

  const setPhase = (nextPhase, detail = '') => {
    phase = nextPhase;
    if (READY_PHASES.has(nextPhase)) scheduleRotationTimer();
    else stopRotationTimer();
    emit('state', {
      lock: ['secure', 'keyReady', 'rotating'].includes(nextPhase) ? 'secure' : nextPhase === 'failed' ? 'failed' : 'pending',
      state: nextPhase,
      epoch,
      detail,
      pq: Boolean(rootKey),
    });
  };

  const transmit = async (type, fields, metadata = {}) => {
    if (closed) throw new Error('Session fermée.');
    const frame = toWire(type, peerName, fields);
    // `hdr` n'existe que pour POST /messages (la trame WebSocket `message` ne le porte jamais).
    if (type === 'message' && offlineHeader) frame.hdr = toB64(offlineHeader);
    if (type === 'message') await onOutgoingPrepared(frame, metadata);
    let result;
    try { result = await send(frame); }
    catch (error) {
      if (HANDSHAKE_FRAME_TYPES.has(type)) {
        if (error && typeof error === 'object') error.code = 'TRANSPORT_UNAVAILABLE';
        else { const wrapped = new Error(String(error)); wrapped.code = 'TRANSPORT_UNAVAILABLE'; throw wrapped; }
      }
      throw error;
    }
    if (type === 'message') await onOutgoingStored(frame, metadata, result);
    return result;
  };

  const serializeRatchet = (value, receiveOverride = null) => {
    if (!value) return null;
    const receive = receiveOverride ?? value;
    if (!(value.sendChainKey instanceof Uint8Array) || value.sendChainKey.length !== 32
      || !(receive.receiveChainKey instanceof Uint8Array) || receive.receiveChainKey.length !== 32
      || !Number.isInteger(value.sendCounter) || !Number.isInteger(receive.receiveCounter)) {
      throw new Error('État du ratchet invalide : impossible de le sauvegarder.');
    }
    return {
      epoch: value.epoch,
      sendChainKey: toB64(value.sendChainKey),
      receiveChainKey: toB64(receive.receiveChainKey),
      sendCounter: value.sendCounter,
      receiveCounter: receive.receiveCounter,
      skipped: Array.from(receive.skipped ?? [], ([counter, key]) => [counter, toB64(key)]),
    };
  };

  const buildSnapshot = ({ targetRatchet = null, receiveState = null, mailboxId = null } = {}) => {
    if (!sid || !rootKey || !ratchet) return null;
    const snapshot = {
      v: 1,
      sid: toB64(sid),
      rootKey: toB64(rootKey),
      epoch,
      role,
      localInitiatesCurrentEpoch,
      rotationPolicy: { ...rotationPolicy },
      ratchet: serializeRatchet(ratchet, targetRatchet === ratchet ? receiveState : null),
      previousRatchet: previousRatchet
        ? serializeRatchet(previousRatchet, targetRatchet === previousRatchet ? receiveState : null)
        : null,
      previousRatchetExpiresAt,
      lastMailboxId: mailboxId ?? lastMailboxId,
      offlineHeader: offlineHeader ? toB64(offlineHeader) : null,
      savedAt: Date.now(),
    };
    return snapshot;
  };

  const persistCurrentState = async (override = {}) => {
    const snapshot = buildSnapshot(override);
    if (!snapshot) return false;
    await persistState(snapshot);
    if (override.mailboxId !== undefined && override.mailboxId !== null) {
      lastMailboxId = String(override.mailboxId);
    }
    return true;
  };

  const decodeSnapshotBytes = (value, length, label) => {
    const bytes = fromB64(value);
    if (bytes.length !== length) {
      bytes.fill(0);
      throw new Error(`Taille invalide pour ${label} dans la session restaurée.`);
    }
    return bytes;
  };

  const restoreRatchet = (saved, savedSid, expectedEpoch) => {
    if (!saved || saved.epoch !== expectedEpoch
      || !Number.isInteger(saved.sendCounter) || saved.sendCounter < 0 || saved.sendCounter > 0xffffffff
      || !Number.isInteger(saved.receiveCounter) || saved.receiveCounter < 0 || saved.receiveCounter > 0xffffffff
      || !Array.isArray(saved.skipped) || saved.skipped.length > maxSkipped) {
      throw new Error('Snapshot du ratchet invalide.');
    }
    const skipped = new Map();
    for (const entry of saved.skipped) {
      if (!Array.isArray(entry) || !Number.isInteger(entry[0]) || entry[0] < 0 || entry[0] > 0xffffffff) {
        throw new Error('Table de messages manqués invalide.');
      }
      const key = decodeSnapshotBytes(entry[1], 32, 'clé sautée');
      if (skipped.has(entry[0])) throw new Error('Compteur dupliqué dans les messages manqués.');
      skipped.set(entry[0], key);
    }
    return {
      sid: savedSid.slice(),
      epoch: expectedEpoch,
      sendChainKey: decodeSnapshotBytes(saved.sendChainKey, 32, 'chaîne d’envoi'),
      receiveChainKey: decodeSnapshotBytes(saved.receiveChainKey, 32, 'chaîne de réception'),
      sendCounter: saved.sendCounter,
      receiveCounter: saved.receiveCounter,
      skipped,
    };
  };

  const wipePreviousRatchet = () => {
    if (previousRatchetTimer !== null) clearTimeout(previousRatchetTimer);
    previousRatchetTimer = null;
    if (previousRatchet) wipeRatchet(previousRatchet);
    previousRatchet = null;
    previousRatchetExpiresAt = 0;
  };

  const wipeCurrentKeys = ({ preservePrevious = false } = {}) => {
    if (rootKey) rootKey.fill(0);
    rootKey = null;

    if (preservePrevious && ratchet) {
      // Une seule époque précédente suffit pour le trafic en vol. Sa chaîne d'envoi est
      // détruite immédiatement ; seul l'état de réception est conservé.
      wipePreviousRatchet();
      if (ratchet.sendChainKey instanceof Uint8Array) ratchet.sendChainKey.fill(0);
      ratchet.sendCounter = 0;
      previousRatchet = ratchet;
      previousRatchetExpiresAt = Date.now() + PREVIOUS_EPOCH_WINDOW_MS;
      previousRatchetTimer = unref(setTimeout(wipePreviousRatchet, PREVIOUS_EPOCH_WINDOW_MS));
      ratchet = null;
    } else {
      wipeRatchet(ratchet);
      ratchet = null;
      wipePreviousRatchet();
    }
  };

  const fail = (cause) => {
    const error = cause instanceof Error ? cause : new Error(String(cause));
    wipeHandshakeState(activeHandshake);
    activeHandshake = null;
    wipeRotationState(activeRotation?.state);
    activeRotation = null;
    stopRotationTimeout();
    stopHandshakeTimer();
    wipeCurrentKeys();
    setPhase('failed', error.message);
    emit('error', error);
  };

  const installRoot = (newRoot, newSid, newEpoch, { preservePrevious = false } = {}) => {
    wipeCurrentKeys({ preservePrevious });
    rootKey = newRoot;
    sid = newSid.slice();
    epoch = newEpoch;
    epochStartedAt = Date.now();
    ratchet = createRatchet(rootKey, {
      sid,
      isInitiator: role === 'initiator',
      epoch,
    });
  };

  const on = (event, callback) => {
    if (typeof callback !== 'function') throw new TypeError('Le callback doit être une fonction.');
    if (!listeners.has(event)) listeners.set(event, new Set());
    listeners.get(event).add(callback);
    return () => listeners.get(event)?.delete(callback);
  };

  /** Abandonne une rotation en cours (timeout, signature invalide, pair hors ligne) sans toucher à l'époque courante. */
  const abortRotation = (message) => {
    if (!activeRotation) return;
    wipeRotationState(activeRotation.state);
    activeRotation = null;
    stopRotationTimeout();
    if (phase === 'rotating') setPhase('secure', message);
    notice('ROTATION_ABORTED', message);
  };

  const armRotationTimeout = () => {
    stopRotationTimeout();
    rotationTimeoutTimer = unref(setTimeout(() => {
      rotationTimeoutTimer = null;
      if (!activeRotation) return;
      const wasInitiator = activeRotation.role === 'initiator';
      abortRotation('Rotation abandonnée : le contact n’a pas répondu à temps. L’époque courante reste active.');
      if (wasInitiator) pendingRotation = true;
    }, ROTATION_TIMEOUT_MS));
  };

  /** Ouvre une session en mode attente ; le rôle est choisi par l’action réelle. */
  const open = async () => {
    if (closed) throw new Error('Session fermée.');
    if (phase !== 'pending') throw new Error('La session a déjà été démarrée.');
    if (role === 'initiator') return startHandshake();
    setPhase('waitingHandshake', 'Canal prêt : connectez-vous ou acceptez une demande entrante.');
    return true;
  };

  const abortHandshake = (message) => {
    stopHandshakeTimer();
    rememberHandshakeSid(activeHandshake?.sid ?? activeHandshake?.state?.sid);
    rememberHandshakeSid(sid);
    wipeHandshakeState(activeHandshake);
    activeHandshake = null;
    wipeCurrentKeys();
    sid?.fill(0);
    sid = null;
    role = 'auto';
    localInitiatesCurrentEpoch = false;
    resumeHandshakeAfterReconnect = false;
    resumeHandshakeWhenPeerOnline = false;
    setPhase('waitingHandshake', message);
  };

  const armHandshakeTimeout = () => {
    stopHandshakeTimer();
    handshakeTimer = unref(setTimeout(() => {
      handshakeTimer = null;
      if (closed || !activeHandshake) return;
      if (activeHandshake.role === 'initiator' && handshakeAttempts < handshakeMaxAttempts) {
        notice('HANDSHAKE_RETRY', 'Le handshake n’a pas reçu sa confirmation à temps : redémarrage avec un nouvel identifiant de session.', 'info');
        void launchInitiatorHandshake({ retry: true, reason: 'timeout' }).catch((error) => fail(error));
        return;
      }
      abortHandshake('Handshake expiré : aucune réponse valide du contact. Vous pouvez réessayer.');
      notice('HANDSHAKE_TIMEOUT', 'Handshake abandonné après expiration du délai. Les secrets éphémères ont été effacés.');
    }, handshakeTimeoutMs));
  };

  const launchInitiatorHandshake = async ({ retry = false, reason = 'manual' } = {}) => {
    if (closed) throw new Error('Session fermée.');
    stopHandshakeTimer();
    resumeHandshakeWhenPeerOnline = false;
    if (retry) {
      rememberHandshakeSid(activeHandshake?.sid ?? activeHandshake?.state?.sid);
      rememberHandshakeSid(sid);
      wipeHandshakeState(activeHandshake);
      activeHandshake = null;
      wipeCurrentKeys();
      sid?.fill(0);
      sid = null;
    } else {
      handshakeAttempts = 0;
    }
    if (handshakeAttempts >= handshakeMaxAttempts) {
      abortHandshake('Nombre maximal de tentatives de handshake atteint. Réessayez manuellement.');
      return false;
    }
    role = 'initiator';
    localInitiatesCurrentEpoch = true;
    resumeHandshakeAfterReconnect = false;
    const hello = initiatorHello({ me: identity, peer });
    activeHandshake = { role: 'initiator', state: hello.state, stage: 'await_response' };
    sid?.fill(0);
    sid = hello.state.sid.slice();
    handshakeAttempts += 1;
    setPhase('handshaking', retry
      ? `Nouvel essai de handshake (${handshakeAttempts}/${handshakeMaxAttempts}) après ${reason}.`
      : 'Demande envoyée ; attente de la validation du contact.');
    devlog({ kind: 'handshake', step: 'hs_hello', attempt: handshakeAttempts, eph: shortHash(hello.state.eA_pub) });
    armHandshakeTimeout();
    try {
      await transmit('hs_hello', hello.wire);
      return true;
    } catch (error) {
      if (error?.code === 'TRANSPORT_UNAVAILABLE') {
        suspendHandshakeForReconnect();
        notice('HANDSHAKE_TRANSPORT', 'Connexion interrompue pendant le handshake ; reprise automatique après reconnexion.');
        return false;
      }
      throw error;
    }
  };

  /** Lance le handshake à la demande de l’utilisateur (bouton « Connecter »). */
  const startHandshake = async () => {
    if (closed) throw new Error('Session fermée.');
    if (!['pending', 'waitingHandshake'].includes(phase) || rootKey || activeHandshake) {
      throw new Error('Une demande de connexion ou une session est déjà en cours.');
    }
    if (!['auto', 'responder', 'initiator'].includes(role)) throw new Error('Rôle de session invalide.');
    try {
      return await launchInitiatorHandshake();
    } catch (error) {
      if (error?.code === 'TRANSPORT_UNAVAILABLE') {
        suspendHandshakeForReconnect();
        notice('HANDSHAKE_TRANSPORT', 'Connexion interrompue pendant le handshake ; reprise automatique après reconnexion.');
        return false;
      }
      fail(error);
      throw error;
    }
  };

  const suspendHandshakeForReconnect = () => {
    if (!activeHandshake) return;
    const shouldResume = activeHandshake.role === 'initiator';
    stopHandshakeTimer();
    rememberHandshakeSid(activeHandshake?.sid ?? activeHandshake?.state?.sid);
    rememberHandshakeSid(sid);
    wipeHandshakeState(activeHandshake);
    activeHandshake = null;
    wipeCurrentKeys();
    sid?.fill(0);
    sid = null;
    role = 'auto';
    localInitiatesCurrentEpoch = false;
    resumeHandshakeAfterReconnect = autoResumeHandshake && shouldResume && handshakeAttempts < handshakeMaxAttempts;
    resumeHandshakeWhenPeerOnline = false;
    setPhase('waitingHandshake', shouldResume
      ? 'Transport interrompu pendant le handshake ; une nouvelle session sera créée après reconnexion.'
      : 'Transport interrompu pendant le handshake ; en attente d’une nouvelle demande du contact.');
  };

  const onTransportDisconnected = () => {
    if (closed) return;
    if (activeHandshake) suspendHandshakeForReconnect();
  };

  const onTransportReconnected = () => {
    if (closed || !resumeHandshakeAfterReconnect) return false;
    if (handshakeAttempts >= handshakeMaxAttempts) {
      abortHandshake('Nombre maximal de tentatives de handshake atteint après reconnexion.');
      notice('HANDSHAKE_RETRY_EXHAUSTED', 'Le handshake n’a pas pu être rétabli après plusieurs reconnexions.');
      return false;
    }
    void launchInitiatorHandshake({ retry: true, reason: 'reconnexion WebSocket' }).catch((error) => fail(error));
    return true;
  };

  const handshakeSidMatches = (frame, expectedSid) => {
    if (!expectedSid || typeof frame?.sid !== 'string') return false;
    let received;
    try { received = fromB64(frame.sid); } catch { return false; }
    try { return same(received, expectedSid); }
    finally { received.fill(0); }
  };

  /** Le serveur indique que le contact est injoignable : rien n'est détruit, on annule ou on diffère. */
  const onPeerUnreachable = () => {
    if (activeHandshake && !rootKey) {
      const wasInitiator = activeHandshake.role === 'initiator';
      abortHandshake('Le contact est hors ligne : la demande de connexion sera reprise à son retour.');
      resumeHandshakeWhenPeerOnline = autoResumeHandshake && wasInitiator && handshakeAttempts < handshakeMaxAttempts;
      return;
    }
    if (activeRotation) {
      const wasInitiator = activeRotation.role === 'initiator';
      abortRotation('Le contact est hors ligne : rotation différée jusqu’à son retour.');
      if (wasInitiator) pendingRotation = true;
      return;
    }
    notice('PEER_OFFLINE', 'Le contact est hors ligne : le handshake ou la rotation est différé. Les messages applicatifs peuvent être déposés dans la boîte chiffrée dès qu’une session E2E est prête.');
  };

  /**
   * Ouvre une session SANS que le contact soit en ligne (premier message vers un contact déconnecté).
   * `recipient` est le bundle public déjà vérifié du contact (signPub, xPub, kemPub).
   * La racine est dérivée de ses clés long terme (voir offline-init.js) ; l'en-tête SLM2 est joint
   * aux messages déposés dans la boîte serveur pour qu'il puisse reconstruire la même racine.
   */
  const startOffline = async ({ recipient } = {}) => {
    if (closed) throw new Error('Session fermée.');
    if (!['pending', 'waitingHandshake'].includes(phase) || rootKey || activeHandshake) {
      throw new Error('Une demande de connexion ou une session est déjà en cours.');
    }
    let init;
    try {
      init = createOfflineInit({ me: identity, recipient });
      role = 'initiator';
      localInitiatesCurrentEpoch = true;
      installRoot(init.root, init.sid, 0);
      offlineHeader = init.header;
      await persistCurrentState();
      devlog({ kind: 'handshake', step: 'offline_init', suite: HYBRID_SUITE });
      setPhase('keyReady', 'Session ouverte hors ligne : clés dérivées des clés publiques signées du contact. Les messages seront déposés dans sa boîte chiffrée.');
      return true;
    } catch (error) {
      fail(error);
      throw error;
    } finally {
      init?.sid.fill(0);
    }
  };

  /**
   * Reçoit une ouverture hors ligne trouvée dans la boîte serveur (header SLM2 + sid du message).
   * Refusée sans détruire quoi que ce soit si une session est déjà active ou si la signature est fausse.
   */
  const acceptOffline = async ({ header, sid: wireSid } = {}) => {
    if (closed || rootKey || activeHandshake || !['pending', 'waitingHandshake'].includes(phase)) return false;
    let headerBytes;
    let sidBytes;
    try {
      headerBytes = fromB64(header);
      sidBytes = typeof wireSid === 'string' ? fromB64(wireSid) : wireSid;
      if (headerBytes.length !== OFFLINE_HEADER_LENGTH) throw new Error('longueur');
      const result = acceptOfflineInit({ me: identity, sender: peer, header: headerBytes, sid: sidBytes });
      role = 'responder';
      localInitiatesCurrentEpoch = false;
      installRoot(result.root, sidBytes, 0);
    } catch (error) {
      reject(new RecoverableError('OFFLINE_INIT_INVALID', `Ouverture hors ligne rejetée : ${error.message}`));
      return false;
    } finally {
      headerBytes?.fill(0);
      if (sidBytes && sidBytes !== wireSid) sidBytes.fill(0);
    }
    await persistCurrentState();
    devlog({ kind: 'handshake', step: 'offline_accept', suite: HYBRID_SUITE });
    setPhase('secure', 'Session ouverte par le contact hors ligne : clés calculées à partir de sa signature vérifiée.');
    return true;
  };

  const sendInternal = async (text, control = false, messageId = null) => {
    if (!SEND_PHASES.has(phase) || !rootKey || !ratchet) {
      throw new Error('Aucune clé de session prête : terminez le handshake avant d’envoyer.');
    }
    if (typeof text !== 'string' || text.length === 0) throw new TypeError('Le message est vide.');
    const bytes = new TextEncoder().encode(text);
    const padded = padPlaintext(bytes); // lève RangeError si trop long, avant de consommer une clé
    // Pendant une rotation, l'envoi continue sous l'époque courante (guide §6.3, étape 1) ;
    // le pair accepte l'ancienne époque pendant 30 s après le changement.
    const keyInfo = nextSendKey(ratchet);
    try {
      // Persist the advanced chain BEFORE a ciphertext can leave this browser.
      // A reload can therefore never reuse a message key that may have been sent.
      await persistCurrentState();
      const metadata = { sid, epoch: keyInfo.epoch, counter: keyInfo.counter, rekey: false };
      const envelope = await encryptBytes(keyInfo.key, padded, metadata);
      devlog({
        kind: 'message', direction: 'sent', epoch: keyInfo.epoch, counter: keyInfo.counter,
        keyHash: shortHash(keyInfo.key), ctHash: shortHash(envelope.ct),
      });
      const stored = await transmit('message', { sid, epoch: keyInfo.epoch, counter: keyInfo.counter, ...envelope }, { messageId, text });
      if (!control) emit('sent', { text, epoch: keyInfo.epoch, counter: keyInfo.counter, mailboxId: stored?.id ?? null });
      maybeRotateByCounter();
      return { epoch: keyInfo.epoch, counter: keyInfo.counter, mailboxId: stored?.id ?? null };
    } finally {
      keyInfo.key.fill(0);
      padded.fill(0);
      bytes.fill(0);
    }
  };

  const sendText = async (text, options = {}) => {
    if (typeof text === 'string' && text.startsWith(CONTROL_PREFIX)) throw new TypeError('Message invalide : préfixe réservé.');
    return sendInternal(text, false, typeof options?.messageId === 'string' ? options.messageId : null);
  };

  /** Message de contrôle authentifié et chiffré (ex. « bye ») : invisible pour l'utilisateur, relayé comme un message ordinaire. */
  const sendControl = (kind) => {
    if (!CONTROL_KINDS.has(kind)) throw new TypeError('Type de contrôle inconnu.');
    return sendInternal(`${CONTROL_PREFIX}${kind}`, true);
  };

  const rotateNow = async (reason = 'manual') => {
    if (!READY_PHASES.has(phase) || !sid || !rootKey) throw new Error('Aucune session sécurisée à faire tourner.');
    if (activeRotation) throw new Error('Une rotation est déjà en cours.');
    if (epoch >= 0xffffffff) throw new Error('Nombre maximal d’époques atteint.');
    try {
      stopRotationTimer();
      pendingRotation = false;
      const nextEpoch = epoch + 1;
      const start = startRotation({ sid, epoch: nextEpoch, me: identity, peer });
      localInitiatesCurrentEpoch = true;
      activeRotation = { role: 'initiator', state: start.state, reason };
      armRotationTimeout();
      setPhase('rotating', `Demande de rotation envoyée pour l’époque ${nextEpoch}.`);
      devlog({ kind: 'rotation', step: 'rekey_init', epoch: nextEpoch, eph: shortHash(start.state.eph_pub), reason });
      await transmit('rekey_init', start.wire);
      return nextEpoch;
    } catch (error) {
      fail(error);
      throw error;
    }
  };

  const finishEpochSwitch = async (newRoot, newEpoch, reason) => {
    installRoot(newRoot, sid, newEpoch, { preservePrevious: true });
    offlineHeader = null; // une rotation n'aboutit que si le contact détient déjà la session
    lastRotationAt = Date.now();
    lastRotationReason = reason;
    setPhase('secure', `Rotation terminée ; époque ${epoch}.`);
    await persistCurrentState();
    devlog({ kind: 'rotation', step: 'done', epoch, reason });
    emit('rotation', { epoch, reason, at: lastRotationAt });
  };

  const handleMessage = async (frame, context = {}) => {
    if (!RECEIVE_PHASES.has(phase) || !ratchet || !sid) return false;
    const message = decodeMessage(frame);
    if (!sameSessionSid(message.sid, sid)) {
      throw new RecoverableError('OTHER_SESSION', 'Message provenant d’une autre session : rejeté.');
    }

    if (previousRatchet && Date.now() >= previousRatchetExpiresAt) wipePreviousRatchet();
    const targetRatchet = message.epoch === epoch
      ? ratchet
      : previousRatchet?.epoch === message.epoch ? previousRatchet : null;
    if (!targetRatchet) {
      if (message.epoch > epoch) {
        notice('RESYNC_REQUIRED', `Message d’une époque future (${message.epoch}, courante ${epoch}) : une rotation a été manquée, une nouvelle connexion est nécessaire.`);
      }
      throw new RecoverableError('EPOCH_UNEXPECTED', `Époque inattendue ou expirée : ${message.epoch} (époque courante ${epoch}).`);
    }

    // Ne jamais avancer la chaîne sur la base d’un ciphertext non authentifié :
    // travail sur une copie, validée uniquement après réussite de l'AEAD.
    const trial = cloneReceiveState(targetRatchet);
    let keyInfo;
    let committed = false;
    try {
      keyInfo = stepTo(trial, message.counter, { maxSkipped });
      const padded = await decryptBytes(keyInfo.key, message.ct, message.nonce, {
        sid: message.sid, epoch: message.epoch, counter: message.counter, rekey: false,
      });
      let text;
      try {
        text = new TextDecoder('utf-8', { fatal: true }).decode(unpadPlaintext(padded));
      } finally {
        padded.fill(0);
      }
      // La fenêtre de 30 s peut expirer pendant l'AEAD asynchrone : ne jamais valider après l'échéance.
      if (targetRatchet !== ratchet
        && (targetRatchet !== previousRatchet || Date.now() >= previousRatchetExpiresAt)) {
        throw new RecoverableError('EPOCH_EXPIRED', 'Fenêtre de réception de l’ancienne époque expirée.');
      }
      devlog({
        kind: 'message', direction: 'received', epoch: message.epoch, counter: message.counter,
        keyHash: shortHash(keyInfo.key), ctHash: shortHash(message.ct),
      });
      // Persist the authenticated plaintext in the client's encrypted history BEFORE
      // advancing the receive ratchet. If local persistence fails, the mailbox row
      // remains unacknowledged and the same ciphertext can safely be retried.
      const isControl = text.startsWith(CONTROL_PREFIX);
      // Un message authentifié du contact prouve qu'il a ouvert la session : l'en-tête hors ligne est inutile.
      if (targetRatchet === ratchet) offlineHeader = null;
      await onIncomingPrepared({
        text, epoch: message.epoch, counter: message.counter, from: frame.from,
        sid: frame.sid, control: isControl,
      }, context);
      // Persist the trial receive chain before acknowledging the mailbox row.
      await persistCurrentState({ targetRatchet, receiveState: trial, mailboxId: context.mailboxId ?? null });
      commitReceiveState(targetRatchet, trial);
      committed = true;
      if (text.startsWith(CONTROL_PREFIX)) {
        const kind = text.slice(CONTROL_PREFIX.length);
        if (CONTROL_KINDS.has(kind)) emit('control', { kind, epoch: message.epoch, counter: message.counter, mailboxId: context.mailboxId ?? null });
        else notice('BAD_CONTROL', 'Message de contrôle inconnu ignoré.');
      } else {
        emit('message', { text, epoch: message.epoch, counter: message.counter, from: frame.from, sid: frame.sid, mailboxId: context.mailboxId ?? null });
      }
      if (targetRatchet === ratchet) maybeRotateByCounter();
      return true;
    } catch (error) {
      if (error instanceof RecoverableError) throw error;
      const code = /REPLAY_DETECTED/.test(error.message) ? 'REPLAY_DETECTED'
        : /MESSAGE_GAP_TOO_LARGE/.test(error.message) ? 'MESSAGE_GAP_TOO_LARGE'
          : /AEAD/.test(error.message) ? 'AEAD_FAILED' : 'MESSAGE_REJECTED';
      throw new RecoverableError(code, `Message rejeté (${code}) : ${error.message}`);
    } finally {
      if (!committed) discardReceiveState(trial);
      keyInfo?.key.fill(0);
    }
  };

  const handleFrame = async (frame, context = {}) => {
    if (closed || phase === 'failed') return false;
    try {
      if (!frame || typeof frame.type !== 'string') throw new Error('Trame WebSocket invalide.');
      if (frame.type === 'auth_ok') return true;
      if (frame.type === 'presence') {
        if (frame.user === peerName && typeof frame.online === 'boolean') {
          if (frame.online && resumeHandshakeWhenPeerOnline && phase === 'waitingHandshake') {
            resumeHandshakeWhenPeerOnline = false;
            void launchInitiatorHandshake({ retry: true, reason: 'retour du contact en ligne' }).catch((error) => fail(error));
          }
          if (frame.online && pendingRotation && READY_PHASES.has(phase) && !activeRotation) {
            pendingRotation = false;
            notice('ROTATION_RETRY', 'Le contact est de retour : relance de la rotation différée.', 'info');
            void rotateNow('deferred').catch(() => {});
          }
        }
        return true;
      }
      if (frame.type === 'error' || frame.type === 'ERROR') {
        // Erreur du serveur (PEER_OFFLINE, NOT_FOUND, BAD_REQUEST…) : jamais fatale pour la session.
        notice(frame.code || 'SERVER_ERROR', frame.message || 'Le serveur a rejeté la trame.');
        if (frame.code === 'PEER_OFFLINE') onPeerUnreachable();
        return true;
      }
      if (frame.from && frame.from !== peerName) return false;
      if (frame.to && localName && frame.to !== localName) return false;

      if (frame.type === 'hs_hello') {
        if (rootKey || activeHandshake?.role === 'responder') return false;
        if (typeof frame.sid !== 'string' || retiredHandshakeSids.has(frame.sid)) return false;

        // If both peers initiated, the smaller username keeps its own SID.
        // The loser verifies the competing hello BEFORE wiping its local attempt;
        // malformed or unrelated messages therefore cannot terminate that attempt.
        if (activeHandshake?.role === 'initiator') {
          if (!localName || localName === peerName || localName < peerName) return false;
        }

        let hello;
        let result;
        try {
          hello = fromWire(frame, HS_FIELDS.hs_hello);
          result = responderOnHello({ me: identity, peer, hello });
        } catch (error) {
          if (activeHandshake?.role === 'initiator') {
            reject(new RecoverableError('HS_HELLO_IGNORED', `Hello d’un autre échange ignoré : ${error.message}`));
            return false;
          }
          throw error;
        }

        if (activeHandshake?.role === 'initiator') {
          rememberHandshakeSid(activeHandshake.state?.sid ?? sid);
          stopHandshakeTimer();
          wipeHandshakeState(activeHandshake);
          activeHandshake = null;
          handshakeAttempts = 0;
          localInitiatesCurrentEpoch = false;
          sid?.fill(0);
          sid = null;
          role = 'auto';
        }
        if (!['auto', 'responder'].includes(role)) {
          wipeHandshakeState({ state: result.state });
          return false;
        }
        role = 'responder';
        localInitiatesCurrentEpoch = false;
        handshakeAttempts = 0;
        activeHandshake = { role: 'responder', state: result.state, stage: 'await_finish' };
        sid?.fill(0);
        sid = result.state.sid.slice();
        setPhase('handshaking', 'Demande de connexion vérifiée ; réponse envoyée.');
        devlog({ kind: 'handshake', step: 'hs_response', eph: shortHash(result.state.eB_pub) });
        armHandshakeTimeout();
        await transmit('hs_response', result.wire);
        return true;
      }

      if (frame.type === 'hs_response') {
        if (role !== 'initiator' || activeHandshake?.role !== 'initiator'
          || activeHandshake.stage !== 'await_response'
          || !handshakeSidMatches(frame, activeHandshake.state.sid)) return false;
        const response = fromWire(frame, HS_FIELDS.hs_response);
        const result = initiatorOnResponse({ me: identity, peer, state: activeHandshake.state, resp: response });
        const completedSid = activeHandshake.state.sid.slice();
        wipeHandshakeState(activeHandshake);
        activeHandshake = { role: 'initiator', state: null, sid: completedSid.slice(), stage: 'await_confirm' };
        installRoot(result.root, completedSid, 0);
        localInitiatesCurrentEpoch = true;
        setPhase('confirming', 'Clé dérivée ; attente de la confirmation authentifiée du répondant.');
        armHandshakeTimeout();
        devlog({ kind: 'handshake', step: 'hs_finish', suite: HYBRID_SUITE });
        try {
          await transmit('hs_finish', result.wire);
          return true;
        } finally {
          // toWire() has copied these values to Base64 strings before send(); clear
          // the short-lived wire buffers without touching the installed root key.
          result.wire.sid?.fill(0);
          result.wire.ct?.fill(0);
          result.wire.sigA2?.fill(0);
          completedSid.fill(0);
        }
      }

      if (frame.type === 'hs_finish') {
        if (role !== 'responder' || activeHandshake?.role !== 'responder'
          || activeHandshake.stage !== 'await_finish'
          || !handshakeSidMatches(frame, activeHandshake.state.sid)) return false;
        const finish = fromWire(frame, HS_FIELDS.hs_finish);
        const result = responderOnFinish({ me: identity, peer, state: activeHandshake.state, fin: finish });
        const completedSid = activeHandshake.state.sid.slice();
        stopHandshakeTimer();
        wipeHandshakeState(activeHandshake);
        activeHandshake = { role: 'responder', state: null, sid: completedSid.slice(), stage: 'sending_confirm' };
        installRoot(result.root, completedSid, 0);
        localInitiatesCurrentEpoch = false;
        setPhase('confirming', 'hs_finish vérifié ; installation de la racine et confirmation du handshake.');
        armHandshakeTimeout();
        await persistCurrentState();
        if (closed || activeHandshake?.role !== 'responder' || activeHandshake.stage !== 'sending_confirm' || !rootKey || !sid) {
          completedSid.fill(0);
          return false;
        }
        const proof = createHandshakeConfirmation(rootKey, sid);
        try { await transmit('hs_confirm', { sid, proof }); }
        finally { proof.fill(0); }
        // The transport may have disconnected while send() was pending. In that case
        // onTransportDisconnected already wiped this attempt; never revive it here.
        if (closed || activeHandshake?.role !== 'responder'
          || activeHandshake.stage !== 'sending_confirm' || !rootKey || !sid
          || !same(activeHandshake.sid, completedSid)) {
          completedSid.fill(0);
          return false;
        }
        stopHandshakeTimer();
        rememberHandshakeSid(activeHandshake.sid);
        activeHandshake.sid.fill(0);
        activeHandshake = null;
        handshakeAttempts = 0;
        devlog({ kind: 'handshake', step: 'hs_confirm', suite: HYBRID_SUITE });
        setPhase('secure', 'hs_finish vérifié et hs_confirm envoyé ; session sécurisée.');
        completedSid.fill(0);
        return true;
      }

      if (frame.type === 'hs_confirm') {
        if (role !== 'initiator' || activeHandshake?.role !== 'initiator'
          || activeHandshake.stage !== 'await_confirm' || !rootKey || !sid
          || !handshakeSidMatches(frame, activeHandshake.sid)) return false;
        const confirmation = fromWire(frame, HS_FIELDS.hs_confirm);
        const valid = verifyHandshakeConfirmation(rootKey, sid, confirmation.proof);
        confirmation.proof.fill(0);
        if (!valid) throw new Error('Confirmation hs_confirm invalide : la racine de session ne correspond pas.');
        await persistCurrentState();
        // A close event can wipe this in-flight confirmation during IndexedDB I/O.
        if (closed || activeHandshake?.role !== 'initiator'
          || activeHandshake.stage !== 'await_confirm' || !rootKey || !sid) return false;
        stopHandshakeTimer();
        rememberHandshakeSid(activeHandshake.sid);
        activeHandshake.sid.fill(0);
        activeHandshake = null;
        handshakeAttempts = 0;
        devlog({ kind: 'handshake', step: 'confirmed', suite: HYBRID_SUITE });
        setPhase('keyReady', 'hs_confirm vérifié ; les deux participants ont confirmé la même clé racine.');
        return true;
      }

      if (frame.type === 'message') return await handleMessage(frame, context);

      if (frame.type === 'rekey_init') {
        if (!['keyReady', 'secure', 'rotating'].includes(phase) || !sid) {
          throw new RecoverableError('REKEY_NOT_READY', 'Rotation reçue alors que la session n’est pas prête : ignorée.');
        }
        // Résolution déterministe des rotations lancées simultanément : le nom
        // lexicographiquement le plus petit conserve son initiative.
        if (activeRotation?.role === 'initiator') {
          if (!localName || localName === peerName) {
            throw new RecoverableError('REKEY_TIE', 'Rotation simultanée : impossible de départager les initiateurs.');
          }
          if (localName < peerName) return true; // notre rekey_init reste prioritaire
          wipeRotationState(activeRotation.state);
          activeRotation = null; // adopter la demande prioritaire du pair
        } else if (activeRotation) {
          throw new RecoverableError('REKEY_BUSY', 'Une autre rotation est déjà en cours : demande ignorée.');
        }
        const init = parseRekey(frame, REKEY_FIELDS.rekey_init);
        if (!sameSessionSid(init.sid, sid)) {
          throw new RecoverableError('REKEY_SID', 'rekey_init d’une autre session : ignoré.');
        }
        if (init.epoch > epoch + 1) {
          notice('RESYNC_REQUIRED', `Rotation vers l’époque ${init.epoch} reçue alors que l’époque courante est ${epoch} : une rotation a été manquée, une nouvelle connexion est nécessaire.`);
          throw new RecoverableError('EPOCH_UNEXPECTED', 'Époque de rotation trop avancée : ignorée.');
        }
        if (init.epoch !== epoch + 1) {
          throw new RecoverableError('REKEY_REPLAY', 'rekey_init ancien (rejeu) : ignoré.');
        }
        let result;
        try {
          result = respondToRotation({ me: identity, peer, init });
        } catch (error) {
          throw new RecoverableError('REKEY_INVALID', `rekey_init rejeté : ${error.message}`);
        }
        localInitiatesCurrentEpoch = false;
        activeRotation = { role: 'responder', state: result.state, reason: 'peer' };
        armRotationTimeout();
        setPhase('rotating', `Réponse de rotation envoyée pour l’époque ${init.epoch}.`);
        devlog({ kind: 'rotation', step: 'rekey_response', epoch: init.epoch, eph: shortHash(result.state.eph_pub) });
        await transmit('rekey_response', result.wire);
        return true;
      }

      if (frame.type === 'rekey_response') {
        if (activeRotation?.role !== 'initiator') return false;
        const response = parseRekey(frame, REKEY_FIELDS.rekey_response);
        const active = activeRotation;
        let result;
        try {
          result = finishRotation({ me: identity, peer, state: active.state, response, rootKey });
        } catch (error) {
          abortRotation('Réponse de rotation invalide ignorée : l’époque courante reste active.');
          throw new RecoverableError('REKEY_INVALID', `rekey_response rejeté : ${error.message}`);
        }
        await transmit('rekey_finish', result.wire);
        wipeRotationState(active.state);
        activeRotation = null;
        stopRotationTimeout();
        localInitiatesCurrentEpoch = true;
        await finishEpochSwitch(result.root, response.epoch, active.reason ?? 'manual');
        return true;
      }

      if (frame.type === 'rekey_finish') {
        if (activeRotation?.role !== 'responder') return false;
        const finish = parseRekey(frame, REKEY_FIELDS.rekey_finish);
        const active = activeRotation;
        let result;
        try {
          result = completeRotation({ me: identity, peer, state: active.state, finish, rootKey });
        } catch (error) {
          abortRotation('Fin de rotation invalide ignorée : l’époque courante reste active.');
          throw new RecoverableError('REKEY_INVALID', `rekey_finish rejeté : ${error.message}`);
        }
        wipeRotationState(active.state);
        activeRotation = null;
        stopRotationTimeout();
        localInitiatesCurrentEpoch = false;
        await finishEpochSwitch(result.root, finish.epoch, 'peer');
        return true;
      }

      return false;
    } catch (error) {
      if (error?.code === 'TRANSPORT_UNAVAILABLE') {
        suspendHandshakeForReconnect();
        notice('HANDSHAKE_TRANSPORT', 'Transport perdu pendant le handshake ; les secrets éphémères ont été effacés et une nouvelle session sera utilisée.');
        return false;
      }
      if (error instanceof RecoverableError) {
        reject(error);
        // Une rotation concurrente abandonnée (départage perdu puis trame invalide) ne doit pas laisser la phase bloquée.
        if (phase === 'rotating' && !activeRotation) {
          stopRotationTimeout();
          setPhase('secure', 'Rotation ignorée : l’époque courante reste active.');
        }
        return false;
      }
      fail(error);
      return false;
    }
  };


  /** Restores a prior ratchet snapshot authenticated by the local IndexedDB keystore. */
  const restore = async (snapshot) => {
    if (closed || !['pending', 'waitingHandshake'].includes(phase) || rootKey || activeHandshake) {
      throw new Error('La session ne peut pas être restaurée dans son état actuel.');
    }
    if (!snapshot || snapshot.v !== 1 || !['initiator', 'responder'].includes(snapshot.role)
      || !Number.isInteger(snapshot.epoch) || snapshot.epoch < 0 || snapshot.epoch > 0x7fffffff
      || typeof snapshot.localInitiatesCurrentEpoch !== 'boolean') {
      throw new Error('Snapshot de session invalide ou incompatible.');
    }
    const restoredSid = decodeSnapshotBytes(snapshot.sid, 16, 'sid');
    if ((restoredSid[6] >> 4) !== 4 || (restoredSid[8] >> 6) !== 0b10) {
      restoredSid.fill(0);
      throw new Error('Le snapshot ne contient pas un UUID v4 valide.');
    }
    let restoredRoot;
    let restoredRatchet;
    let restoredPrevious = null;
    try {
      restoredRoot = decodeSnapshotBytes(snapshot.rootKey, 32, 'clé racine');
      restoredRatchet = restoreRatchet(snapshot.ratchet, restoredSid, snapshot.epoch);
      if (snapshot.previousRatchet && Number.isFinite(snapshot.previousRatchetExpiresAt)
        && snapshot.previousRatchetExpiresAt > Date.now()) {
        restoredPrevious = restoreRatchet(snapshot.previousRatchet, restoredSid, snapshot.previousRatchet.epoch);
      }
      if (snapshot.lastMailboxId !== undefined && snapshot.lastMailboxId !== null
        && (typeof snapshot.lastMailboxId !== 'string' || !/^[1-9][0-9]{0,18}$/.test(snapshot.lastMailboxId))) {
        throw new Error('Identifiant de boîte invalide dans le snapshot de session.');
      }
      const restoredRole = snapshot.role;
      const restoredPolicy = normalizePolicy({}, snapshot.rotationPolicy ?? {});
      wipeCurrentKeys();
      sid = restoredSid;
      rootKey = restoredRoot;
      ratchet = restoredRatchet;
      previousRatchet = restoredPrevious;
      previousRatchetExpiresAt = restoredPrevious ? snapshot.previousRatchetExpiresAt : 0;
      role = restoredRole;
      epoch = snapshot.epoch;
      localInitiatesCurrentEpoch = snapshot.localInitiatesCurrentEpoch;
      rotationPolicy = restoredPolicy;
      if (previousRatchet) {
        previousRatchetTimer = unref(setTimeout(wipePreviousRatchet, Math.max(0, previousRatchetExpiresAt - Date.now())));
      }
      lastMailboxId = snapshot.lastMailboxId ?? null;
      offlineHeader = isOfflineHeaderB64(snapshot.offlineHeader) ? fromB64(snapshot.offlineHeader) : null;
      epochStartedAt = Number.isFinite(snapshot.savedAt) ? snapshot.savedAt : Date.now();
      setPhase('secure', `Session E2E restaurée (époque ${epoch}) depuis le stockage local chiffré.`);
      devlog({ kind: 'session', step: 'restored', epoch });
      return true;
    } catch (error) {
      restoredSid.fill(0);
      restoredRoot?.fill(0);
      wipeRatchet(restoredRatchet);
      wipeRatchet(restoredPrevious);
      throw error;
    }
  };

  const setRotationPolicy = (patch) => {
    rotationPolicy = normalizePolicy(rotationPolicy, patch);
    if (READY_PHASES.has(phase)) scheduleRotationTimer();
    emit('policy', { ...rotationPolicy });
    maybeRotateByCounter();
    return { ...rotationPolicy };
  };

  const hasProcessedMessage = (messageEpoch, counter) => {
    if (!Number.isInteger(messageEpoch) || !Number.isInteger(counter) || counter < 0) return false;
    const target = ratchet?.epoch === messageEpoch
      ? ratchet
      : previousRatchet?.epoch === messageEpoch ? previousRatchet : null;
    return Boolean(target && counter < target.receiveCounter && !target.skipped?.has(counter));
  };

  const getInfo = () => ({
    phase,
    epoch,
    suite: HYBRID_SUITE,
    pq: Boolean(rootKey),
    policy: { ...rotationPolicy },
    epochStartedAt,
    lastRotationAt,
    lastRotationReason,
    nextRotationAt,
    drivesIntervalRotation: localInitiatesCurrentEpoch,
    messagesInEpoch: ratchet ? ratchet.sendCounter + ratchet.receiveCounter : 0,
    pendingRotation,
    anomalies,
  });

  const close = () => {
    if (closed) return;
    closed = true;
    stopRotationTimer();
    stopRotationTimeout();
    stopHandshakeTimer();
    wipeHandshakeState(activeHandshake);
    activeHandshake = null;
    wipeRotationState(activeRotation?.state);
    activeRotation = null;
    wipeCurrentKeys();
    if (sid) sid.fill(0);
    sid = null;
    setPhase('closed', 'Session fermée ; les secrets accessibles ont été effacés au mieux.');
    listeners.clear();
  };

  return {
    open,
    restore,
    exportState: () => buildSnapshot(),
    startHandshake,
    startOffline,
    acceptOffline,
    handleFrame,
    onTransportDisconnected,
    onTransportReconnected,
    sendText,
    sendControl,
    rotateNow,
    setRotationPolicy,
    close,
    on,
    getInfo,
    // True uniquement après sauvegarde réussie du snapshot qui a avancé le ratchet.
    hasProcessedMailboxMessage: (id) => typeof id === 'string' && id.length > 0 && id === lastMailboxId,
    hasProcessedMessage,
    getState: () => ({ phase, epoch, sid: sid?.slice() ?? null, offline: Boolean(offlineHeader) }),
  };
}

function sameSessionSid(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
