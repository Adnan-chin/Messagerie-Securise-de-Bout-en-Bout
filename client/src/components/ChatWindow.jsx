import { useCallback, useEffect, useRef, useState } from 'react';
import { bytesToUuid, fromB64, toB64, uuidToBytes } from '../crypto/encoding.js';
import { verifyBundle } from '../crypto/signatures.js';
import { getUnlockedIdentity } from '../crypto/identity-cache.js';
import { canSendSessionDeparture, sendSessionDeparture } from '../services/session-departure.js';
import { clearPreviousSecureSession, getIncomingHandshakeAction, hasPreviousSecureSession, markPreviousSecureSession } from '../services/session-resume.js';
import { canFlushOutbox, createPendingOutgoingMessage, getOutboxStatusLabel } from '../services/message-outbox.js';
import { identityMaterial, safetyNumber } from '../crypto/fingerprint.js';
import { createSession } from '../crypto/session.js';
import { getDefaultWebSocketUrl } from '../services/socket.js';
import { connectResilient } from '../services/resilient-socket.js';
import { acknowledgeMailboxMessages, fetchMailboxMessages, getPublicBundle, refreshAccessToken, storeMailboxMessage } from '../services/api.js';
import { avatarStyle } from './avatar.js';
import { isOfflineHeaderB64 } from '../crypto/offline-init.js';
import { acceptChangedPin, evaluatePin, setVerified } from '../services/contact-pins.js';
import { describeKeyVersion } from '../services/key-version.js';
import { clearHistory, loadHistory, saveHistory } from '../services/chat-history.js';
import { clearOutgoingEnvelopes, clearSessionState, deleteOutgoingEnvelope, deletePendingMessage, loadOutgoingEnvelopes, loadPendingMessages, loadSessionState, saveOutgoingEnvelope, savePendingMessage, saveSessionState } from '../crypto/keystore.js';
import { DEMO_MODE, DEV_JOURNAL, PEER_ABSENCE_TIMEOUT_MS } from '../config.js';
import SecurityPanel from './SecurityPanel.jsx';
import SystemMessage from './SystemMessage.jsx';
import DemoPanel from './DemoPanel.jsx';
import './ChatWindow.css';

// false : aucun handshake lancé automatiquement (retour du contact, message en attente).
// Les messages vers un contact sans session partent par la session hors ligne ; le handshake
// interactif ne démarre que sur clic sur « Se connecter ».
const AUTO_HANDSHAKE = false;

const STATUS = {
  idle: { title: 'Non connecté', tone: 'neutral' },
  connecting: { title: 'Connexion en cours', tone: 'neutral' },
  waitingHandshake: { title: 'Prêt à se connecter', tone: 'pending' },
  handshaking: { title: 'Handshake en cours', tone: 'pending' },
  confirming: { title: 'Confirmation des clés', tone: 'pending' },
  keyReady: { title: 'Session sécurisée', tone: 'success' },
  secure: { title: 'Session sécurisée', tone: 'success' },
  rotating: { title: 'Rotation des clés', tone: 'pending' },
  failed: { title: 'Session échouée', tone: 'danger' },
  error: { title: 'Erreur', tone: 'danger' },
  closed: { title: 'Déconnecté', tone: 'neutral' },
};

const ROTATION_LABELS = {
  manual: 'manuel',
  interval: 'automatique, intervalle',
  counter: 'automatique, compteur',
  deferred: 'relancé après absence du contact',
  peer: 'demandé par le contact',
};

function decodeBundleValue(value, field) {
  if (value instanceof Uint8Array) return value;
  if (typeof value !== 'string') throw new Error(`Clé publique invalide : champ ${field} manquant.`);
  try { return fromB64(value); } catch { throw new Error(`Encodage Base64 invalide pour ${field}.`); }
}

function normalizeBundle(json, username) {
  const bundle = json?.bundle ?? json?.keys ?? json;
  const result = {
    username,
    signPub: decodeBundleValue(bundle?.signPub ?? bundle?.sign_pub, 'sign_pub'),
    xPub: decodeBundleValue(bundle?.xPub ?? bundle?.x25519_pub ?? bundle?.x25519Pub, 'x25519_pub'),
    kemPub: decodeBundleValue(bundle?.kemPub ?? bundle?.kem_pub, 'kem_pub'),
    bundleSig: decodeBundleValue(bundle?.bundleSig ?? bundle?.bundle_sig, 'bundle_sig'),
    // Affichage seulement (« a récupéré son compte ») : jamais utilisé pour accepter une clé.
    keyVersion: json?.key_version ?? bundle?.key_version ?? bundle?.keyVersion,
  };
  if (!verifyBundle(result)) throw new Error('Signature du bundle invalide. Le handshake a été annulé.');
  return result;
}

function waitForOpen(ws) {
  if (ws.readyState === WebSocket.OPEN) return Promise.resolve();
  return new Promise((resolve, reject) => {
    const clean = () => {
      ws.removeEventListener('open', onOpen);
      ws.removeEventListener('error', onError);
      ws.removeEventListener('close', onClose);
    };
    const onOpen = () => { clean(); resolve(); };
    const onError = () => { clean(); reject(new Error('Connexion WebSocket impossible.')); };
    const onClose = () => { clean(); reject(new Error('WebSocket fermé avant son ouverture.')); };
    ws.addEventListener('open', onOpen, { once: true });
    ws.addEventListener('error', onError, { once: true });
    ws.addEventListener('close', onClose, { once: true });
  });
}

function sidToUuid(value) {
  const bytes = fromB64(value);
  try { return bytesToUuid(bytes); } finally { bytes.fill(0); }
}

async function withMailboxTokenRefresh(action, { tokenRef, apiBase, onRefresh }) {
  try {
    return await action(tokenRef.current);
  } catch (error) {
    if (error?.status !== 401) throw error;
    const refreshed = await refreshAccessToken({ baseUrl: apiBase });
    tokenRef.current = refreshed.token;
    onRefresh?.(refreshed);
    return action(refreshed.token);
  }
}

export default function ChatWindow({
  currentUser,
  peer,
  token,
  tabId,
  onAccessTokenRefreshed = () => {},
  initialHandshake = null,
  onInitialHandshakeProcessed = () => {},
  apiBase = '',
  socketUrl = getDefaultWebSocketUrl(),
  peerOnline,
  lifecycleRef,
}) {
  const [status, setStatus] = useState('idle');
  const [lock, setLock] = useState('pending');
  const [detail, setDetail] = useState('Initialisation du canal authentifié…');
  const [safety, setSafety] = useState('');
  const [pin, setPin] = useState(null);
  const [pinAlert, setPinAlert] = useState(null);
  // Avertissement lié à key_version (contact ayant récupéré son compte, retour en arrière…).
  const [keyNotice, setKeyNotice] = useState(null);
  const [events, setEvents] = useState([]);
  const [journal, setJournal] = useState([]);
  const [demoRows, setDemoRows] = useState([]);
  const [notices, setNotices] = useState([]);
  const [resyncNeeded, setResyncNeeded] = useState(false);
  const [messages, setMessages] = useState([]);
  const [draft, setDraft] = useState('');
  const [outbox, setOutbox] = useState([]);
  const [busy, setBusy] = useState(false);
  const [sessionReady, setSessionReady] = useState(false);
  const [info, setInfo] = useState(null);
  const [transport, setTransport] = useState('connecting');
  const [pendingIncoming, setPendingIncoming] = useState(null);
  const [absentSince, setAbsentSince] = useState(null);
  const [resumePending, setResumePending] = useState(false);
  const [tick, setTick] = useState(() => Date.now());
  const sessionRef = useRef(null);
  const messageListRef = useRef(null);
  const socketRef = useRef(null);
  const busyRef = useRef(false);
  const generationRef = useRef(0);
  const handshakeTimerRef = useRef(null);
  const tokenRef = useRef(token);
  const bundleRef = useRef(null);
  const acceptedPinRef = useRef(null);
  const keyInfoRef = useRef(new Map());
  const systemCounterRef = useRef(0);
  const uidRef = useRef(0);
  const nextId = (prefix) => `${prefix}-${Date.now()}-${++uidRef.current}`;
  const messagesRef = useRef([]);
  const dispatchingOutboxRef = useRef(false);
  const mailboxDrainRef = useRef(null);
  const mailboxDrainInFlightRef = useRef(false);
  const conflictNoticeRef = useRef(false);
  const mailboxPersistedRef = useRef(new Map());
  const outboxFlushSignatureRef = useRef('');
  const sendingOutboxRef = useRef(null);
  const peerOnlineRef = useRef(peerOnline);
  const prevOnlineRef = useRef(peerOnline);
  const firstStartRef = useRef(true);
  const endedRef = useRef(false);
  const departureSentRef = useRef(false);
  const departurePromiseRef = useRef(null);
  const startRef = useRef(null);
  const restartHelloRef = useRef(null);
  const initialHandshakeRef = useRef(initialHandshake);
  const processedCallbackRef = useRef(onInitialHandshakeProcessed);
  const tokenRefreshCallbackRef = useRef(onAccessTokenRefreshed);
  // Keep the async connection routine stable while still seeing the latest props.
  // Le jeton peut être renouvelé par App sans redémarrer la session E2E : on ne le lit que via la ref.
  useEffect(() => {
    initialHandshakeRef.current = initialHandshake;
    processedCallbackRef.current = onInitialHandshakeProcessed;
    tokenRefreshCallbackRef.current = onAccessTokenRefreshed;
    tokenRef.current = token;
  }, [initialHandshake, onInitialHandshakeProcessed, onAccessTokenRefreshed, token]);
  useEffect(() => { messagesRef.current = messages; }, [messages]);

  const addEvent = useCallback((message) => {
    const timestamp = new Date().toLocaleTimeString();
    setEvents((previous) => [...previous.slice(-39), `${timestamp} — ${message}`]);
  }, []);

  const addSystemMessage = useCallback((text) => {
    systemCounterRef.current += 1;
    const next = [...messagesRef.current, { kind: 'system', id: `sys-${Date.now()}-${systemCounterRef.current}`, text, at: Date.now() }];
    messagesRef.current = next;
    setMessages(next);
  }, []);

  const refreshInfo = useCallback(() => {
    setInfo(sessionRef.current ? sessionRef.current.getInfo() : null);
  }, []);

  /**
   * Ferme la session locale. Avec `notify`, un message « bye » chiffré est d'abord envoyé au contact
   * (le serveur ne relaie pas de trame de fermeture : on utilise un message authentifié ordinaire).
   */
  const detachSession = useCallback((notify = false) => {
    generationRef.current += 1;
    if (handshakeTimerRef.current) clearTimeout(handshakeTimerRef.current);
    handshakeTimerRef.current = null;
    const session = sessionRef.current;
    const socket = socketRef.current;
    sessionRef.current = null;
    socketRef.current = null;
    busyRef.current = false;
    const ready = session && ['secure', 'rotating', 'keyReady'].includes(session.getState().phase);
    if (notify && ready && socket) {
      // Le départ volontaire est notifié ici ; le rechargement de page ne doit pas envoyer « bye ». 
      const departure = departureSentRef.current
        ? departurePromiseRef.current ?? Promise.resolve(false)
        : (() => {
          if (!canSendSessionDeparture(session, socket)) return Promise.resolve(false);
          departureSentRef.current = true;
          departurePromiseRef.current = sendSessionDeparture(session, socket);
          return departurePromiseRef.current;
        })();
      const timeout = new Promise((resolve) => { setTimeout(resolve, 1500); });
      void Promise.race([departure, timeout]).finally(() => { session.close(); socket.close(); });
      return;
    }
    session?.close();
    socket?.close();
  }, []);

  /** Fin de conversation décidée localement ou par le contact : clés effacées, historique supprimé. */
  const closeLocally = useCallback((reason, { clear = true, preserveResumeMarker = false } = {}) => {
    endedRef.current = true;
    if (!preserveResumeMarker) clearPreviousSecureSession({ owner: currentUser, peer });
    void clearSessionState(currentUser, peer).catch(() => {});
    void clearOutgoingEnvelopes(currentUser, peer).catch(() => {});
    setResumePending(preserveResumeMarker);
    detachSession(false);
    setSessionReady(false);
    setBusy(false);
    setPendingIncoming(null);
    setAbsentSince(null);
    setStatus('closed');
    setLock('failed');
    setInfo(null);
    setDetail(reason);
    if (clear) clearHistory(currentUser, peer);
    // Le canal est rouvert (sans clés de session) pour pouvoir recevoir une nouvelle demande du contact.
    setTimeout(() => { void startRef.current?.({ keepCurrent: true }); }, 0);
  }, [currentUser, detachSession, peer]);

  /** Erreur fatale (échec cryptographique du handshake, identité absente…) : la session est détruite. */
  const fail = useCallback((error) => {
    generationRef.current += 1;
    if (handshakeTimerRef.current) clearTimeout(handshakeTimerRef.current);
    handshakeTimerRef.current = null;
    const activeSession = sessionRef.current;
    sessionRef.current = null;
    activeSession?.close();
    const activeSocket = socketRef.current;
    socketRef.current = null;
    activeSocket?.close();
    busyRef.current = false;
    setBusy(false);
    setPendingIncoming(null);
    setSessionReady(false);
    setLock('failed');
    setInfo(null);
    const message = error instanceof Error ? error.message : 'Une erreur inattendue est survenue.';
    setStatus('error');
    setDetail(message);
    addEvent(`Erreur : ${message}`);
  }, [addEvent]);

  /** Erreur non fatale : on l'affiche, la session et ses clés restent intactes. */
  const softError = useCallback((error) => {
    const message = error instanceof Error ? error.message : String(error);
    addEvent(`Avertissement : ${message}`);
    setNotices((previous) => [...previous.slice(-3), message]);
  }, [addEvent]);

  const start = useCallback(async ({ keepCurrent = false } = {}) => {
    // In React StrictMode, a first effect may be cleaned up while the identity is
    // still loading. Permit a fresh attempt when no live session exists.
    if (busyRef.current && sessionRef.current) return;
    const attempt = ++generationRef.current;
    const acceptedHello = restartHelloRef.current ?? initialHandshakeRef.current;
    restartHelloRef.current = null;
    busyRef.current = true;
    setSessionReady(false);
    setBusy(true);
    setStatus('connecting');
    setLock('pending');
    setTransport('connecting');
    setDetail('Chargement de l’identité locale et vérification du bundle signé…');
    setSafety('');
    setPin(null);
    setPinAlert(null);
    setEvents([]);
    setJournal([]);
    setDemoRows([]);
    setNotices([]);
    setResyncNeeded(false);
    endedRef.current = false;
    setInfo(null);
    setPendingIncoming(null);
    keyInfoRef.current = new Map();

    try {
      sessionRef.current?.close();
      sessionRef.current = null;
      socketRef.current?.close();
      socketRef.current = null;

      const identity = getUnlockedIdentity(currentUser);
      if (!(identity?.signPriv instanceof Uint8Array) || !(identity?.signPub instanceof Uint8Array)) {
        throw new Error(`Identité « ${currentUser} » verrouillée ou absente : saisissez votre phrase secrète pour la déverrouiller.`);
      }

      // Historique chiffré de l'onglet et file locale chiffrée dans IndexedDB.
      let initialMessages = [];
      if (keepCurrent) initialMessages = messagesRef.current;
      else if (firstStartRef.current) initialMessages = loadHistory(currentUser, peer, identity);
      firstStartRef.current = false;
      const savedSessionState = await loadSessionState(currentUser, peer);
      const storedPending = await loadPendingMessages(currentUser, peer);
      if (!keepCurrent && storedPending.length) {
        setOutbox(storedPending.map((item) => ({ ...item, peer, status: 'queued', error: null })));
      }
      // Un snapshot chiffré permet de reprendre le ratchet existant sans réutiliser de clé.
      const hadPreviousSecureSession = hasPreviousSecureSession({ owner: currentUser, peer });
      const resuming = !acceptedHello && !savedSessionState && (hadPreviousSecureSession || (!keepCurrent && initialMessages.length > 0));
      setResumePending(resuming);
      if (resuming) {
        initialMessages = [...initialMessages, {
          kind: 'system', id: `sys-r-${Date.now()}`,
          text: 'Reprise après rechargement : nouvel échange de clés automatique en attente du contact…', at: Date.now(),
        }];
      }
      if (!keepCurrent) { messagesRef.current = initialMessages; setMessages(initialMessages); }

      const publicBundle = await getPublicBundle({ baseUrl: apiBase, token: tokenRef.current, username: peer });
      if (generationRef.current !== attempt) return;
      const bundle = normalizeBundle(publicBundle, peer);
      bundleRef.current = bundle;

      // Épinglage (TOFU) : une clé d'identité différente de celle déjà vue bloque le handshake jusqu'à décision explicite.
      const pinResult = evaluatePin({ owner: currentUser, peer, signPub: bundle.signPub, keyVersion: bundle.keyVersion });
      const keyMessage = describeKeyVersion(pinResult.keyCheck, peer);
      if (pinResult.status === 'changed' && acceptedPinRef.current !== pinResult.fingerprint) {
        setPinAlert({
          fingerprint: pinResult.fingerprint, firstSeenAt: pinResult.pin.firstSeenAt, wasVerified: pinResult.pin.verified,
          recovered: pinResult.keyCheck.recovered, keyMessage,
        });
        if (keyMessage) setKeyNotice({ state: pinResult.keyCheck.state, text: keyMessage });
        setStatus('error');
        setLock('failed');
        setDetail(`La clé d’identité de ${peer} a changé depuis la première connexion : handshake bloqué.`);
        addEvent(`ALERTE : la clé d’identité de ${peer} a changé (empreinte ${pinResult.fingerprint.slice(0, 8)}…).`);
        busyRef.current = false;
        setBusy(false);
        return;
      }
      setPin(pinResult.status === 'changed' ? { verified: false } : pinResult.pin);
      if (keyMessage && pinResult.status !== 'changed') {
        // Même clé mais version incohérente / en recul : avertissement non bloquant, visible dans le panneau.
        setKeyNotice({ state: pinResult.keyCheck.state, text: keyMessage });
        addSystemMessage(keyMessage);
      }
      setSafety(safetyNumber(identityMaterial(identity), identityMaterial(bundle)));
      if (pinResult.status === 'new') addEvent(`Clé d’identité de ${peer} mémorisée (première utilisation).`);

      const client = connectResilient({
        getToken: () => tokenRef.current,
        url: socketUrl,
        authContext: { channel: 'chat', peer, tabId },
        onFrame: (frame) => {
          if (generationRef.current !== attempt) return;
          if (frame?.type === 'auth_ok') return;
          if (frame?.type === 'inbox') {
            if (frame.from === peer) void mailboxDrainRef.current?.();
            return;
          }
          if (frame?.type === 'error' && typeof frame.code === 'string') {
            if (frame.code.startsWith('WS_')) {
              // Erreur de transport : le socket résilient tente une reconnexion.
              addEvent(frame.message || 'Erreur de transport WebSocket.');
              return;
            }
            if (frame.code === 'PEER_OFFLINE') {
              const message = 'Le contact est hors ligne : la demande de handshake ou de rotation sera retentée à son retour. Les messages chiffrés utilisent la boîte aux lettres REST.';
              addSystemMessage(message);
              addEvent(message);
              setNotices((previous) => [...previous.slice(-3), message]);
              return;
            }
            addEvent(`Erreur serveur [${frame.code}] : ${frame.message || 'échec de trame'}`);
            setNotices((previous) => [...previous.slice(-3), frame.message || `Erreur serveur : ${frame.code}`]);
            return;
          }
          if (frame?.type === 'hs_hello') {
            // The sender must be the contact shown in this conversation. The app-level
            // socket is responsible for requests from other contacts.
            if (frame.from !== peer) return;
            const localPhase = sessionRef.current?.getState().phase;
            const previousSession = hasPreviousSecureSession({ owner: currentUser, peer });
            const action = getIncomingHandshakeAction({ localPhase, previousSession });
            if (action === 'simultaneous') {
              // Les deux clients ont lancé le handshake : la session applique son départage déterministe.
              void sessionRef.current.handleFrame(frame).catch(fail);
              return;
            }
            if (action === 'restart') {
              // Une session active possède déjà une racine : la recréer avant ce nouveau hello.
              // Au rechargement, l'ancien onglet ne doit jamais envoyer « bye ».
              addEvent(`${peer} reprend la session : nouvel échange de clés automatique.`);
              addSystemMessage(`${peer} a rechargé ou repris la conversation : handshake renouvelé automatiquement.`);
              restartHelloRef.current = frame;
              if (sessionRef.current) void startRef.current?.({ keepCurrent: true });
              return;
            }
            if (action === 'accept') {
              // Notre page a aussi été rechargée : l'acceptation est automatique uniquement
              // si une session avait déjà été établie et que le hello passe les vérifications cryptographiques.
              addEvent(`${peer} reprend une session déjà établie : acceptation automatique du handshake signé.`);
              addSystemMessage(`Handshake de reprise accepté automatiquement pour ${peer}.`);
              void sessionRef.current.handleFrame(frame).catch(fail);
              return;
            }
            setPendingIncoming(frame);
            addEvent(`Demande de connexion reçue de ${peer} ; validation requise.`);
            return;
          }
          if (sessionRef.current) void sessionRef.current.handleFrame(frame).catch(fail);
        },
        callbacks: {
          onOpen: () => {
            if (generationRef.current !== attempt) return;
            sessionRef.current?.onTransportReconnected?.();
            setTransport('connected');
            outboxFlushSignatureRef.current = '';
            setOutbox((previous) => previous.map((item) => item.status === 'error' ? { ...item, status: 'queued', error: null } : item));
          },
          onClose: () => {
            if (generationRef.current !== attempt) return;
            sessionRef.current?.onTransportDisconnected?.();
          },
          onReconnecting: ({ attempt: n, delay }) => {
            if (generationRef.current !== attempt) return;
            setTransport('reconnecting');
            addEvent(`Connexion perdue : nouvelle tentative ${n} dans ${Math.round(delay / 1000)} s. Une session établie conserve son ratchet ; un handshake interrompu redémarre avec un nouveau SID.`);
          },
          onAuthExpired: async () => {
            if (generationRef.current !== attempt) return;
            setTransport('reconnecting');
            addEvent('Jeton WebSocket expiré : renouvellement via le cookie sécurisé…');
            const refreshed = await refreshAccessToken({ baseUrl: apiBase });
            if (generationRef.current !== attempt) return;
            tokenRef.current = refreshed.token;
            tokenRefreshCallbackRef.current?.(refreshed);
            addEvent('Jeton renouvelé ; reconnexion automatique du canal chiffré.');
          },
          onAuthRefreshFailed: () => {
            if (generationRef.current !== attempt) return;
            setTransport('expired');
            addEvent('Renouvellement du jeton impossible : reconnectez-vous.');
          },
          onGiveUp: () => {
            if (generationRef.current !== attempt) return;
            setTransport('offline');
            addEvent('Reconnexion abandonnée : vérifiez le serveur puis rouvrez la conversation.');
          },
        },
      });
      socketRef.current = client;
      await waitForOpen(client.ws);
      if (generationRef.current !== attempt) {
        client.close();
        return;
      }

      const session = createSession({
        autoResumeHandshake: AUTO_HANDSHAKE,
        identity,
        peer: { username: peer, signPub: bundle.signPub },
        username: currentUser,
        role: 'auto',
        // Handshake/rekey passent par WebSocket ; les messages applicatifs sont déposés
        // dans la boîte REST serveur (idempotente), même quand le destinataire est hors ligne.
        send: (frame) => frame.type === 'message'
          ? withMailboxTokenRefresh(
            (freshToken) => storeMailboxMessage({ baseUrl: apiBase, token: freshToken, to: peer, frame }),
            { tokenRef, apiBase, onRefresh: (value) => tokenRefreshCallbackRef.current?.(value) },
          )
          : client.send(frame),
        persistState: (snapshot) => saveSessionState(currentUser, peer, snapshot),
        onOutgoingPrepared: (frame, metadata) => saveOutgoingEnvelope(currentUser, peer, {
          id: metadata.messageId || `${frame.sid}-${frame.epoch}-${frame.counter}`,
          frame,
          createdAt: Date.now(),
        }),
        // Keep the exact ciphertext until the view has durably saved the local bubble;
        // a crash after POST is safe because POST /messages is idempotent.
        onOutgoingStored: async () => {},
        onIncomingPrepared: async (incoming, context = {}) => {
          const mailboxId = context.mailboxId ?? null;
          if (incoming.control) {
            if (mailboxId) mailboxPersistedRef.current.set(mailboxId, true);
            return true;
          }
          const duplicate = messagesRef.current.some((item) => item.kind === 'message' && (
            (mailboxId && item.mailboxId === mailboxId)
            || (item.direction === 'received' && item.sessionId === sidToUuid(incoming.sid)
              && item.epoch === incoming.epoch && item.counter === incoming.counter)
          ));
          let next = messagesRef.current;
          if (!duplicate) {
            const message = {
              id: mailboxId ? `mail-${mailboxId}` : nextId('in'),
              kind: 'message', direction: 'received', text: incoming.text,
              epoch: incoming.epoch, counter: incoming.counter, sid: incoming.sid,
              sessionId: sidToUuid(incoming.sid), mailboxId,
              at: Date.now(),
            };
            next = [...messagesRef.current, message];
          }
          const localIdentity = getUnlockedIdentity(currentUser);
          if (!localIdentity || !saveHistory(currentUser, peer, localIdentity, next)) {
            throw new Error('Le message a été authentifié, mais son historique chiffré local n’a pas pu être sauvegardé. Il ne sera pas acquitté au serveur.');
          }
          messagesRef.current = next;
          setMessages(next);
          if (mailboxId) mailboxPersistedRef.current.set(mailboxId, true);
          return true;
        },
      });
      sessionRef.current = session;
      departureSentRef.current = false;
      departurePromiseRef.current = null;
      setSessionReady(true);
      session.on('state', ({ state, detail: stateDetail, lock: nextLock }) => {
        if (state !== 'handshaking' && handshakeTimerRef.current) {
          clearTimeout(handshakeTimerRef.current);
          handshakeTimerRef.current = null;
        }
        if (state in STATUS) setStatus(state);
        if (state === 'keyReady' || state === 'secure') {
          markPreviousSecureSession({ owner: currentUser, peer });
        }
        setLock(nextLock ?? 'pending');
        setDetail(stateDetail || STATUS[state]?.title || state);
        if (stateDetail) addEvent(stateDetail);
        if (state === 'keyReady' || (state === 'secure' && session.getInfo().epoch === 0)) {
          if (!session.__announced) {
            session.__announced = true;
            addSystemMessage('Session établie (X25519MLKEM768 : échange hybride post-quantique).');
          }
        }
        refreshInfo();
      });
      session.on('error', fail);
      session.on('notice', ({ code, message, level }) => {
        addEvent(`${level === 'info' ? 'Info' : 'Avertissement'} [${code}] : ${message}`);
        if (code === 'RESYNC_REQUIRED') setResyncNeeded(true);
        else if (level !== 'info') setNotices((previous) => [...previous.slice(-3), message]);
        refreshInfo();
      });
      session.on('control', ({ kind }) => {
        if (kind === 'bye') {
          addSystemMessage(`${peer} a quitté la session.`);
          addEvent(`${peer} a quitté la session.`);
          closeLocally('Le correspondant a quitté la session. Les clés de session ont été effacées.');
        }
      });
      session.on('policy', refreshInfo);
      session.on('devlog', (entry) => {
        if (entry.kind === 'message') {
          const id = nextId(`${entry.direction}-${entry.epoch}-${entry.counter}`);
          if (DEMO_MODE) {
            setDemoRows((previous) => [...previous.slice(-19), { id, direction: entry.direction, epoch: entry.epoch, counter: entry.counter, keyHash: entry.keyHash, ctHash: entry.ctHash }]);
          }
        }
        if (DEV_JOURNAL) {
          const time = new Date(entry.at).toLocaleTimeString();
          const body = entry.kind === 'message'
            ? `message ${entry.direction === 'sent' ? '↑' : '↓'} époque ${entry.epoch} #${entry.counter} clé:${entry.keyHash}`
            : entry.kind === 'rejected'
              ? `rejeté ${entry.code} (anomalies : ${entry.anomalies})`
              : `${entry.kind} ${entry.step ?? ''} ${entry.epoch !== undefined ? `époque ${entry.epoch}` : ''} ${entry.eph ? `éph:${entry.eph}` : ''}`.replace(/\s+/g, ' ').trim();
          setJournal((previous) => [...previous.slice(-59), `${time} sid:${entry.sid ?? '--'} ${body}`]);
        }
      });
      session.on('message', (message) => {
        const alreadyPersisted = message.mailboxId && messagesRef.current.some((item) => item.mailboxId === message.mailboxId);
        if (!alreadyPersisted) {
          const item = { ...message, at: Date.now(), kind: 'message', direction: 'received', id: nextId('in') };
          const next = [...messagesRef.current, item];
          messagesRef.current = next;
          setMessages(next);
          const localIdentity = getUnlockedIdentity(currentUser);
          if (localIdentity) saveHistory(currentUser, peer, localIdentity, next);
        }
        addEvent(`Message authentifié reçu (époque ${message.epoch}, compteur ${message.counter}).`);
        refreshInfo();
      });
      session.on('sent', (message) => {
        // L'expéditeur de la file ajoute la bulle après le retour de sendText, avec le même identifiant.
        // Cela évite un doublon pendant le passage de « en attente » à « déposé dans la boîte chiffrée ».
        const pending = sendingOutboxRef.current;
        if (!(pending && pending.text === message.text)) {
          setMessages((previous) => [...previous, { ...message, at: Number.isFinite(message.at) ? message.at : Date.now(), kind: 'message', direction: 'sent', id: nextId('out'), deliveryStatus: 'stored' }]);
        }
        refreshInfo();
      });
      session.on('rotation', ({ epoch: currentEpoch, reason }) => {
        addEvent(`Nouvelle époque active : ${currentEpoch}.`);
        addSystemMessage(`Clés renouvelées (époque ${currentEpoch}, hybride X25519 + ML-KEM-768, ${ROTATION_LABELS[reason] ?? reason}).`);
        refreshInfo();
      });

      await session.open();
      if (generationRef.current !== attempt) {
        session.close();
        client.close();
        return;
      }
      let restored = false;
      if (savedSessionState) {
        try {
          restored = await session.restore(savedSessionState);
          if (restored) {
            setResumePending(false);
            addEvent('Ratchet E2E restauré depuis le stockage local chiffré ; aucune clé de message ne sera réutilisée.');
          }
        } catch (restoreError) {
          await clearSessionState(currentUser, peer).catch(() => {});
          addEvent(`Ancien état de session ignoré : ${restoreError.message}`);
        }
      }
      addEvent('WebSocket authentifié par JWT ; canal prêt pour une connexion entrante ou sortante.');
      if (restored) void mailboxDrainRef.current?.();

      // An incoming request accepted in the dashboard is handed to this new session.
      const helloToAccept = acceptedHello ?? restartHelloRef.current;
      if (helloToAccept?.type === 'hs_hello' && helloToAccept.from === peer) {
        if (restartHelloRef.current === helloToAccept) restartHelloRef.current = null;
        await session.handleFrame(helloToAccept);
        processedCallbackRef.current?.();
      }
    } catch (error) {
      if (generationRef.current === attempt) {
        detachSession();
        fail(error);
      }
    } finally {
      if (generationRef.current === attempt) {
        busyRef.current = false;
        setBusy(false);
      }
    }
  }, [addEvent, addSystemMessage, apiBase, closeLocally, currentUser, detachSession, fail, peer, refreshInfo, socketUrl, tabId]);
  useEffect(() => { startRef.current = start; }, [start]);

  // A conversation keeps a JWT-authenticated socket open while the user reviews
  // the peer and waits for an incoming connection request.
  useEffect(() => {
    // Start after the effect commits: start() initializes several UI states synchronously.
    const timer = setTimeout(() => { void start(); }, 0);
    return () => {
      clearTimeout(timer);
      detachSession(false); // un démontage/rechargement n'est pas une déconnexion volontaire
    };
  }, [start, detachSession]);

  const initiateConnection = useCallback(async () => {
    setResumePending(false);
    try {
      let session = sessionRef.current;
      if (!session) {
        await start();
        session = sessionRef.current;
      }
      if (!session) throw new Error('Le canal n’est pas prêt. Réessayez dans un instant.');
      await session.startHandshake();
      addEvent(`Demande de connexion envoyée à ${peer}.`);
    } catch (error) {
      if (error instanceof Error && /déjà été démarrée|déjà en cours/.test(error.message)) {
        setDetail(error.message);
      } else fail(error);
    }
  }, [addEvent, fail, peer, start]);

  const acceptIncoming = useCallback(async () => {
    if (!pendingIncoming || !sessionRef.current) return;
    const frame = pendingIncoming;
    setPendingIncoming(null);
    try {
      const accepted = await sessionRef.current.handleFrame(frame);
      if (accepted) addEvent(`Demande de ${peer} acceptée ; réponse cryptographique envoyée.`);
    } catch (error) {
      fail(error);
    }
  }, [addEvent, fail, peer, pendingIncoming]);

  const ignoreIncoming = useCallback(() => {
    setPendingIncoming(null);
    addEvent(`Demande de connexion de ${peer} ignorée localement.`);
  }, [addEvent, peer]);

  const disconnect = useCallback((notify = true) => {
    endedRef.current = true;
    clearPreviousSecureSession({ owner: currentUser, peer });
    void clearSessionState(currentUser, peer).catch(() => {});
    void clearOutgoingEnvelopes(currentUser, peer).catch(() => {});
    setResumePending(false);
    detachSession(notify);
    if (notify) clearHistory(currentUser, peer);
    setSessionReady(false);
    setBusy(false);
    setStatus('idle');
    setLock('pending');
    setDetail('Connexion fermée. Les secrets accessibles ont été effacés au mieux.');
    setSafety('');
    messagesRef.current = [];
    setMessages([]);
    setInfo(null);
    setResyncNeeded(false);
    setPendingIncoming(null);
    setAbsentSince(null);
    addEvent('Session fermée.');
    // Garder un canal d'écoute sans clés de session : le contact peut ainsi initier
    // une nouvelle connexion et afficher la demande même après une déconnexion locale.
    setTimeout(() => { void startRef.current?.({ keepCurrent: true }); }, 0);
  }, [addEvent, currentUser, detachSession, peer]);

  useEffect(() => {
    // Le bouton parent signale explicitement le départ avant de démonter la vue.
    if (lifecycleRef) lifecycleRef.current = () => disconnect(true);
    return () => {
      if (lifecycleRef) lifecycleRef.current = null;
    };
  }, [lifecycleRef, disconnect]);

  const resync = useCallback(async () => {
    disconnect(false);
    await start();
    if (sessionRef.current) {
      try { await sessionRef.current.startHandshake(); addEvent('Nouvelle connexion demandée pour resynchroniser les clés.'); } catch (error) { softError(error); }
    }
  }, [addEvent, disconnect, softError, start]);

  const sendMessage = useCallback((event) => {
    event.preventDefault();
    const text = draft.trim();
    if (!text || !peer) return;
    const pending = createPendingOutgoingMessage({ id: nextId('outbox'), peer, text });
    void (async () => {
      try {
        // Même avant le handshake, le texte en attente est chiffré au repos avec
        // la clé AES-GCM non extractible du navigateur ; il n'est jamais envoyé en clair.
        await savePendingMessage(currentUser, peer, pending);
        setOutbox((previous) => [...previous.filter((item) => item.id !== pending.id), pending]);
        setDraft('');
        addEvent(canFlushOutbox({ sessionStatus: status })
          ? `Message prêt pour chiffrement et dépôt dans la boîte sécurisée de ${peer}.`
          : `Message conservé dans la file locale chiffrée ; il sera envoyé après établissement de la session avec ${peer}.`);
        if (peerOnlineRef.current === false) {
          addSystemMessage(`${peer} est hors ligne. Le message reste chiffré localement ; dès qu'une session E2E sera disponible, le serveur conservera le ciphertext jusqu'à sa récupération.`);
        }
      } catch (error) {
        softError(error);
      }
    })();
  }, [addEvent, addSystemMessage, currentUser, draft, peer, softError, status]);

  const retryOutboxMessage = useCallback((id) => {
    outboxFlushSignatureRef.current = '';
    dispatchingOutboxRef.current = false;
    setOutbox((previous) => previous.map((item) => item.id === id
      ? { ...item, status: 'queued', error: null }
      : item));
  }, []);

  const finalizeStoredOutgoing = useCallback(async (pending, result, envelopeId) => {
    if (pending) {
      const exists = messagesRef.current.some((item) => item.id === pending.id);
      const message = exists ? messagesRef.current.find((item) => item.id === pending.id) : {
        id: pending.id, kind: 'message', direction: 'sent', text: pending.text,
        at: pending.at, epoch: result?.epoch ?? null, counter: result?.counter ?? null,
        mailboxId: result?.mailboxId ?? result?.id ?? null, deliveryStatus: 'stored',
      };
      const next = exists
        ? messagesRef.current.map((item) => item.id === pending.id ? { ...item, mailboxId: result?.mailboxId ?? result?.id ?? item.mailboxId, deliveryStatus: 'stored' } : item)
        : [...messagesRef.current, message];
      const identity = getUnlockedIdentity(currentUser);
      if (!identity || !saveHistory(currentUser, peer, identity, next)) {
        messagesRef.current = next;
        setMessages(next);
        throw new Error('Le serveur a accepté le ciphertext, mais l’historique local chiffré n’a pas pu être sauvegardé. Le dépôt sera vérifié à nouveau sans dupliquer le message.');
      }
      messagesRef.current = next;
      setMessages(next);
      // Supprimer d'abord le texte local, puis l'enveloppe. Si l'onglet s'arrête
      // entre les deux, le POST idempotent retrouvera la même ligne serveur.
      await deletePendingMessage(currentUser, peer, pending.id);
      setOutbox((previous) => previous.filter((item) => item.id !== pending.id));
    }
    if (envelopeId) await deleteOutgoingEnvelope(currentUser, peer, envelopeId);
    addEvent(`Message chiffré déposé dans la boîte serveur de ${peer}. Le destinataire le récupérera à sa prochaine connexion.`);
  }, [addEvent, currentUser, peer]);

  // Server mailbox receiver: fetch, authenticate/decrypt with the restored ratchet,
  // persist the encrypted local history, then ACK. No ACK is sent before persistence.
  const drainMailbox = useCallback(async () => {
    if (mailboxDrainInFlightRef.current) return;
    const activeSession = sessionRef.current;
    const drainPhase = activeSession?.getState().phase;
    // `waitingHandshake` : on lit quand même la boîte pour y trouver une ouverture de session hors ligne.
    if (!activeSession || !['keyReady', 'secure', 'rotating', 'waitingHandshake'].includes(drainPhase)) return;
    mailboxDrainInFlightRef.current = true;
    let conflictNoticed = false;
    try {
      // /messages ne contient que les lignes encore en attente : repartir de 0 à
      // chaque poll évite qu'un curseur local modifié puisse masquer un courrier.
      let after = '0';
      let pageCount = 0;
      let hasMore = true;
      let blockedByUnprocessedMessage = false;
      while (hasMore && pageCount < 100) {
        const page = await withMailboxTokenRefresh(
          (freshToken) => fetchMailboxMessages({ baseUrl: apiBase, token: freshToken, after, limit: 50 }),
          { tokenRef, apiBase, onRefresh: (value) => tokenRefreshCallbackRef.current?.(value) },
        );
        pageCount += 1;
        for (const item of page.messages) {
          if (item.from !== peer) {
            // The API returns the user's whole inbox. This cursor is per peer,
            // so skipping another sender here cannot hide that sender's messages
            // when their own conversation is opened later.
            continue;
          }
          let sessionState = activeSession.getState();
          // Ouverture de session hors ligne (header SLM2) : le contact nous a écrit sans session commune.
          if (!sessionState.sid && sessionState.phase === 'waitingHandshake' && isOfflineHeaderB64(item.header)) {
            const opened = await activeSession.acceptOffline({ header: item.header, sid: toB64(uuidToBytes(item.session_id)) });
            if (opened) {
              markPreviousSecureSession({ owner: currentUser, peer });
              addSystemMessage(`${peer} vous a écrit hors ligne : session E2E ouverte à partir de sa signature vérifiée (échange hybride X25519 + ML-KEM-768).`);
              sessionState = activeSession.getState();
            }
          }
          if (!sessionState.sid || bytesToUuid(sessionState.sid) !== item.session_id) {
            // Ne bloque plus toute la boîte : seul ce message (autre session) est laissé de côté.
            if (!conflictNoticed && !conflictNoticeRef.current) {
              conflictNoticed = true;
              conflictNoticeRef.current = true;
              softError(`Un message chiffré de ${peer} appartient à une autre session E2E. Il reste dans la boîte serveur ; utilisez « Resynchroniser » si les clés ne sont plus alignées.`);
              if (sessionState.sid) setResyncNeeded(true);
            }
            continue;
          }
          const alreadySaved = messagesRef.current.some((message) => message.kind === 'message' && (
            message.mailboxId === item.id
            || (message.direction === 'received' && message.sessionId === item.session_id
              && message.epoch === item.epoch && message.counter === item.counter)
          ));
          // ACK perdu après commit : la receipt est incluse dans le snapshot chiffré.
          // Compatibilité avec les anciens snapshots : l'historique ET le ratchet
          // doivent confirmer que le compteur a déjà été consommé.
          const alreadyCommitted = activeSession.hasProcessedMailboxMessage?.(item.id)
            || (alreadySaved && activeSession.hasProcessedMessage?.(item.epoch, item.counter));
          if (alreadyCommitted) {
            await withMailboxTokenRefresh(
              (freshToken) => acknowledgeMailboxMessages({ baseUrl: apiBase, token: freshToken, ids: [item.id] }),
              { tokenRef, apiBase, onRefresh: (value) => tokenRefreshCallbackRef.current?.(value) },
            );
            continue;
          }
          const sid = uuidToBytes(item.session_id);
          const frame = {
            type: 'message', from: item.from, sid: toB64(sid), epoch: item.epoch,
            counter: item.counter, nonce: item.nonce, ct: item.ciphertext,
          };
          sid.fill(0);
          mailboxPersistedRef.current.delete(item.id);
          const accepted = await activeSession.handleFrame(frame, { mailboxId: item.id });
          if (!accepted || mailboxPersistedRef.current.get(item.id) !== true) {
            softError(`Le message ${item.id} de ${peer} n'a pas pu être authentifié ou sauvegardé localement ; il reste non acquitté et sera retenté.`);
            blockedByUnprocessedMessage = true;
            break;
          }
          await withMailboxTokenRefresh(
            (freshToken) => acknowledgeMailboxMessages({ baseUrl: apiBase, token: freshToken, ids: [item.id] }),
            { tokenRef, apiBase, onRefresh: (value) => tokenRefreshCallbackRef.current?.(value) },
          );
          mailboxPersistedRef.current.delete(item.id);
          addEvent(`Message ${item.id} récupéré, authentifié et acquitté après sauvegarde locale.`);
        }
        if (blockedByUnprocessedMessage) break;
        if (page.messages.length > 0 && page.next_after && page.next_after !== after) {
          after = page.next_after;
        }
        hasMore = page.more;
        if (page.messages.length === 0) hasMore = false;
      }
    } catch (error) {
      softError(error);
    } finally {
      mailboxDrainInFlightRef.current = false;
    }
  }, [addEvent, addSystemMessage, apiBase, currentUser, peer, softError]);
  useEffect(() => { mailboxDrainRef.current = drainMailbox; }, [drainMailbox]);

  // A 10-second poll covers missed WebSocket inbox notifications and offline recovery.
  useEffect(() => {
    if (!['keyReady', 'secure', 'rotating', 'waitingHandshake'].includes(status)) return undefined;
    // Premier relevé différé d'un tick : drainMailbox met à jour l'état (messages, erreurs).
    const first = setTimeout(() => { void drainMailbox(); }, 0);
    const timer = setInterval(() => { void drainMailbox(); }, 10_000);
    const retry = () => {
      outboxFlushSignatureRef.current = '';
      setOutbox((previous) => previous.map((item) => ['error', 'queued'].includes(item.status)
        ? { ...item, status: 'queued', error: null } : item));
    };
    window.addEventListener('online', retry);
    return () => {
      clearTimeout(first);
      clearInterval(timer);
      window.removeEventListener('online', retry);
    };
  }, [drainMailbox, status]);

  // Contact HORS LIGNE sans session commune : on ouvre une session hors ligne (clés long terme signées du
  // contact) pour que le message parte dans sa boîte serveur sans attendre son retour.
  useEffect(() => {
    if (status !== 'waitingHandshake' || (AUTO_HANDSHAKE && peerOnline !== false) || busy || pendingIncoming || pinAlert) return;
    if (!outbox.some((item) => item.status === 'queued')) return;
    const activeSession = sessionRef.current;
    const bundle = bundleRef.current;
    if (!activeSession || !bundle || activeSession.getState().sid) return;
    void (async () => {
      try {
        await activeSession.startOffline({ recipient: bundle });
        addEvent(`${peer} est hors ligne : session ouverte avec ses clés publiques signées ; dépôt dans sa boîte serveur.`);
      } catch (error) {
        softError(error);
      }
    })();
  }, [status, peerOnline, busy, pendingIncoming, pinAlert, outbox, peer, addEvent, softError]);

  // Send exact stored ciphertext first (idempotent POST), then encrypt messages
  // which have not yet acquired a ratchet key. Presence is deliberately irrelevant
  // once a secure session exists: the REST mailbox stores for offline recipients.
  useEffect(() => {
    if (!canFlushOutbox({ sessionStatus: status }) || dispatchingOutboxRef.current) return;
    const activeSession = sessionRef.current;
    if (!activeSession) return;
    const signature = `${status}|${outbox.filter((item) => item.status === 'queued').map((item) => item.id).join(',')}`;
    if (outboxFlushSignatureRef.current === signature) return;
    outboxFlushSignatureRef.current = signature;

    dispatchingOutboxRef.current = true;
    const firstPending = outbox.find((item) => item.status === 'queued') ?? null;
    sendingOutboxRef.current = firstPending;
    void (async () => {
      try {
        const envelopes = await loadOutgoingEnvelopes(currentUser, peer);
        const pendingLocal = await loadPendingMessages(currentUser, peer);
        const pendingById = new Map(pendingLocal.map((item) => [item.id, item]));
        const finalized = new Set();
        for (const envelope of envelopes) {
          const result = await withMailboxTokenRefresh(
            (freshToken) => storeMailboxMessage({ baseUrl: apiBase, token: freshToken, to: peer, frame: envelope.frame }),
            { tokenRef, apiBase, onRefresh: (value) => tokenRefreshCallbackRef.current?.(value) },
          );
          const local = pendingById.get(envelope.id) ?? null;
          await finalizeStoredOutgoing(local, result, envelope.id);
          finalized.add(envelope.id);
        }

        for (const local of pendingLocal) {
          if (finalized.has(local.id)) continue;
          const uiItem = outbox.find((item) => item.id === local.id);
          if (uiItem && uiItem.status !== 'queued') continue;
          sendingOutboxRef.current = local;
          setOutbox((previous) => previous.map((item) => item.id === local.id ? { ...item, status: 'sending', error: null } : item));
          const sent = await activeSession.sendText(local.text, { messageId: local.id });
          await finalizeStoredOutgoing(local, { id: sent.mailboxId, ...sent }, local.id);
        }
      } catch (error) {
        const message = error instanceof Error ? error.message : 'Échec de transmission.';
        if (sendingOutboxRef.current?.id) {
          setOutbox((previous) => previous.map((item) => item.id === sendingOutboxRef.current?.id
            ? { ...item, status: 'error', error: message } : item));
        }
        softError(error);
      } finally {
        sendingOutboxRef.current = null;
        dispatchingOutboxRef.current = false;
        // Keep the signature guard: state updates above should not trigger a tight retry loop.
      }
    })();
  }, [apiBase, currentUser, finalizeStoredOutgoing, outbox, peer, softError, status]);

  const rotateNow = useCallback(async () => {
    try {
      await sessionRef.current?.rotateNow('manual');
    } catch (error) {
      softError(error);
    }
  }, [softError]);

  const changePolicy = useCallback((patch) => {
    try {
      sessionRef.current?.setRotationPolicy(patch);
      refreshInfo();
    } catch (error) {
      softError(error);
    }
  }, [refreshInfo, softError]);

  const markVerified = useCallback(() => {
    setVerified({ owner: currentUser, peer, verified: true });
    setPin((previous) => ({ ...(previous ?? {}), verified: true }));
    addEvent(`Numéro de sécurité de ${peer} marqué comme vérifié.`);
  }, [addEvent, currentUser, peer]);

  const acceptNewKey = useCallback(() => {
    if (!bundleRef.current || !pinAlert) return;
    acceptChangedPin({ owner: currentUser, peer, signPub: bundleRef.current.signPub, keyVersion: bundleRef.current.keyVersion });
    acceptedPinRef.current = pinAlert.fingerprint;
    addEvent(`Nouvelle clé d’identité de ${peer} acceptée (statut « vérifié » retiré).`);
    if (pinAlert.recovered) {
      const text = `${peer} a récupéré son compte : sa nouvelle clé d’identité a été acceptée. Comparez son numéro de sécurité avant de le marquer « vérifié ».`;
      setKeyNotice({ state: 'recovered', text });
      addSystemMessage(text);
    }
    setPinAlert(null);
    void start();
  }, [addEvent, addSystemMessage, currentUser, peer, pinAlert, start]);

  // --- Présence du contact : message dans la conversation, puis fermeture locale après une absence prolongée ---
  useEffect(() => {
    peerOnlineRef.current = peerOnline;
    const previous = prevOnlineRef.current;
    prevOnlineRef.current = peerOnline;
    if (typeof peerOnline !== 'boolean') return;
    if (typeof previous === 'boolean' && previous !== peerOnline && (sessionRef.current || messagesRef.current.length > 0) && !endedRef.current) {
      addSystemMessage(peerOnline ? `${peer} est de nouveau en ligne.` : `${peer} est momentanément hors ligne.`);
      addEvent(peerOnline ? `${peer} est de nouveau en ligne.` : `${peer} est momentanément hors ligne.`);
    }
    setAbsentSince(peerOnline || endedRef.current ? null : Date.now());
  }, [peerOnline, peer, addEvent, addSystemMessage]);

  const sessionActive = ['handshaking', 'confirming', 'keyReady', 'secure', 'rotating'].includes(status);
  const watchingAbsence = absentSince !== null && (sessionActive || resumePending);
  useEffect(() => {
    if (!watchingAbsence) return undefined;
    const timer = setInterval(() => {
      const now = Date.now();
      setTick(now);
      if (now - absentSince >= PEER_ABSENCE_TIMEOUT_MS) {
        clearInterval(timer);
        // Adaptation « envoi hors ligne » : fermer la session ici détruisait le ratchet chiffré et
        // empêchait tout dépôt dans la boîte serveur du contact absent. La session est donc conservée
        // (snapshot chiffré au repos) ; seules les opérations interactives (handshake, rotation)
        // restent différées jusqu'au retour du contact.
        addSystemMessage(`${peer} est injoignable depuis ${Math.round(PEER_ABSENCE_TIMEOUT_MS / 1000)} s : vos messages sont déposés chiffrés dans sa boîte serveur et il les lira à son retour ; la rotation des clés est différée.`);
        setAbsentSince(null);
      }
    }, 1000);
    return () => clearInterval(timer);
  }, [watchingAbsence, absentSince, addSystemMessage, peer]);
  const absentFor = watchingAbsence ? Math.max(0, tick - absentSince) : 0;

  // Reprise après rechargement de CETTE page : nouveau handshake dès que le contact est en ligne.
  useEffect(() => {
    const hasQueuedMessage = outbox.some((item) => item.status === 'queued');
    const shouldResume = resumePending || hasQueuedMessage;
    if (!AUTO_HANDSHAKE) return undefined;
    if (!(shouldResume && sessionReady && status === 'waitingHandshake' && peerOnline === true && !pendingIncoming && !busy && !pinAlert)) return undefined;
    const timer = setTimeout(() => { void initiateConnection(); }, 0);
    return () => clearTimeout(timer);
  }, [resumePending, outbox, sessionReady, status, peerOnline, pendingIncoming, busy, pinAlert, initiateConnection]);

  // Historique chiffré de la connexion en cours (survit au rechargement, pas à la fermeture volontaire).
  useEffect(() => {
    if (endedRef.current || messages.length === 0 || !['handshaking', 'confirming', 'keyReady', 'secure', 'rotating'].includes(status)) return;
    const identity = getUnlockedIdentity(currentUser);
    if (identity) saveHistory(currentUser, peer, identity, messages);
  }, [messages, status, currentUser, peer]);

  const currentStatus = STATUS[status] ?? STATUS.idle;
  const isReady = ['keyReady', 'secure', 'rotating'].includes(status);
  const peerAbsent = peerOnline === false;
  const canInitiate = !busy && ['waitingHandshake', 'idle', 'closed', 'error', 'failed'].includes(status) && !pendingIncoming && !pinAlert;
  const displayMessages = [
    ...messages,
    ...outbox
      .filter((item) => !messages.some((message) => message.id === item.id)) // évite les clés React dupliquées
      .map((item) => ({ ...item, kind: 'message', direction: 'sent', deliveryStatus: item.status, at: item.at })),
  ].map((message, index) => ({ ...message, __order: index }))
    .sort((a, b) => {
      const timeA = Number.isFinite(a.at) ? a.at : 0;
      const timeB = Number.isFinite(b.at) ? b.at : 0;
      return (timeA - timeB) || (a.__order - b.__order);
    });

  // Défilement automatique vers le dernier message (nouveau message envoyé, reçu ou en attente).
  const lastDisplayedId = displayMessages.length ? displayMessages[displayMessages.length - 1].id : '';
  useEffect(() => {
    const list = messageListRef.current;
    if (list) list.scrollTo({ top: list.scrollHeight, behavior: 'smooth' });
  }, [lastDisplayedId, displayMessages.length]);

  return (
    <section className="chat-page" aria-label="Espace de conversation">
      <section className="chat-card" aria-labelledby="chat-title">
        <header className="chat-header">
          <div>
            <p className="eyebrow">Conversation chiffrée de bout en bout</p>
            <h1 id="chat-title">Conversation</h1>
            <p className="subtitle">Connecté en tant que <strong>{currentUser || '—'}</strong></p>
          </div>
          <span className={`status-pill status-${currentStatus.tone}`} role="status">
            <span aria-hidden="true">●</span> {currentStatus.title}
          </span>
        </header>

        <div className="contact-row">
          <div className="avatar" aria-hidden="true" style={avatarStyle(peer || '?')}>{(peer || '?').slice(0, 1).toUpperCase()}</div>
          <div className="contact-meta">
            <h2>{peer || 'Aucun contact sélectionné'}</h2>
            <p>Ed25519 · X25519 · ML-KEM-768 · XChaCha20-Poly1305</p>
          </div>
          <span className="epoch-label">Époque {info?.epoch ?? 0}</span>
        </div>

        <SecurityPanel
          status={status}
          tone={currentStatus.tone}
          title={currentStatus.title}
          detail={detail}
          lock={lock}
          info={info}
          safety={safety}
          pin={pin}
          keyNotice={keyNotice}
          transport={transport}
          onVerify={markVerified}
          onPolicyChange={changePolicy}
          onRotate={() => void rotateNow()}
          rotateDisabled={!isReady || status === 'rotating' || peerAbsent}
        />

        {watchingAbsence && (
          <div className="absence-banner" role="status">
            <strong>{peer} est hors ligne.</strong> Vos messages sont déposés chiffrés dans sa boîte serveur (rotation différée). Avis d'absence prolongée dans{' '}
            {Math.max(0, Math.ceil((PEER_ABSENCE_TIMEOUT_MS - absentFor) / 1000))} s.
          </div>
        )}

        {pinAlert && (
          <section className="pin-alert" role="alertdialog" aria-labelledby="pin-title">
            <h2 id="pin-title">{pinAlert.recovered ? `${peer} a récupéré son compte` : `La clé d’identité de ${peer} a changé`}</h2>
            <p>
              {pinAlert.wasVerified ? 'Vous aviez vérifié ce contact. ' : ''}
              {pinAlert.keyMessage ?? `Le serveur présente une clé différente de celle mémorisée lors de votre première conversation
              (nouvelle installation du contact, ou substitution par un serveur malveillant). Contactez ${peer} par un
              autre canal et comparez le nouveau numéro de sécurité avant d’accepter.`}
            </p>
            {pinAlert.recovered && (
              <p>Seul ce que vous vérifiez par un autre canal compte : l’indication du serveur ne suffit pas à prouver la récupération.</p>
            )}
            <div className="incoming-actions">
              <button type="button" className="button-secondary" onClick={acceptNewKey}>J’ai vérifié : accepter la nouvelle clé</button>
              <button type="button" className="button-primary" onClick={() => disconnect(true)}>Annuler</button>
            </div>
          </section>
        )}

        {resyncNeeded && (
          <div className="resync-alert" role="alert">
            Une rotation de clés a été manquée (le contact est dans une époque plus avancée). Les messages ne peuvent plus être déchiffrés
            tant que les clés ne sont pas resynchronisées.
            {' '}<button type="button" className="button-secondary" onClick={() => void resync()}>Resynchroniser (nouveau handshake)</button>
          </div>
        )}

        {notices.length > 0 && (
          <ul className="notice-list" aria-label="Avertissements récents">
            {notices.map((message, index) => <li key={`${index}-${message}`}>{message}</li>)}
          </ul>
        )}

        {pendingIncoming && (
          <section className="incoming-handshake" role="alertdialog" aria-labelledby="incoming-title" aria-describedby="incoming-description">
            <div className="incoming-icon" aria-hidden="true">↗</div>
            <div className="incoming-copy">
              <h2 id="incoming-title">Demande de connexion</h2>
              <p id="incoming-description"><strong>{pendingIncoming.from || peer}</strong> souhaite établir une session chiffrée. Vérifiez le contact avant d’accepter.</p>
              <div className="incoming-actions">
                <button type="button" className="button-primary" onClick={() => void acceptIncoming()} disabled={busy || !sessionReady}>Accepter et répondre</button>
                <button type="button" className="button-secondary" onClick={ignoreIncoming}>Ignorer</button>
              </div>
            </div>
          </section>
        )}

        <div className="chat-actions">
          <button type="button" className="button-primary" onClick={() => void initiateConnection()} disabled={!canInitiate || isReady || ['handshaking', 'confirming', 'rotating'].includes(status)}>
            {busy ? 'Préparation du canal…' : status === 'error' || status === 'failed' || status === 'idle' || status === 'closed' ? 'Reconnecter' : 'Connecter'}
          </button>
          <button type="button" className="button-secondary" onClick={() => disconnect(true)}>Déconnecter</button>
        </div>

        <section className="messages-panel" aria-label="Messages chiffrés" aria-live="polite" aria-relevant="additions text">
          <h2>Messages</h2>
          {displayMessages.length === 0 ? (
            <p className="empty-state">Aucun message. Cliquez sur « Connecter » ; le contact pourra accepter la demande avant l’échange de clés.</p>
          ) : (
            <ul className="message-list" ref={messageListRef} role="log" aria-label={`Conversation avec ${peer}`} aria-live="polite" aria-relevant="additions">
              {displayMessages.map((message) => (message.kind === 'system'
                ? <SystemMessage key={message.id} text={message.text} at={message.at} />
                : (
                  <li className={`message message-${message.direction}`} key={message.id}>
                    <span className="message-direction">{message.direction === 'sent' ? 'Vous' : peer}</span>
                    <p>{message.text}</p>
                    <small>
                      {message.deliveryStatus
                        ? getOutboxStatusLabel(message.deliveryStatus)
                        : message.direction === 'received'
                          ? `Reçu et authentifié · époque ${message.epoch} · compteur ${message.counter}`
                          : `époque ${message.epoch} · compteur ${message.counter} · dépôt serveur confirmé`}
                    </small>
                    {message.deliveryStatus === 'error' && (
                      <button type="button" className="button-secondary outbox-retry" onClick={() => retryOutboxMessage(message.id)}>Réessayer</button>
                    )}
                  </li>
                )))}
            </ul>
          )}
          {outbox.some((item) => ['queued', 'sending', 'error'].includes(item.status)) && (
            <p className="outbox-notice" role="status">
              Les textes en attente sont chiffrés au repos dans IndexedDB. Dès qu'une session E2E est prête, les enveloppes sont déposées dans la boîte serveur et retentées de manière idempotente en cas de coupure.
            </p>
          )}
          {peerAbsent && (
            <p className="outbox-notice" role="status">
              {peer} est hors ligne. Avec une session E2E existante, le ciphertext est déposé maintenant dans la boîte serveur et sera récupéré à son retour ; sinon, le texte reste chiffré localement jusqu'au handshake.
            </p>
          )}
          <form className="compose-form" onSubmit={sendMessage}>
            <label className="sr-only" htmlFor="message-draft">Votre message</label>
            <textarea
              id="message-draft"
              rows={3}
              aria-label={`Message à ${peer}`}
              value={draft}
              onChange={(event) => setDraft(event.target.value)}
              onKeyDown={(event) => {
                // Entrée envoie, Maj+Entrée insère un retour à la ligne.
                if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing) {
                  event.preventDefault();
                  event.currentTarget.form?.requestSubmit();
                }
              }}
              placeholder="Écrire un message… (Entrée pour envoyer, Maj+Entrée pour une nouvelle ligne)"
              maxLength={4000}
              disabled={!peer}
            />
            <button className="button-primary" type="submit" disabled={!peer || !draft.trim()}>
              {isReady ? 'Envoyer chiffré' : 'Mettre en attente'}
            </button>
          </form>
        </section>

        {DEMO_MODE && (
          <details className="advanced-debug">
            <summary>Outils de démonstration et journal cryptographique</summary>
            <DemoPanel rows={demoRows} journal={journal} />
          </details>
        )}

        <details className="event-panel advanced-debug">
          <summary><h2>Journal des événements</h2><span aria-hidden="true">＋</span></summary>
          {events.length === 0 ? <p className="empty-state">Aucun événement pour le moment.</p> : (
            <ul className="event-list">
              {events.map((event, index) => <li key={`${index}-${event}`}>{event}</li>)}
            </ul>
          )}
        </details>

        {DEV_JOURNAL && !DEMO_MODE && (
          <details className="event-panel advanced-debug">
            <summary><h2>Journal de sécurité (développement)</h2><span aria-hidden="true">＋</span></summary>
            {journal.length === 0
              ? <p className="empty-state">Aucun événement de sécurité pour le moment.</p>
              : <ul className="event-list">{journal.map((line, index) => <li key={`${index}-${line}`}>{line}</li>)}</ul>}
          </details>
        )}

        <aside className="notice" role="note">
          <strong>Transport :</strong> le JWT authentifie le socket. Les trames de handshake sont relayées sans décodage cryptographique ; `sid`, les clés publiques éphémères, les signatures et le ciphertext utilisent le Base64 standard exigé par le serveur. Les messages sont complétés (padding) par blocs de 256 octets avant chiffrement.
          {' '}Les messages applicatifs sont déposés via POST /messages, même lorsque le destinataire est hors ligne. La boîte serveur conserve les ciphertexts non acquittés jusqu’à 30 jours ; le client les récupère via GET /messages, les authentifie, sauvegarde l’historique chiffré puis appelle /messages/ack. Le handshake et la rotation restent interactifs : ils nécessitent que les deux contacts soient connectés.
        </aside>
      </section>
    </section>
  );
}
