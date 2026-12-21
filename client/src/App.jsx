import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
// AJOUT : getMyVisibility / setMyVisibility (profil public ou privé).
import { confirmEmail, discoverPendingMailboxSenders, getEmailStatus, getMyVisibility, getUsers, normalizeEmailInput, resendEmailCode, setMyVisibility, setRecoveryEmail as changeRecoveryEmail, startRecovery } from './services/api.js';
import { connectResilient } from './services/resilient-socket.js';
import { unlockIdentity, setUnlockedIdentity } from './crypto/identity-cache.js';
import { clearAllHistory, clearHistory } from './services/chat-history.js';
import { exportIdentity, importIdentity, MIN_PASSPHRASE_LENGTH } from './crypto/keystore.js';
import { purgeLegacySessionNames } from './services/auth-storage.js';
import { useAuthSession } from './services/use-auth-session.js';
import { loadContactFavorites, toggleContactFavorite } from './services/contact-favorites.js';
import { clearChatView, readChatViewRecord, resolveChatView, saveChatView } from './services/chat-view-storage.js';
import { applyPresenceFrame } from './services/presence.js';
import { useOnChange } from './services/use-on-change.js';
// AJOUT : contacts privés ajoutés par recherche exacte (gardés localement).
import { addKnownContact, loadKnownContacts, mergeContacts, removeKnownContact, withKnownContact } from './services/contact-directory.js';
import { getPin } from './services/contact-pins.js';
import { isValidUsername, USERNAME_RULES_MESSAGE } from './services/validation.js';
import { readBackupUsername, validateBackupImport } from './services/backup-file.js';
import ChatWindow from './components/ChatWindow.jsx';
import { avatarStyle } from './components/avatar.js';
import './App.css';
// AJOUT : couche visuelle (couleurs, typographie, sidebar, bulles) chargée en dernier.
import './theme.css';

// Vite proxies /auth, /users and /ws to the existing Express server on :4040.
const API_BASE = import.meta.env.VITE_API_BASE || '';

export default function App() {
  // Aucun nom dans le stockage Web : on purge d'abord les anciennes clés (indice de compte,
  // vue de conversation et marqueurs de reprise v1), puis le compte est déduit du serveur
  // (/auth/refresh + /users/me, voir use-auth-session.js). La vue de conversation n'est lue
  // que sous forme d'étiquette opaque, associée à un contact une fois les candidats connus.
  const [pendingView, setPendingView] = useState(() => {
    purgeLegacySessionNames();
    return readChatViewRecord();
  });
  const auth = useAuthSession({ baseUrl: API_BASE });
  const { username, setUsername, authenticated, authToken, tokenRef, authRestoring,
    identityState, setIdentityState, authError, authErrorCode, restoredFromCookie, restoredAccountNotice, applyAccessToken,
    authenticate: authenticateWithSession, refresh: refreshAuthSession, signOut: signOutAuth, forceSignOut } = auth;
  const [peer, setPeer] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  // 'checking' tant que l'état de l'identité locale n'est pas connu après un F5 ; 'locked' : phrase secrète requise.
  const [unlockPassphrase, setUnlockPassphrase] = useState('');
  const chatLifecycleRef = useRef(null);
  const [backupPassphrase, setBackupPassphrase] = useState('');
  const [backupMessage, setBackupMessage] = useState('');
  // AJOUT : alerte « mot de passe trop court » à l'export ; `exportShake` relance l'animation à chaque clic refusé.
  const [exportAttempted, setExportAttempted] = useState(false);
  const [exportShake, setExportShake] = useState(0);
  // Fichier choisi mais PAS encore importé : l'import part uniquement au clic sur le bouton dédié.
  const [backupFile, setBackupFile] = useState(null);
  const [backupFileUsername, setBackupFileUsername] = useState('');
  const [contacts, setContacts] = useState([]);
  const [contactsLoading, setContactsLoading] = useState(false);
  const [contactsError, setContactsError] = useState('');
  const [contactSearch, setContactSearch] = useState('');
  const [contactFilter, setContactFilter] = useState('all');
  const [favoriteUsernames, setFavoriteUsernames] = useState([]);
  const [pendingInboxPeers, setPendingInboxPeers] = useState([]);
  const mailboxScanInFlightRef = useRef(false);
  const dismissedInboxRef = useRef(new Set());
  // AJOUT (comptes publics / privés) ------------------------------------------
  // Choix fait à l'inscription : coché = profil public (valeur par défaut).
  const [registerPublic, setRegisterPublic] = useState(true);
  // AJOUT (e-mail de récupération) --------------------------------------------
  // Saisi à l'inscription (facultatif) ; confirmé ensuite par un code reçu par e-mail.
  const [registerEmail, setRegisterEmail] = useState('');
  // Récupération « clé perdue » depuis l'écran de connexion : request -> code.
  // AJOUT : onglet actif de la page de connexion : 'login' | 'register' | 'recover' | 'import'.
  const [authTab, setAuthTab] = useState('login');
  const [recoveryStep, setRecoveryStep] = useState('request');
  const [recoveryEmail, setRecoveryEmail] = useState('');
  const [recoveryCode, setRecoveryCode] = useState('');
  const [recoveryMessage, setRecoveryMessage] = useState('');
  // Tableau de bord : état de l'e-mail du compte connecté (null = pas encore chargé).
  const [emailStatus, setEmailStatus] = useState(null);
  const [emailCode, setEmailCode] = useState('');
  const [emailBusy, setEmailBusy] = useState(false);
  const [emailMessage, setEmailMessage] = useState('');
  // AJOUT : saisie de l'e-mail de récupération APRÈS connexion (ajout / modification).
  const [emailInput, setEmailInput] = useState('');
  const [emailEditing, setEmailEditing] = useState(false);
  // Visibilité du compte connecté : true / false, ou null tant qu'elle n'est pas chargée.
  const [isPublic, setIsPublic] = useState(null);
  const [visibilityBusy, setVisibilityBusy] = useState(false);
  const [visibilityMessage, setVisibilityMessage] = useState('');
  // Noms ajoutés par recherche exacte (comptes privés) : voir services/contact-directory.js.
  const [knownContacts, setKnownContacts] = useState([]);
  // État du bouton « Rechercher dans l'annuaire » : idle | searching | not_found | error.
  const [directorySearch, setDirectorySearch] = useState({ status: 'idle', name: '', message: '' });
  // Socket de présence du tableau de bord, pour lui envoyer la trame {type:"watch"}.
  const presenceSocketRef = useRef(null);
  const watchListRef = useRef([]);
  // ---------------------------------------------------------------------------
  const [presenceStatus, setPresenceStatus] = useState('connecting');
  const [presenceError, setPresenceError] = useState('');
  const [showChat, setShowChat] = useState(false);
  const [incomingRequest, setIncomingRequest] = useState(null);
  const [acceptedHello, setAcceptedHello] = useState(null);
  // Random, per-tab routing identity shared by this tab's presence and chat sockets.
  const [tabRoutingId] = useState(() => {
    const tabBytes = new Uint8Array(16);
    globalThis.crypto.getRandomValues(tabBytes);
    const id = Array.from(tabBytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
    tabBytes.fill(0);
    return id;
  });
  const activeChatRef = useRef({ showChat, peer });
  useEffect(() => {
    activeChatRef.current = { showChat, peer };
  }, [showChat, peer]);

  // Codes d'erreur signifiant « pas de clé privée utilisable sur cet appareil ».
  const IDENTITY_MISSING_CODES = new Set(['IDENTITY_NOT_FOUND', 'LOCAL_DECRYPT_FAILED', 'BAD_RECORD']);

  // AJOUT : onglets de la page de connexion (une seule tâche visible à la fois).
  const AUTH_TABS = [
    { id: 'login', label: 'Connexion', hint: 'Se connecter avec la clé de cet appareil' },
    { id: 'register', label: 'Créer', hint: 'Créer un nouveau compte' },
    { id: 'recover', label: 'Récupérer', hint: 'Clé perdue : récupérer le compte par e-mail' },
    { id: 'import', label: 'Importer', hint: 'Restaurer une sauvegarde JSON chiffrée' },
  ];
  const selectAuthTab = (id) => {
    if (id === authTab) return;
    setAuthTab(id);
    setError('');
  };
  /** Flèches gauche/droite, Début, Fin : navigation clavier standard d'une liste d'onglets. */
  const onAuthTabKeyDown = (event) => {
    const index = AUTH_TABS.findIndex((tab) => tab.id === authTab);
    const moves = { ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: AUTH_TABS.length - 1 };
    if (!(event.key in moves)) return;
    event.preventDefault();
    const next = AUTH_TABS[(moves[event.key] + AUTH_TABS.length) % AUTH_TABS.length];
    selectAuthTab(next.id);
    document.getElementById(`auth-tab-${next.id}`)?.focus();
  };

  const authenticate = async (mode, options = {}) => {
    const localUsername = username.trim();
    if (!isValidUsername(localUsername)) {
      setError(USERNAME_RULES_MESSAGE);
      return;
    }
    setBusy(true);
    setError('');
    setSuccess('');
    try {
      if (mode === 'register' && normalizeEmailInput(registerEmail) === null) {
        throw new Error('Adresse e-mail de récupération invalide (laissez le champ vide pour ne pas en utiliser).');
      }
      // AJOUT : public / privé et e-mail ne servent qu'à 'register' ; le code ne sert qu'à 'recover'.
      const result = await authenticateWithSession(mode, localUsername, {
        isPublic: registerPublic,
        email: registerEmail,
        code: options.code,
      });
      setPresenceStatus('connecting');
      setPresenceError('');
      setPeer('');
      setIncomingRequest(null);
      setPendingInboxPeers([]);
      setAcceptedHello(null);
      setShowChat(false);
      setEmailStatus(null);
      setEmailCode('');
      setEmailMessage('');
      if (mode === 'register') {
        setSuccess(`Compte créé et session ouverte pour ${localUsername}.`);
        if (result?.emailVerification === 'sent') {
          setEmailMessage('Un code de confirmation vient d’être envoyé à votre e-mail de récupération. Saisissez-le ci-dessous : sans confirmation, la récupération par e-mail ne fonctionnera pas.');
        } else if (result?.emailVerification === 'pending') {
          setEmailMessage('L’envoi du code de confirmation est en cours. S’il n’arrive pas d’ici quelques minutes (vérifiez les indésirables), utilisez « Renvoyer le code » ci-dessous.');
        } else if (result?.emailVerification === 'failed') {
          setEmailMessage('Le compte est créé, mais le serveur n’a pas pu envoyer le code de confirmation. Utilisez « Renvoyer le code » ci-dessous dans un instant ; si cela échoue encore, le service d’e-mail du serveur est mal configuré (voir l’administrateur).');
        }
        setRegisterEmail('');
      } else if (mode === 'recover') {
        setSuccess(`Compte ${localUsername} récupéré : nouvelles clés créées sur cet appareil et session ouverte.`);
        setAuthTab('login');
        setRecoveryStep('request');
        setRecoveryCode('');
        setRecoveryMessage('');
      } else {
        setSuccess(`Connexion réussie pour ${localUsername}.`);
      }
    } catch (cause) {
      if (mode === 'recover') {
        setRecoveryMessage(cause instanceof Error ? cause.message : 'Récupération impossible.');
      } else if (IDENTITY_MISSING_CODES.has(cause?.code)) {
        // Pas de clé locale : on propose directement la récupération par e-mail.
        setError(cause.message);
        setAuthTab('recover');
        setRecoveryStep('request');
        setRecoveryMessage('');
      } else if (cause?.code === 'PASSPHRASE_REQUIRED') {
        setIdentityState('legacy-locked');
        setUnlockPassphrase('');
        setError('Cette identité utilise l’ancien chiffrement local. Son ancienne phrase est nécessaire une seule fois pour la migrer.');
      } else {
        setError(cause instanceof Error ? cause.message : 'Échec de l’authentification.');
      }
    } finally {
      setBusy(false);
    }
  };

  // Valeur dérivée pendant le rendu (et non via un effet) : l'erreur d'authentification s'affiche
  // dans le même rendu qu'elle apparaît.
  useOnChange([authError], () => {
    if (authError) setError(authError);
  });

  // Compte restauré depuis le cookie (aucun nom n'est mémorisé côté navigateur) : on l'annonce.
  useOnChange([restoredAccountNotice], () => {
    if (restoredAccountNotice) setSuccess(restoredAccountNotice);
  });

  // AJOUT : session restaurée mais aucune clé locale -> ouvrir la récupération par e-mail.
  useOnChange([authErrorCode], () => {
    if (authErrorCode === 'IDENTITY_NOT_FOUND') {
      setAuthTab('recover');
      setRecoveryStep('request');
    }
  });

  /** Étape 1 de la récupération : demande du code (nom + e-mail). */
  const requestRecoveryCode = async () => {
    const localUsername = username.trim();
    setRecoveryMessage('');
    if (!isValidUsername(localUsername)) { setRecoveryMessage(`Nom d’utilisateur : ${USERNAME_RULES_MESSAGE}`); return; }
    if (!normalizeEmailInput(recoveryEmail)) { setRecoveryMessage('Saisissez l’adresse e-mail de récupération liée à ce compte.'); return; }
    setBusy(true);
    try {
      const { expiresIn } = await startRecovery({ baseUrl: API_BASE, username: localUsername, email: recoveryEmail });
      setRecoveryStep('code');
      setRecoveryCode('');
      setRecoveryMessage(`Si « ${localUsername} » a cet e-mail de récupération confirmé, un code vient d’y être envoyé (valable ${Math.round(expiresIn / 60)} min). Vérifiez aussi les courriers indésirables.`);
    } catch (cause) {
      setRecoveryMessage(cause instanceof Error ? cause.message : 'Envoi du code impossible.');
    } finally {
      setBusy(false);
    }
  };

  // Après une restauration par cookie, rouvre la conversation mémorisée : l'enregistrement ne
  // contient qu'une étiquette opaque, retrouvée parmi les contacts connus (contacts chargés,
  // contacts ajoutés par recherche exacte, favoris). Réessayé quand la liste des contacts arrive.
  useOnChange([pendingView, authRestoring, authenticated, restoredFromCookie, username, peer, contacts], () => {
    if (!pendingView || authRestoring || !authenticated || !restoredFromCookie || !username || peer) return;
    const candidates = [
      ...contacts.map((contact) => contact.username),
      ...loadKnownContacts(username),
      ...loadContactFavorites(username),
    ];
    const restored = resolveChatView(pendingView, { username, candidates });
    if (!restored) return;
    setPeer(restored.peer);
    setShowChat(restored.showChat);
    setPendingView(null);
  });

  // Garde la route visible (étiquette opaque, sans nom). Tant qu'une vue mémorisée attend sa
  // résolution (peer encore vide), on ne l'efface pas.
  // Une conversation valide est ouverte : la vue mémorisée n'a plus à être résolue (dérivé pendant le rendu).
  if (pendingView && authenticated && username && peer && peer !== username) setPendingView(null);
  useEffect(() => {
    if (!authenticated || !username || !peer || peer === username) {
      if (!(authenticated && pendingView && !peer)) clearChatView();
      return;
    }
    saveChatView({ username, peer, showChat });
  }, [authenticated, username, peer, showChat, pendingView]);

  useOnChange([authenticated, username], () => {
    setFavoriteUsernames(authenticated && username ? loadContactFavorites(username) : []);
  });

  const toggleFavorite = useCallback((contactUsername) => {
    setFavoriteUsernames(toggleContactFavorite(username, contactUsername));
  }, [username]);

  // AJOUT : contacts ajoutés par recherche exacte, propres à chaque compte.
  useOnChange([authenticated, username], () => {
    setKnownContacts(authenticated && username ? loadKnownContacts(username) : []);
  });

  // AJOUT : liste envoyée au serveur dans {type:"watch"} = les comptes dont on
  // veut la présence même s'ils sont privés : contacts ajoutés par recherche,
  // favoris, et le correspondant de la conversation ouverte. (Le champ
  // « Contact sélectionné » n'est pris qu'une fois le fil ouvert, pour ne pas
  // envoyer une trame à chaque frappe.)
  const watchList = useMemo(() => {
    const names = [...knownContacts, ...favoriteUsernames];
    if (showChat && isValidUsername(peer) && peer !== username) names.push(peer);
    return [...new Set(names)].filter((name) => isValidUsername(name) && name !== username).slice(0, 500);
  }, [knownContacts, favoriteUsernames, showChat, peer, username]);

  // AJOUT : envoie la liste complète (le serveur REMPLACE la précédente).
  // Appelée à chaque (re)connexion du socket et à chaque changement de liste.
  const sendWatch = useCallback(() => {
    const socket = presenceSocketRef.current;
    if (!socket?.isOpen) return;      // sera envoyée par onOpen à la connexion
    try {
      socket.send({ type: 'watch', users: watchListRef.current });
    } catch { /* socket fermé entre-temps : onOpen renverra la liste */ }
  }, []);

  useEffect(() => {
    watchListRef.current = watchList;
    sendWatch();
  }, [watchList, sendWatch]);

  const queuePendingInboxPeer = useCallback((sender) => {
    if (!isValidUsername(sender) || sender === username) return;
    const activeChat = activeChatRef.current;
    if (activeChat.showChat && activeChat.peer === sender) return;
    // Notification seule : on n'ouvre jamais la conversation automatiquement.
    if (dismissedInboxRef.current.has(sender)) return;
    setPendingInboxPeers((previous) => previous.includes(sender)
      ? previous
      : [...previous, sender].slice(0, 20));
  }, [username]);

  const openPendingInbox = useCallback(() => {
    const [nextPeer, ...remaining] = pendingInboxPeers;
    if (!nextPeer) return;
    activeChatRef.current = { showChat: true, peer: nextPeer };
    setPeer(nextPeer);
    setShowChat(true);
    setPendingInboxPeers(remaining);
    setSuccess(`Ouverture de la boîte chiffrée de ${nextPeer}…`);
  }, [pendingInboxPeers]);

  const dismissPendingInbox = useCallback(() => {
    const [first, ...remaining] = pendingInboxPeers;
    if (first) dismissedInboxRef.current.add(first);
    setPendingInboxPeers(remaining);
  }, [pendingInboxPeers]);

  const refreshContacts = useCallback(async () => {
    if (!authToken) return;
    setContactsLoading(true);
    setContactsError('');
    try {
      const result = await getUsers({ baseUrl: API_BASE, token: authToken });
      // CHANGÉ : le serveur ne renvoie que les comptes publics ; on y ajoute les
      // contacts privés trouvés par recherche exacte (relus depuis le stockage).
      setContacts(mergeContacts(result, loadKnownContacts(username), username));
    } catch (cause) {
      setContactsError(cause instanceof Error ? cause.message : 'Impossible de charger les contacts.');
    } finally {
      setContactsLoading(false);
    }
  }, [authToken, username]);

  // AJOUT : recherche d'un compte par son nom EXACT (seul moyen de trouver un
  // compte privé). En cas de succès le nom est enregistré localement : il reste
  // dans la liste après un rechargement et sa présence est suivie (watch).
  const searchDirectory = useCallback(async (name) => {
    if (!isValidUsername(name) || name === username || !authToken) return;
    setDirectorySearch({ status: 'searching', name, message: '' });
    try {
      const result = await getUsers({ baseUrl: API_BASE, token: authToken, q: name });
      const match = result.find((contact) => contact.username === name);
      if (!match) {
        setDirectorySearch({ status: 'not_found', name, message: '' });
        return;
      }
      const next = addKnownContact(username, name);
      setKnownContacts(next);
      setContacts((previous) => mergeContacts([...previous.filter((contact) => contact.username !== name), match], next, username));
      setDirectorySearch({ status: 'idle', name: '', message: '' });
      setContactSearch('');
      setSuccess(`« ${name} » a été ajouté à vos contacts.`);
    } catch (cause) {
      setDirectorySearch({ status: 'error', name, message: cause instanceof Error ? cause.message : 'Recherche impossible.' });
    }
  }, [authToken, username]);

  // AJOUT : retire un contact ajouté par recherche. S'il est public il
  // réapparaît au rechargement de la liste (c'est voulu) ; s'il est privé il
  // disparaît et sa présence n'est plus suivie.
  const forgetContact = useCallback((name) => {
    setKnownContacts(removeKnownContact(username, name));
    void refreshContacts();
  }, [username, refreshContacts]);

  // AJOUT : ouvrir un fil avec un nom tapé à la main (ou accepter la demande
  // d'un compte privé) l'ajoute aux contacts, pour qu'il reste visible.
  // L'état est mis à jour pendant le rendu (fonction pure) ; l'écriture localStorage est un vrai effet.
  useOnChange([authenticated, showChat, peer, username, knownContacts, contacts], () => {
    if (!authenticated || !showChat || !isValidUsername(peer) || peer === username) return;
    if (knownContacts.includes(peer) || contacts.some((contact) => contact.username === peer)) return;
    const next = withKnownContact(knownContacts, username, peer);
    setKnownContacts(next);
    setContacts((previous) => mergeContacts(previous, next, username));
  });
  useEffect(() => {
    if (!authenticated || !showChat || !isValidUsername(peer) || peer === username) return;
    addKnownContact(username, peer); // idempotent : ne fait rien si le nom est déjà enregistré
  }, [authenticated, showChat, peer, username]);

  // AJOUT : lit la visibilité du compte connecté (pour l'interrupteur).
  useEffect(() => {
    if (!authenticated || authRestoring || !authToken) return undefined;
    let active = true;
    getMyVisibility({ baseUrl: API_BASE, token: authToken })
      .then((value) => { if (active) setIsPublic(value); })
      .catch(() => { /* l'interrupteur reste en « Chargement… » ; pas bloquant */ });
    return () => { active = false; };
  }, [authenticated, authRestoring, authToken]);

  // AJOUT : état de l'e-mail de récupération (masqué) du compte connecté.
  const loadEmailStatus = useCallback(async () => {
    if (!authToken) return;
    try {
      setEmailStatus(await getEmailStatus({ baseUrl: API_BASE, token: authToken }));
    } catch { /* panneau en « Chargement… » ; pas bloquant */ }
  }, [authToken]);

  useEffect(() => {
    if (!authenticated || authRestoring || !authToken) return undefined;
    let active = true;
    getEmailStatus({ baseUrl: API_BASE, token: authToken })
      .then((status) => { if (active) setEmailStatus(status); })
      .catch(() => { /* panneau en « Chargement… » ; pas bloquant */ });
    return () => { active = false; };
  }, [authenticated, authRestoring, authToken]);

  const submitEmailCode = async () => {
    if (!authToken) return;
    setEmailBusy(true);
    setEmailMessage('');
    try {
      await confirmEmail({ baseUrl: API_BASE, token: authToken, code: emailCode });
      setEmailCode('');
      setEmailInput('');
      setEmailEditing(false);
      setEmailMessage('E-mail de récupération confirmé. Vous pourrez récupérer ce compte si vos clés sont perdues.');
      await loadEmailStatus();
    } catch (cause) {
      setEmailMessage(cause instanceof Error ? cause.message : 'Confirmation impossible.');
    } finally {
      setEmailBusy(false);
    }
  };

  const resendConfirmation = async () => {
    if (!authToken) return;
    setEmailBusy(true);
    setEmailMessage('');
    try {
      const outcome = await resendEmailCode({ baseUrl: API_BASE, token: authToken });
      setEmailMessage(outcome === 'already_verified' ? 'Cet e-mail est déjà confirmé.' : 'Nouveau code envoyé. Il est valable 10 minutes.');
      if (outcome === 'already_verified') await loadEmailStatus();
    } catch (cause) {
      setEmailMessage(cause instanceof Error ? cause.message : 'Envoi impossible.');
    } finally {
      setEmailBusy(false);
    }
  };

  // AJOUT : ajouter / modifier / supprimer l'e-mail de récupération après connexion.
  // `remove` = true efface l'adresse. Le client signe un défi avec la clé d'identité (voir setRecoveryEmail dans services/api.js).
  const submitEmailChange = async ({ remove = false } = {}) => {
    if (!authToken) return;
    const wanted = remove ? '' : normalizeEmailInput(emailInput);
    if (wanted === null || (!remove && wanted === '')) {
      setEmailMessage('Adresse e-mail invalide.');
      return;
    }
    setEmailBusy(true);
    setEmailMessage('');
    try {
      const result = await changeRecoveryEmail({ baseUrl: API_BASE, token: authToken, username, email: wanted });
      setEmailInput('');
      setEmailCode('');
      setEmailEditing(false);
      if (!result.hasEmail) {
        setEmailMessage('E-mail de récupération supprimé. La récupération de compte par e-mail n’est plus possible.');
      } else if (result.emailVerified) {
        setEmailMessage('Cette adresse est déjà l’e-mail de récupération confirmé de ce compte.');
      } else if (result.emailVerification === 'failed') {
        setEmailMessage('Adresse enregistrée, mais le serveur n’a pas pu envoyer le code. Utilisez « Renvoyer le code » dans un instant ; si cela échoue encore, le service d’e-mail du serveur est mal configuré.');
      } else {
        setEmailMessage('Code de confirmation envoyé à la nouvelle adresse (valable 10 minutes, vérifiez les indésirables). Tant qu’elle n’est pas confirmée, elle ne permet pas la récupération.');
      }
      await loadEmailStatus();
    } catch (cause) {
      setEmailMessage(cause instanceof Error ? cause.message : 'Modification impossible.');
    } finally {
      setEmailBusy(false);
    }
  };

  // AJOUT : bascule public <-> privé. Le serveur met aussi à jour la présence
  // en direct pour les autres utilisateurs (voir ws/gateway.js, setVisibility).
  const changeVisibility = useCallback(async (nextPublic) => {
    if (!authToken) return;
    setVisibilityBusy(true);
    setVisibilityMessage('');
    try {
      const saved = await setMyVisibility({ baseUrl: API_BASE, token: authToken, isPublic: nextPublic });
      setIsPublic(saved);
      setVisibilityMessage(saved
        ? 'Profil public : vous apparaissez dans la liste des contacts.'
        : 'Profil privé : seules les personnes qui tapent votre nom exact peuvent vous trouver.');
    } catch (cause) {
      setVisibilityMessage(cause instanceof Error ? cause.message : 'Impossible de modifier la visibilité.');
    } finally {
      setVisibilityBusy(false);
    }
  }, [authToken]);

  const scanPendingInbox = useCallback(async () => {
    if (!authenticated || !username || mailboxScanInFlightRef.current || !tokenRef.current) return;
    if (globalThis.navigator?.onLine === false) return;
    mailboxScanInFlightRef.current = true;
    try {
      let token = tokenRef.current;
      let result;
      try {
        result = await discoverPendingMailboxSenders({ baseUrl: API_BASE, token, limit: 100, maxPages: 3 });
      } catch (error) {
        if (error?.status !== 401) throw error;
        const refreshed = await refreshAuthSession();
        token = refreshed?.token ?? tokenRef.current;
        if (!token) throw error;
        applyAccessToken(refreshed);
        result = await discoverPendingMailboxSenders({ baseUrl: API_BASE, token, limit: 100, maxPages: 3 });
      }
      result.senders.forEach(queuePendingInboxPeer);
    } catch (cause) {
      // Do not turn a temporary mailbox/network outage into a logout. The next
      // reconnect/visibility poll will retry and the server retains pending rows.
      if (cause?.status !== 401) setPresenceError(cause instanceof Error ? cause.message : 'Lecture de la boîte chiffrée momentanément impossible.');
    } finally {
      mailboxScanInFlightRef.current = false;
    }
  }, [authenticated, username, tokenRef, refreshAuthSession, applyAccessToken, queuePendingInboxPeer]);

  // Catch mail deposited while this device was offline: WS inbox notifications
  // are best-effort and are not replayed when the user reconnects.
  useEffect(() => {
    if (!authenticated || authRestoring) return undefined;
    // Premier balayage différé d'un tick : scanPendingInbox met à jour l'état (erreur, expéditeurs).
    const first = setTimeout(() => { void scanPendingInbox(); }, 0);
    const timer = setInterval(() => { void scanPendingInbox(); }, 15_000);
    const onOnline = () => { void scanPendingInbox(); };
    const onVisible = () => {
      if (document.visibilityState === 'visible') void scanPendingInbox();
    };
    window.addEventListener('online', onOnline);
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      clearTimeout(first);
      clearInterval(timer);
      window.removeEventListener('online', onOnline);
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, [authenticated, authRestoring, scanPendingInbox]);

  // Keep the authenticated presence socket open for the dashboard lifetime.
  // ChatWindow keeps a session socket open; the dashboard socket catches incoming requests while idle.
  useEffect(() => {
    if (!authenticated || !tokenRef.current || !username || authRestoring) return undefined;
    let active = true;
    let presenceSocket;

    let snapshotSequence = 0;
    let pendingSnapshot = null;
    const refreshContactSnapshot = () => {
      const snapshot = { id: ++snapshotSequence, presenceChanges: new Map() };
      pendingSnapshot = snapshot;
      return getUsers({ baseUrl: API_BASE, token: tokenRef.current }).then((result) => {
        if (active && pendingSnapshot === snapshot) {
          // A presence event may arrive after this REST snapshot was read but
          // before its response reaches the browser. Keep that newer event as
          // the winner so a delayed snapshot cannot repaint an offline contact green.
          // The server list only holds public accounts: add the private contacts
          // found by exact search (they come back through {type:"watch"}).
          const merged = mergeContacts(result, loadKnownContacts(username), username)
            .filter((contact) => snapshot.presenceChanges.get(contact.username) !== 'hidden' || contact.saved)
            .map((contact) => {
              const change = snapshot.presenceChanges.get(contact.username);
              return typeof change === 'boolean' ? { ...contact, online: change } : contact;
            });
          setContacts(merged);
          setContactsError('');
        }
      }).catch((cause) => {
        if (active && pendingSnapshot === snapshot) {
          setContactsError(cause instanceof Error ? cause.message : 'Impossible de charger les contacts.');
        }
      }).finally(() => {
        if (pendingSnapshot === snapshot) pendingSnapshot = null;
      });
    };
    void refreshContactSnapshot();

    const openPresenceSocket = async () => {
      // Defer connection setup so the effect does not synchronously update React state.
      await Promise.resolve();
      if (!active) return;
      try {
        presenceSocket = connectResilient({ getToken: () => tokenRef.current, authContext: { channel: 'presence', tabId: tabRoutingId }, onFrame: (frame) => {
          // Présence : le serveur n'envoie que les comptes publics et ceux de la
          // liste {type:"watch"} (comptes privés cherchés par nom exact).
          if (!active) return;
          if (frame?.type === 'hs_hello') {
            if (!isValidUsername(frame.from) || frame.from === username) return;
            const activeChat = activeChatRef.current;
            // When the matching chat is open, its dedicated session socket will
            // display the acceptance prompt. The dashboard socket handles all others.
            if (activeChat.showChat && activeChat.peer === frame.from) return;
            setIncomingRequest((current) => current?.frame?.sid === frame.sid
              ? current
              : ({ from: frame.from, frame, receivedAt: Date.now() }));
            return;
          }
          if (frame?.type === 'inbox') {
            dismissedInboxRef.current.delete(frame.from); // nouveau message : on notifie à nouveau
            queuePendingInboxPeer(frame.from);
            return;
          }
          if (frame?.type === 'presence') {
            if (pendingSnapshot && typeof frame.user === 'string' && typeof frame.online === 'boolean') {
              // 'hidden' = the account just went private: drop it unless we saved it.
              pendingSnapshot.presenceChanges.set(frame.user, frame.hidden === true ? 'hidden' : frame.online);
            }
            setContacts((previous) => applyPresenceFrame(previous, frame, username));
            return;
          }
          if (frame?.type === 'error') {
            if (typeof frame.code === 'string' && frame.code.startsWith('WS_')) return; // coupure : reconnexion automatique
            // AJOUT : liste de suivi refusée par la limite anti-énumération du serveur.
            // Le canal reste ouvert : on informe sans passer en « erreur », puis on renvoie la liste.
            if (frame.code === 'RATE_LIMITED') {
              const wait = Math.min(Math.max(Number(/(\d+)\s*s/.exec(frame.message || '')?.[1]) || 30, 5), 600);
              setPresenceError(`Trop de changements de contacts suivis en peu de temps : nouvel essai dans ${wait} s.`);
              setTimeout(() => { if (active) { setPresenceError(''); sendWatch(); } }, wait * 1000);
              return;
            }
            setPresenceStatus('error');
            setPresenceError(frame.message || 'Erreur WebSocket.');
          }
        }, callbacks: {
          onOpen: () => {
            if (!active) return;
            setPresenceStatus('connected');
            setPresenceError('');
            // Presence frames may have been missed while this tab was offline.
            // The REST snapshot is authoritative and also clears stale green dots.
            void refreshContactSnapshot();
            // AJOUT : à chaque (re)connexion, redemander la présence des
            // contacts privés (le serveur oublie la liste quand le socket ferme).
            sendWatch();
            void scanPendingInbox();
          },
          onReconnecting: ({ attempt, delay }) => {
            if (!active) return;
            setPresenceStatus('connecting');
            setPresenceError(`Connexion perdue : tentative ${attempt} dans ${Math.round(delay / 1000)} s.`);
          },
          onAuthExpired: async () => {
            if (!active) return;
            try {
              const refreshed = await refreshAuthSession();
              if (!active) return;
              applyAccessToken(refreshed);
              setPresenceStatus('connecting');
              setPresenceError('Jeton renouvelé ; reconnexion du canal de présence…');
            } catch (cause) {
              if (!active) return;
              setPresenceStatus('disconnected');
              if (cause?.status === 401) {
                forceSignOut('Session expirée : veuillez vous reconnecter.');
                setShowChat(false);
              } else {
                setPresenceError('Renouvellement impossible pour le moment ; vérifiez la connexion au serveur.');
              }
            }
          },
          onGiveUp: () => {
            if (!active) return;
            setPresenceStatus('error');
            setPresenceError('Reconnexion abandonnée. Vérifiez que le serveur tourne, puis actualisez la page.');
          },
        } });
        presenceSocketRef.current = presenceSocket; // AJOUT : utilisé par sendWatch()
      } catch (cause) {
        if (!active) return;
        setPresenceStatus('error');
        setPresenceError(cause instanceof Error ? cause.message : 'Impossible d’ouvrir le WebSocket.');
      }
    };
    void openPresenceSocket();

    return () => {
      active = false;
      if (presenceSocketRef.current === presenceSocket) presenceSocketRef.current = null; // AJOUT
      presenceSocket?.close();
    };
  }, [authenticated, username, authRestoring, applyAccessToken, refreshAuthSession, forceSignOut, queuePendingInboxPeer, scanPendingInbox, tabRoutingId, sendWatch, tokenRef]);

  useEffect(() => {
    if (!incomingRequest) return undefined;
    const requestSid = incomingRequest.frame?.sid;
    const timer = setTimeout(() => {
      setIncomingRequest((current) => current?.frame?.sid === requestSid ? null : current);
    }, 30_000);
    return () => clearTimeout(timer);
  }, [incomingRequest]);

  const clearAcceptedHello = useCallback(() => setAcceptedHello(null), []);

  const acceptIncomingRequest = useCallback(() => {
    if (!incomingRequest) return;
    if (Date.now() - incomingRequest.receivedAt > 30_000) {
      setIncomingRequest(null);
      setPresenceError('Cette demande a expiré. Demandez au contact de se reconnecter.');
      return;
    }
    setPeer(incomingRequest.from);
    setAcceptedHello(incomingRequest.frame);
    setIncomingRequest(null);
    setShowChat(true);
    setError('');
    setSuccess(`Demande de connexion de ${incomingRequest.from} acceptée.`);
  }, [incomingRequest]);

  const dismissIncomingRequest = useCallback(() => {
    if (incomingRequest) setSuccess(`Demande de ${incomingRequest.from} ignorée localement.`);
    setIncomingRequest(null);
  }, [incomingRequest]);

  const incomingRequestDialog = incomingRequest ? (
    <div className="incoming-overlay">
      <section className="incoming-dialog" role="alertdialog" aria-modal="true" aria-labelledby="dashboard-incoming-title">
        <div className="incoming-dialog-icon" aria-hidden="true">↗</div>
        <p className="eyebrow">Demande entrante</p>
        <h2 id="dashboard-incoming-title">{incomingRequest.from} souhaite se connecter</h2>
        <p>Acceptez uniquement si vous reconnaissez ce contact. Les clés de session seront calculées localement après vérification des signatures.</p>
        <div className="incoming-dialog-actions">
          <button type="button" className="button-primary" onClick={acceptIncomingRequest}>Accepter la connexion</button>
          <button type="button" className="button-secondary" onClick={dismissIncomingRequest}>Ignorer</button>
        </div>
        <small>La demande expire automatiquement après 30 secondes.</small>
      </section>
    </div>
  ) : null;

  const unlock = async (event) => {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      await unlockIdentity(username, unlockPassphrase);
      setUnlockPassphrase('');
      setIdentityState('unlocked');
    } catch (cause) {
      setError(cause?.code === 'BAD_PASSPHRASE' ? 'Phrase secrète incorrecte.' : (cause instanceof Error ? cause.message : 'Déverrouillage impossible.'));
    } finally {
      setBusy(false);
    }
  };

  const downloadBackup = async () => {
    setBackupMessage('');
    // Refus immédiat et visible : pas de chiffrement lancé avec un mot de passe trop court.
    if (backupPassphrase.length < MIN_PASSPHRASE_LENGTH) {
      setExportAttempted(true);
      setExportShake((n) => n + 1);
      return;
    }
    try {
      const text = await exportIdentity(username, backupPassphrase);
      const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
      const link = document.createElement('a');
      link.href = url;
      link.download = `secureline-${username}-identite.json`;
      link.click();
      URL.revokeObjectURL(url);
      setBackupMessage('Sauvegarde chiffrée téléchargée. Conservez-la avec son mot de passe de sauvegarde : sans lui, elle est inutilisable.');
      // Effacé seulement après un export réussi : une erreur ne doit pas obliger à tout retaper.
      setBackupPassphrase('');
      setExportAttempted(false);
    } catch (cause) {
      if (cause?.code === 'WEAK_PASSPHRASE') {
        setExportAttempted(true);
        setExportShake((n) => n + 1);
      } else {
        setBackupMessage(cause instanceof Error ? cause.message : 'Export impossible.');
      }
    }
  };

  /** Sélection du fichier : on le mémorise et on lit seulement le nom de compte inscrit ; aucun import, aucun appel serveur. */
  const selectBackupFile = async (event) => {
    const file = event.target.files?.[0] ?? null;
    event.target.value = '';
    setBackupFile(file);
    setBackupFileUsername('');
    if (!file) { setBackupMessage(''); return; }
    try {
      const detected = readBackupUsername(await file.text());
      setBackupFileUsername(detected);
      if (detected && !username.trim()) setUsername(detected);
    } catch { /* fichier illisible : le diagnostic détaillé sera donné à l'import */ }
    setBackupMessage(`Fichier sélectionné : ${file.name}. Saisissez le mot de passe de sauvegarde puis cliquez sur le bouton pour importer.`);
  };

  const clearBackupFile = () => {
    setBackupFile(null);
    setBackupFileUsername('');
    setBackupMessage('');
  };

  /** Import déclenché uniquement par le bouton dédié (formulaire) une fois fichier + mot de passe (+ compte) renseignés. */
  const restoreBackup = async (overwrite = true) => {
    setBackupMessage('');
    const check = validateBackupImport({ file: backupFile, passphrase: backupPassphrase, typedUsername: username, fileUsername: backupFileUsername });
    if (!check.ok) { setBackupMessage(check.message); return; }
    setBusy(true);
    try {
      const fileText = await backupFile.text();
      const localUsername = check.username;
      const identity = await importIdentity(localUsername, fileText, backupPassphrase, { overwrite });
      setUsername(localUsername);
      setUnlockedIdentity(localUsername, identity);
      setIdentityState('unlocked');
      setBackupPassphrase('');
      setBackupFile(null);
      setBackupFileUsername('');
      if (overwrite === false) {
        // Importing a private identity is local setup, not an authenticated server
        // session. Complete the normal Ed25519 challenge-response immediately.
        await authenticateWithSession('login', localUsername);
        setPresenceStatus('connecting');
        setPresenceError('');
        setPeer('');
        setIncomingRequest(null);
        setAcceptedHello(null);
        setShowChat(false);
        setSuccess(`Sauvegarde restaurée et authentification Ed25519 réussie pour ${localUsername}.`);
        setBackupMessage('Identité restaurée et connexion serveur confirmée. La clé locale est prête pour les prochaines connexions.');
      } else {
        setBackupMessage('Identité restaurée et chiffrée localement. Le mot de passe de sauvegarde ne sera plus requis pour les connexions suivantes.');
      }
    } catch (cause) {
      setBackupMessage(cause?.code === 'WEAK_PASSPHRASE' ? 'Saisissez le mot de passe de sauvegarde (10 caractères minimum).' : (cause?.code === 'BAD_PASSPHRASE' ? 'Mot de passe incorrect, ou fichier modifié/corrompu.' : (cause?.code === 'CORRUPT_FILE' ? 'Fichier JSON corrompu ou incomplet.' : (!overwrite && cause?.status === 404 ? 'Sauvegarde importée, mais ce nom de compte n’existe pas côté serveur. Créez d’abord le compte d’origine : une restauration ne crée jamais automatiquement un nouveau compte.' : (cause instanceof Error ? cause.message : 'Import impossible.')))));
    } finally {
      setBusy(false);
    }
  };

  const logout = () => {
    clearAllHistory();
    clearChatView();
    void signOutAuth();
    setIdentityState('unlocked');
    setPeer('');
    setIncomingRequest(null);
    setPendingInboxPeers([]);
    setAcceptedHello(null);
    setContacts([]);
    setContactsError('');
    // AJOUT : rien du compte précédent ne doit rester affiché.
    setIsPublic(null);
    setVisibilityMessage('');
    setEmailStatus(null);
    setEmailCode('');
    setEmailMessage('');
    setEmailInput('');
    setEmailEditing(false);
    setKnownContacts([]);
    setDirectorySearch({ status: 'idle', name: '', message: '' });
    setPresenceError('');
    setPresenceStatus('disconnected');
    setShowChat(false);
    setError('');
    setSuccess('');
  };

  if (authRestoring) {
    return (
      <main className="auth-layout">
        <section className="auth-content"><div className="auth-card">
          <div className="auth-card-heading"><span className="auth-step">Session sécurisée</span><h2>Vérification de la session…</h2>
            <p>Le navigateur renouvelle votre jeton d’accès via le cookie sécurisé du serveur.</p></div>
        </div></section>
      </main>
    );
  }

  if (!authenticated && identityState === 'legacy-locked') {
    return (
      <main className="auth-layout">
        <section className="auth-content"><div className="auth-card">
          <div className="auth-card-heading"><span className="auth-step">Migration de l’identité</span><h2>Ancien format local</h2>
            <p>Votre identité est encore chiffrée avec l’ancien mécanisme. Saisissez son ancienne phrase une dernière fois pour migrer vers la clé locale non extractible.</p></div>
          <form className="auth-form" onSubmit={(event) => { event.preventDefault(); void unlock(event); }}>
            <label htmlFor="legacy-pass">Ancienne phrase de chiffrement</label>
            <div className="input-wrap"><span aria-hidden="true">⌑</span><input id="legacy-pass" type="password" autoComplete="current-password" value={unlockPassphrase} onChange={(event) => setUnlockPassphrase(event.target.value)} autoFocus /></div>
            {error && <p className="auth-error" role="alert">{error}</p>}
            <button type="submit" className="button-primary auth-primary" disabled={busy || !unlockPassphrase}>{busy ? 'Migration…' : 'Migrer puis revenir à la connexion'}</button>
            <button type="button" className="button-secondary auth-secondary" onClick={() => { setIdentityState('unlocked'); setError(''); setUnlockPassphrase(''); }}>Annuler</button>
          </form>
        </div></section>
      </main>
    );
  }

  if (authenticated && authToken && identityState !== 'unlocked') {
    return (
      <main className="auth-layout">
        <section className="auth-content">
          <div className="auth-card">
            <div className="auth-card-heading"><span className="auth-step">Identité verrouillée</span><h2>Bonjour, {username}</h2>
              <p>{identityState === 'checking' ? 'Vérification de votre identité locale…' : 'Ancienne identité détectée : une phrase de migration est requise une seule fois.'}</p></div>
            {identityState === 'locked' && (
              <form className="auth-form" onSubmit={(event) => void unlock(event)}>
                <label htmlFor="unlock-pass">Ancienne phrase de chiffrement</label>
                <div className="input-wrap"><span aria-hidden="true">⌑</span><input id="unlock-pass" type="password" autoComplete="current-password" value={unlockPassphrase} onChange={(event) => setUnlockPassphrase(event.target.value)} autoFocus /></div>
                {error && <p className="auth-error" role="alert">{error}</p>}
                <button type="submit" className="button-primary auth-primary" disabled={busy || !unlockPassphrase}>{busy ? 'Déverrouillage…' : 'Déverrouiller'}</button>
                <button type="button" className="button-secondary auth-secondary" onClick={logout}>Se déconnecter</button>
              </form>
            )}
          </div>
        </section>
      </main>
    );
  }

  if (authenticated && authToken) {
    if (showChat && peer) {
      return (
        <main className="workspace-page">
          <div className="workspace-topbar">
            <button type="button" className="button-quiet" onClick={() => { chatLifecycleRef.current?.(); clearHistory(username, peer); setShowChat(false); setAcceptedHello(null); }}>
              <span aria-hidden="true">←</span> Retour aux contacts
            </button>
            <span className="topbar-user"><span className="online-dot" /> {username}</span>
          </div>
          <ChatWindow currentUser={username} peer={peer} token={authToken} tabId={tabRoutingId} onAccessTokenRefreshed={applyAccessToken} initialHandshake={acceptedHello} onInitialHandshakeProcessed={clearAcceptedHello} apiBase={API_BASE} peerOnline={contacts.find((contact) => contact.username === peer)?.online} lifecycleRef={chatLifecycleRef} />
          {incomingRequestDialog}
        </main>
      );
    }

    const onlineCount = contacts.filter((contact) => contact.online).length;
    // AJOUT : alerte dès la frappe, ou après un clic sur « Exporter » avec un champ vide.
    const backupTooShort = backupPassphrase.length < MIN_PASSPHRASE_LENGTH && (backupPassphrase.length > 0 || exportAttempted);
    const backupLongEnough = backupPassphrase.length >= MIN_PASSPHRASE_LENGTH;
    const presenceLabel = {
      connecting: 'Connexion…',
      connected: 'WebSocket ouvert',
      disconnected: 'Déconnecté',
      error: 'Connexion en erreur',
    }[presenceStatus] || 'État inconnu';
    const favoriteSet = new Set(favoriteUsernames);
    // AJOUT : le texte de recherche est-il un nom complet absent de la liste ?
    // -> proposer de le chercher sur le serveur (seul moyen de trouver un compte privé).
    const searchName = contactSearch.trim().toLowerCase();
    const canSearchDirectory = isValidUsername(searchName) && searchName !== username
      && !contacts.some((contact) => contact.username === searchName);
    const directoryBox = canSearchDirectory && (
      <div className="directory-search">
        <button type="button" className="button-secondary" onClick={() => void searchDirectory(searchName)} disabled={directorySearch.status === 'searching'}>
          {directorySearch.status === 'searching' && directorySearch.name === searchName ? 'Recherche…' : `Rechercher « ${searchName} » dans l’annuaire`}
        </button>
        {directorySearch.name === searchName && directorySearch.status === 'not_found' && <p className="field-hint">Aucun compte ne porte exactement ce nom. Un compte privé n’est trouvé qu’avec son nom complet.</p>}
        {directorySearch.name === searchName && directorySearch.status === 'error' && <p className="field-hint invalid" role="alert">{directorySearch.message}</p>}
      </div>
    );
    const visibleContacts = [...contacts]
      .filter((contact) => contact.username.toLocaleLowerCase().includes(contactSearch.trim().toLocaleLowerCase()))
      .filter((contact) => contactFilter === 'online' ? contact.online : contactFilter === 'favorites' ? favoriteSet.has(contact.username) : true)
      .sort((a, b) => Number(favoriteSet.has(b.username)) - Number(favoriteSet.has(a.username))
        || Number(b.online) - Number(a.online)
        || a.username.localeCompare(b.username));

    return (
      <main className="dashboard-layout">
        <aside className="sidebar">
          <a className="brand-mark" href="#dashboard" aria-label="Secureline, accueil">
            <span className="brand-icon" aria-hidden="true">S</span>
            <span><strong>secureline</strong><small>Messagerie privée</small></span>
          </a>

          <div className="sidebar-label">Mon compte</div>
          <div className="profile-card">
            <div className="profile-avatar" style={avatarStyle(username)}>{username.slice(0, 1).toUpperCase()}</div>
            <div className="profile-text"><strong>{username}</strong><span>Identité locale active{isPublic === null ? '' : isPublic ? ' · profil public' : ' · profil privé'}</span></div>
            <span className="profile-check" title="Connecté" aria-label="Connecté">✓</span>
          </div>

          <div className="sidebar-label contacts-heading">
            <span>Contacts</span><span className="count-chip">{contacts.length}</span>
          </div>
          <div className="sidebar-contacts">
            {contacts.length === 0 && !contactsLoading ? (
              <p className="sidebar-empty">Aucun contact pour le moment.</p>
            ) : visibleContacts.map((contact) => (
              <button
                type="button"
                key={contact.username}
                className={`sidebar-contact ${peer === contact.username ? 'selected' : ''}`}
                onClick={() => { setPeer(contact.username); setShowChat(false); }}
                disabled={!contact.compatible}
                aria-pressed={peer === contact.username}
                title={!contact.compatible ? 'Nom incompatible avec le contrat de la route des clés du serveur.' : `Sélectionner ${contact.username}`}
              >
                <span className="mini-avatar" style={avatarStyle(contact.username)}>{contact.username.slice(0, 1).toUpperCase()}</span>
                <span className="contact-name">{contact.username}{favoriteSet.has(contact.username) && <small>★ Favori</small>}{!contact.compatible && <small>Nom non compatible</small>}</span>
                <span className={`presence-dot ${contact.online ? 'is-online' : ''}`} title={contact.online ? 'En ligne' : 'Hors ligne'} />
              </button>
            ))}
          </div>

          <div className="sidebar-bottom">
            <div className={`connection-indicator ${presenceStatus}`}>
              <span className={`presence-dot ${presenceStatus === 'connected' ? 'is-online' : ''}`} />
              <span><strong>{presenceLabel}</strong><small>Relais de présence</small></span>
            </div>
            <button className="logout-button" type="button" onClick={logout}><span aria-hidden="true">↪</span> Déconnexion</button>
          </div>
        </aside>

        <section className="dashboard-main" id="dashboard">
          <header className="dashboard-header">
            <div><p className="eyebrow">Votre espace sécurisé</p><h1>Bonjour, {username}<span className="wave"> ✦</span></h1><p className="dashboard-subtitle">Vos échanges commencent par une identité vérifiée.</p></div>
            <button type="button" className="button-quiet refresh-button" onClick={() => void refreshContacts()} disabled={contactsLoading}>
              <span aria-hidden="true">↻</span> {contactsLoading ? 'Actualisation…' : 'Actualiser'}
            </button>
          </header>

          {success && <div className="toast-success" role="status"><span aria-hidden="true">✓</span>{success}</div>}
          {pendingInboxPeers.length > 0 && <div className="inbox-toast" role="status"><span>Messages chiffrés de <strong>{pendingInboxPeers[0]}</strong> en attente{pendingInboxPeers.length > 1 ? ` (+${pendingInboxPeers.length - 1})` : ''}.</span><button type="button" className="button-secondary" onClick={openPendingInbox}>Ouvrir la conversation</button><button type="button" className="button-quiet" onClick={dismissPendingInbox} aria-label="Masquer la notification">Plus tard</button></div>}

          <section className="status-banner" aria-label="État de la connexion" aria-live="polite">
            <div className="status-banner-icon" aria-hidden="true">⌁</div>
            <div className="status-banner-copy"><strong>{presenceStatus === 'connected' ? 'Canal de présence ouvert' : 'Canal de présence'}</strong><p>{presenceError || 'Le JWT est envoyé dans la première trame WebSocket, jamais dans l’URL.'}</p></div>
            <span className={`status-tag ${presenceStatus}`}>{presenceLabel}</span>
          </section>

          <section className="metric-grid" aria-label="Résumé de l’espace">
            <article className="metric-card"><span className="metric-symbol violet" aria-hidden="true">♙</span><div><span className="metric-label">Contacts connus</span><strong>{contacts.length}</strong><small>Comptes publics + contacts ajoutés</small></div></article>
            <article className="metric-card"><span className="metric-symbol green" aria-hidden="true">●</span><div><span className="metric-label">En ligne maintenant</span><strong>{onlineCount}</strong><small>Présence temps réel</small></div></article>
            <article className="metric-card"><span className="metric-symbol blue" aria-hidden="true">⌑</span><div><span className="metric-label">Clés privées</span><strong>Locales</strong><small>IndexedDB, AES-GCM et clé non extractible</small></div></article>
          </section>

          <section className="content-grid">
            <div className="panel contacts-panel">
              <div className="panel-heading"><div><h2>Vos contacts</h2><p>Choisissez une personne pour préparer une conversation.</p></div><span className="panel-count">{onlineCount} en ligne</span></div>
              {contactsError && <p className="inline-error" role="alert">{contactsError}</p>}
              {/* CHANGÉ : la recherche est toujours affichée, même sans contact,
                  car c'est le seul moyen de trouver un compte privé. */}
              <label className="sr-only" htmlFor="contact-search">Rechercher un contact</label>
              <input id="contact-search" className="text-field contact-search" type="search" value={contactSearch} onChange={(event) => { setContactSearch(event.target.value); setDirectorySearch({ status: 'idle', name: '', message: '' }); }} placeholder="Rechercher par nom… (nom exact pour un compte privé)" autoComplete="off" aria-label="Rechercher un contact par nom" />
              {directoryBox}
              {contacts.length === 0 ? (
                <div className="empty-contacts"><div className="empty-illustration" aria-hidden="true">◎</div><h3>Votre carnet est encore vide</h3><p>Aucun compte public pour l’instant. Pour un compte privé, tapez son nom exact dans la recherche ci-dessus.</p><button type="button" className="button-secondary" onClick={() => void refreshContacts()} disabled={contactsLoading}>Actualiser la liste</button></div>
              ) : (
                <>
                  <div className="contact-filters" role="group" aria-label="Filtrer les contacts">
                    <button type="button" className={contactFilter === 'all' ? 'is-active' : ''} aria-pressed={contactFilter === 'all'} onClick={() => setContactFilter('all')}>Tous ({contacts.length})</button>
                    <button type="button" className={contactFilter === 'online' ? 'is-active' : ''} aria-pressed={contactFilter === 'online'} onClick={() => setContactFilter('online')}>En ligne ({onlineCount})</button>
                    <button type="button" className={contactFilter === 'favorites' ? 'is-active' : ''} aria-pressed={contactFilter === 'favorites'} onClick={() => setContactFilter('favorites')}>Favoris ({favoriteUsernames.length})</button>
                  </div>
                  <p className="contact-helper">Favoris en premier · puis contacts en ligne · les comptes privés n’apparaissent qu’après une recherche par nom exact</p>
                  <div className="contact-list" aria-label="Liste des contacts" aria-live="polite">
                    {visibleContacts.length === 0 ? <p className="empty-filter">Aucun contact ne correspond à cette recherche.{canSearchDirectory ? ' Utilisez le bouton ci-dessus pour chercher ce nom exact.' : ''}</p> : visibleContacts.map((contact) => (
                      <div className={`contact-row-shell ${peer === contact.username ? 'active' : ''}`} key={contact.username}>
                        <button className="contact-row" type="button" onClick={() => setPeer(contact.username)} disabled={!contact.compatible} aria-pressed={peer === contact.username} aria-label={`Sélectionner ${contact.username}, ${contact.online ? 'en ligne' : 'hors ligne'}`}>
                          <span className="contact-avatar" style={avatarStyle(contact.username)}>{contact.username.slice(0, 1).toUpperCase()}<i className={contact.online ? 'is-online' : ''} /></span>
                          <span className="contact-info"><strong>{contact.username}</strong><small>{contact.online ? 'En ligne' : 'Hors ligne'} · {getPin({ owner: username, peer: contact.username })?.verified ? 'Clé vérifiée' : getPin({ owner: username, peer: contact.username }) ? 'Clé épinglée · vérification à faire' : 'Clé à confirmer'}{!contact.compatible ? ' · nom non compatible avec les routes de clés' : ''}{contact.saved ? ' · ajouté par recherche' : ''}</small></span>
                          <span className="contact-chevron" aria-hidden="true">›</span>
                        </button>
                        <button className={`favorite-toggle ${favoriteSet.has(contact.username) ? 'is-favorite' : ''}`} type="button" aria-pressed={favoriteSet.has(contact.username)} aria-label={`${favoriteSet.has(contact.username) ? 'Retirer' : 'Ajouter'} ${contact.username} ${favoriteSet.has(contact.username) ? 'des' : 'aux'} favoris`} onClick={() => toggleFavorite(contact.username)}><span aria-hidden="true">★</span></button>
                        {/* AJOUT : retirer un contact ajouté par recherche exacte. */}
                        {contact.saved && <button className="favorite-toggle" type="button" title="Retirer de mes contacts" aria-label={`Retirer ${contact.username} des contacts ajoutés par recherche`} onClick={() => forgetContact(contact.username)}><span aria-hidden="true">✕</span></button>}
                      </div>
                    ))}
                  </div>
                </>
              )}
            </div>

            <div className="right-column">
              {/* AJOUT : réglage public / privé du compte connecté. */}
              <section className="panel visibility-panel" aria-labelledby="visibility-title">
                <div className="panel-heading"><div><h2 id="visibility-title">Visibilité du profil</h2><p>Public : vous apparaissez dans la liste des contacts de tout le monde, avec votre présence. Privé : seules les personnes qui tapent votre nom exact peuvent vous trouver et voir si vous êtes en ligne.</p></div><span aria-hidden="true">{isPublic === false ? '◐' : '◉'}</span></div>
                <label className="visibility-choice">
                  <input type="checkbox" checked={isPublic === true} disabled={isPublic === null || visibilityBusy} onChange={(event) => void changeVisibility(event.target.checked)} />
                  <span><strong>{isPublic === null ? 'Chargement…' : isPublic ? 'Profil public' : 'Profil privé'}</strong><small>{visibilityBusy ? 'Enregistrement…' : 'Cochez pour être visible de tous.'}</small></span>
                </label>
                {visibilityMessage && <p className="field-hint" role="status">{visibilityMessage}</p>}
              </section>



              <section className="panel conversation-panel">
                <div className="panel-heading"><div><h2>Nouvelle conversation</h2><p>Ouvrez le fil ; l’initiateur choisira ensuite « Connecter ».</p></div><span className="lock-mark" aria-hidden="true">⌑</span></div>
                <label className="field-label" htmlFor="selected-peer">Contact sélectionné</label>
                <input id="selected-peer" className="text-field" value={peer} onChange={(event) => setPeer(event.target.value)} placeholder="Sélectionnez ou saisissez un contact" autoComplete="off" />
                {peer && !isValidUsername(peer) && <p className="field-hint invalid">{USERNAME_RULES_MESSAGE}</p>}
                <button type="button" className="button-primary start-conversation" disabled={!isValidUsername(peer) || peer === username} onClick={() => setShowChat(true)}>
                  Ouvrir le fil sécurisé <span aria-hidden="true">→</span>
                </button>
                <p className="field-hint">Le contact recevra une demande et pourra l’accepter avant l’échange de clés.</p>
              </section>

              <details className="panel crypto-panel advanced-panel">
                <summary className="panel-heading"><div><h2>Protections côté client</h2><p>Primitives et détails de sécurité</p></div><span aria-hidden="true">＋</span></summary>
                <div className="details-content">
                <ul className="crypto-list">
                  <li><span className="crypto-check">✓</span><span><strong>Ed25519</strong><small>Authentification par défi-signature</small></span><span className="crypto-status">Actif</span></li>
                  <li><span className="crypto-check">✓</span><span><strong>X25519 + ML-KEM-768</strong><small>Échange de clés hybride de session</small></span><span className="crypto-status">Actif</span></li>
                  <li><span className="crypto-check">✓</span><span><strong>XChaCha20-Poly1305</strong><small>Chiffrement authentifié des messages E2E</small></span><span className="crypto-status">Actif</span></li>
                  <li><span className="crypto-check">✓</span><span><strong>AES-256-GCM</strong><small>Protection locale de l’identité dans IndexedDB</small></span><span className="crypto-status">Actif</span></li>
                </ul>
                <p className="security-footnote"><span aria-hidden="true">ⓘ</span> Le navigateur vérifie les signatures et garde les secrets privés localement. Le JWT authentifie les requêtes REST et le WebSocket.</p>
                </div>
              </details>
            </div>
          </section>

          {/* E-mail de récupération : accordéon placé juste avant la sauvegarde. */}
          <details className="panel email-panel advanced-panel" aria-labelledby="email-title">
            <summary className="panel-heading"><div><h2 id="email-title">E-mail de récupération</h2><p>Permet de remplacer vos clés si elles sont perdues (nouvel appareil sans sauvegarde, navigateur effacé).</p></div><span aria-hidden="true">＋</span></summary>
            <div className="details-content">
            {emailStatus === null && <p className="field-hint">Chargement…</p>}
            {emailStatus && !emailStatus.hasEmail && <p className="field-hint">Aucun e-mail de récupération sur ce compte (facultatif). Ajoutez-en un ci-dessous, et pensez à exporter une sauvegarde chiffrée de votre identité.</p>}
            {emailStatus?.hasEmail && emailStatus.emailVerified && <p className="field-hint email-verified" role="status">✓ Confirmé : <strong>{emailStatus.emailMasked}</strong></p>}
            {emailStatus?.hasEmail && !emailStatus.emailVerified && (
              <form onSubmit={(event) => { event.preventDefault(); void submitEmailCode(); }}>
                <p className="field-hint">En attente de confirmation : <strong>{emailStatus.emailMasked}</strong>. Saisissez le code reçu par e-mail.</p>
                <label className="field-label" htmlFor="email-code">Code de confirmation</label>
                <input id="email-code" className="text-field otp-field" value={emailCode} onChange={(event) => setEmailCode(event.target.value.toUpperCase())} placeholder="K7M-4P2" maxLength={8} autoComplete="one-time-code" inputMode="text" />
                <div className="incoming-dialog-actions">
                  <button type="submit" className="button-primary" disabled={emailBusy || emailCode.replace(/[\s-]/g, '').length !== 6}>{emailBusy ? 'Vérification…' : 'Confirmer'}</button>
                  <button type="button" className="button-secondary" disabled={emailBusy} onClick={() => void resendConfirmation()}>Renvoyer le code</button>
                </div>
              </form>
            )}
            {emailStatus && (emailStatus.hasEmail && !emailEditing ? (
              <div className="incoming-dialog-actions">
                <button type="button" className="button-secondary" disabled={emailBusy} onClick={() => { setEmailEditing(true); setEmailMessage(''); }}>Modifier l’adresse</button>
                <button type="button" className="button-quiet" disabled={emailBusy} onClick={() => { if (window.confirm('Supprimer l’e-mail de récupération ? Vous ne pourrez plus récupérer ce compte par e-mail si vos clés sont perdues.')) void submitEmailChange({ remove: true }); }}>Supprimer</button>
              </div>
            ) : (
              <form onSubmit={(event) => { event.preventDefault(); void submitEmailChange(); }}>
                <label className="field-label" htmlFor="email-new">{emailStatus.hasEmail ? 'Nouvelle adresse de récupération' : 'Adresse de récupération'}</label>
                <input id="email-new" type="email" className="text-field" autoComplete="email" maxLength={254} value={emailInput} onChange={(event) => setEmailInput(event.target.value)} placeholder="ex. name@example.com" />
                <p className="field-hint">Un code de confirmation sera envoyé à cette adresse. {emailStatus.hasEmail ? 'L’ancienne adresse sera prévenue et ne pourra plus servir à la récupération.' : ''}</p>
                <div className="incoming-dialog-actions">
                  <button type="submit" className="button-primary" disabled={emailBusy || !emailInput.trim()}>{emailBusy ? 'Envoi…' : 'Enregistrer'}</button>
                  {emailStatus.hasEmail && <button type="button" className="button-quiet" disabled={emailBusy} onClick={() => { setEmailEditing(false); setEmailInput(''); }}>Annuler</button>}
                </div>
              </form>
            ))}
            {emailMessage && <p className="field-hint" role="status">{emailMessage}</p>}
            </div>
          </details>

          <details className="panel backup-panel advanced-panel">
            <summary className="panel-heading"><div><h2>Sauvegarde de l’identité</h2><p>Import/export JSON chiffré pour une nouvelle machine</p></div><span aria-hidden="true">＋</span></summary>
            <div className="details-content">
            <p className="field-hint" id="backup-pass-help">Le fichier utilise PBKDF2-SHA-256 avec 600 000 itérations et AES-256-GCM. Sur un nouvel appareil, l’import restaure la clé puis lance une authentification Ed25519 sur le compte existant.</p>
            <label className="field-label" htmlFor="backup-pass">Mot de passe de sauvegarde</label>
            <input id="backup-pass" type="password" className={`text-field${backupTooShort ? ' field-too-short' : ''}${backupLongEnough ? ' field-long-enough' : ''}`} autoComplete="new-password" aria-describedby="backup-pass-help backup-pass-length" aria-invalid={backupTooShort} value={backupPassphrase} onChange={(event) => setBackupPassphrase(event.target.value)} />
            {/* AJOUT : notification claire de la longueur minimale. */}
            {backupTooShort && (
              <div key={exportShake} id="backup-pass-length" className={`pass-length-alert${exportShake ? ' shake' : ''}`} role="alert">
                <span className="pass-length-icon" aria-hidden="true">!</span>
                <div>
                  <strong>Mot de passe trop court : {backupPassphrase.length}/{MIN_PASSPHRASE_LENGTH} caractères</strong>
                  <small>Encore {MIN_PASSPHRASE_LENGTH - backupPassphrase.length} caractère{MIN_PASSPHRASE_LENGTH - backupPassphrase.length > 1 ? 's' : ''} pour pouvoir exporter. Utilisez une phrase longue et unique.</small>
                  <span className="pass-length-bar" aria-hidden="true"><span style={{ width: `${Math.round((backupPassphrase.length / MIN_PASSPHRASE_LENGTH) * 100)}%` }} /></span>
                </div>
              </div>
            )}
            {backupLongEnough && <p id="backup-pass-length" className="pass-length-ok" role="status">✓ Longueur suffisante ({backupPassphrase.length} caractères)</p>}
            <div className="incoming-dialog-actions">
              <button type="button" className="button-secondary" onClick={() => void downloadBackup()}>Exporter (.json chiffré)</button>
              <label className="button-secondary" style={{ cursor: 'pointer' }}>Choisir un fichier à importer
                <input type="file" accept="application/json,.json" hidden onChange={(event) => void selectBackupFile(event)} />
              </label>
              <button type="button" className="button-primary" disabled={busy || !backupFile || backupPassphrase.length < 10} onClick={() => void restoreBackup(true)}>{busy ? 'Import…' : 'Importer la sauvegarde'}</button>
            </div>
            {backupFile && <p className="field-hint" role="status">Fichier prêt : <strong>{backupFile.name}</strong> · <button type="button" className="button-quiet" onClick={clearBackupFile}>Retirer</button></p>}
            {backupMessage && <p className="field-hint" role="status">{backupMessage}</p>}
            </div>
          </details>

          <footer className="dashboard-footer"><span>secureline · Démonstrateur pédagogique</span><span>Le serveur ne reçoit jamais les clés privées.</span></footer>
        </section>
        {incomingRequestDialog}
      </main>
    );
  }

  return (
    <main className="auth-layout">
      <section className="auth-hero" aria-label="Présentation de Secureline">
        <a className="brand-mark hero-brand" href="#login" aria-label="Secureline, accueil"><span className="brand-icon" aria-hidden="true">S</span><span><strong>secureline</strong><small>Messagerie privée</small></span></a>
        <div className="hero-copy">
          <svg className="hero-exchange" viewBox="0 0 520 300" aria-hidden="true" focusable="false">
            <defs>
              <linearGradient id="hx-you" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#9b84ff" /><stop offset="1" stopColor="#6d4aff" /></linearGradient>
              <linearGradient id="hx-peer" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#5ff0c8" /><stop offset="1" stopColor="#14b98c" /></linearGradient>
            </defs>
            <text className="hx-cipher" x="12" y="40">9f3a c71e 04bd e2a9 5c10 7f88 b3e4 0d6a</text>
            <text className="hx-cipher" x="40" y="272">x25519 ⊕ ml-kem-768 → xchacha20-poly1305</text>
            <g className="hx-half hx-left"><rect x="34" y="98" width="150" height="96" rx="30" fill="url(#hx-you)" /><circle cx="84" cy="146" r="17" fill="#fff" opacity=".95" /><rect x="98" y="141" width="62" height="10" rx="5" fill="#fff" opacity=".95" /><rect x="138" y="151" width="9" height="14" rx="3" fill="#fff" opacity=".95" /></g>
            <g className="hx-half hx-right"><rect x="336" y="98" width="150" height="96" rx="30" fill="url(#hx-peer)" /><circle cx="436" cy="146" r="17" fill="#0d3b31" opacity=".9" /><rect x="360" y="141" width="62" height="10" rx="5" fill="#0d3b31" opacity=".9" /><rect x="373" y="151" width="9" height="14" rx="3" fill="#0d3b31" opacity=".9" /></g>
            <g className="hx-lock"><path className="hx-shackle" d="M238 140 v-22 a22 22 0 0 1 44 0 v22" fill="none" stroke="#ffd166" strokeWidth="10" strokeLinecap="round" /><rect x="224" y="136" width="72" height="58" rx="16" fill="#ffd166" /><circle cx="260" cy="160" r="7" fill="#3a2a00" /><rect x="257" y="162" width="6" height="16" rx="3" fill="#3a2a00" /></g>
          </svg>
          <div className="hero-label"><span className="hero-label-dot" /> Chiffré de bout en bout, post-quantique</div><h1>Vos conversations.<br /><em>Vos clés.</em><br />Votre intimité.</h1><p>Une messagerie conçue pour que vos secrets restent entre vous et vos correspondants.</p>
          <div className="hero-feature"><span aria-hidden="true">⌑</span><div><strong>Chiffrement de bout en bout</strong><small>Les clés privées restent dans votre navigateur.</small></div></div>
          <div className="hero-feature"><span aria-hidden="true">✳</span><div><strong>Cryptographie hybride</strong><small>X25519 et ML-KEM-768 pour l’échange de clés.</small></div></div>
        </div>
        <div className="hero-bottom"><span className="hero-shield" aria-hidden="true">✓</span><span>Conçu pour la confidentialité, de l’identité au message.</span></div>
      </section>

      <section className="auth-content" id="login">
        <div className="auth-card">
          <div className="mobile-brand brand-mark"><span className="brand-icon" aria-hidden="true">S</span><span><strong>secureline</strong><small>Messagerie privée</small></span></div>
          <div className="auth-card-heading"><span className="auth-step">Votre espace sécurisé</span><h2>Bienvenue</h2><p>Choisissez ce que vous voulez faire.</p></div>

          {/* AJOUT : avertissement de sauvegarde, compact ; le détail s'ouvre au clic. */}
          <details className="backup-warning">
            <summary>
              <span className="backup-warning-icon" aria-hidden="true">!</span>
              <strong>Important : exportez votre clé privée après connexion</strong>
              <span className="backup-warning-more">Pourquoi ?</span>
            </summary>
            <p>Votre clé privée existe uniquement dans ce navigateur. Si vous videz le navigateur ou changez d’appareil sans sauvegarde, vous perdez l’accès à votre compte et à vos messages. Après connexion : <em>Sauvegarde de l’identité → Exporter (.json chiffré)</em>.</p>
          </details>

          {/* AJOUT : les quatre options toujours visibles ; seul le contenu de l'onglet choisi s'affiche. */}
          <div className="auth-tabs" role="tablist" aria-label="Options de connexion" onKeyDown={onAuthTabKeyDown}>
            {AUTH_TABS.map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                id={`auth-tab-${tab.id}`}
                aria-selected={authTab === tab.id}
                aria-controls="auth-tab-panel"
                tabIndex={authTab === tab.id ? 0 : -1}
                title={tab.hint}
                className={authTab === tab.id ? 'is-active' : ''}
                onClick={() => selectAuthTab(tab.id)}
              >
                <AuthTabIcon name={tab.id} />
                <span>{tab.label}</span>
              </button>
            ))}
          </div>

          <div className="auth-tab-panel" id="auth-tab-panel" role="tabpanel" aria-labelledby={`auth-tab-${authTab}`}>
            {/* Notifications juste sous les onglets : toujours visibles. */}
            <div className="auth-notices" aria-live="polite">
              {error && <p className="auth-error" role="alert">{error}</p>}
              {authTab === 'recover' && recoveryMessage && <p className="auth-info" role="status">{recoveryMessage}</p>}
              {authTab === 'import' && backupMessage && <p className="auth-info" role="status">{backupMessage}</p>}
            </div>

            {/* Nom d'utilisateur commun aux quatre onglets ; Entrée valide l'onglet actif. */}
            <div className="auth-form">
              <label htmlFor="current-user">Nom d’utilisateur</label>
              <div className="input-wrap"><span aria-hidden="true">＠</span><input id="current-user" form={`auth-form-${authTab}`} required minLength={3} maxLength={20} pattern="[a-z0-9_]{3,20}" autoComplete="username" value={username} onChange={(event) => setUsername(event.target.value.toLowerCase())} placeholder="ex. alice_01" /></div>
              <p className="input-caption">3–20 caractères : minuscules, chiffres et underscore.{authTab === 'import' ? ' Prérempli depuis le fichier s’il est lisible.' : ''}</p>
            </div>

            {authTab === 'login' && (
              <form id="auth-form-login" className="auth-form" onSubmit={(event) => { event.preventDefault(); void authenticate('login'); }}>
                <button type="submit" className="button-primary auth-primary" disabled={busy}>{busy ? <><span className="spinner" /> Vérification…</> : <>Se connecter <span aria-hidden="true">→</span></>}</button>
                <p className="auth-switch">Pas encore de compte ? <button type="button" onClick={() => selectAuthTab('register')}>Créer un compte</button></p>
              </form>
            )}

            {authTab === 'register' && (
              <form id="auth-form-register" className="auth-form" onSubmit={(event) => { event.preventDefault(); void authenticate('register'); }}>
                <label className="visibility-choice auth-visibility">
                  <input type="checkbox" checked={registerPublic} onChange={(event) => setRegisterPublic(event.target.checked)} />
                  <span><strong>Profil public</strong><small>Visible dans la liste des contacts. Décochez pour un profil privé : on ne vous trouvera qu’avec votre nom exact. Modifiable ensuite.</small></span>
                </label>
                <label htmlFor="register-email">E-mail de récupération <small className="optional-tag">(facultatif)</small></label>
                <div className="input-wrap"><span aria-hidden="true">✉</span><input id="register-email" type="email" autoComplete="email" maxLength={254} value={registerEmail} onChange={(event) => setRegisterEmail(event.target.value)} placeholder="ex. name@example.com" aria-describedby="register-email-help" /></div>
                <p className="input-caption" id="register-email-help">Un code de confirmation y sera envoyé. Une fois confirmé, il permet de récupérer le compte si vos clés sont perdues.</p>
                <button type="submit" className="button-primary auth-primary" disabled={busy}>{busy ? <><span className="spinner" /> Création…</> : <>Créer mon compte <span aria-hidden="true">→</span></>}</button>
              </form>
            )}

            {authTab === 'recover' && (
              <div className="recovery-panel">
                <p className="input-caption" id="recovery-help">Pour un compte dont l’e-mail de récupération a été confirmé.</p>
                <ol className="recovery-steps" aria-label="Étapes de récupération">
                  <li className={recoveryStep === 'request' ? 'is-current' : 'is-done'}>E-mail</li>
                  <li className={recoveryStep === 'code' ? 'is-current' : ''}>Code reçu</li>
                </ol>
                {recoveryStep === 'request' ? (
                  <form id="auth-form-recover" className="auth-form" onSubmit={(event) => { event.preventDefault(); void requestRecoveryCode(); }}>
                    <label htmlFor="recovery-email">E-mail de récupération du compte</label>
                    <div className="input-wrap"><span aria-hidden="true">✉</span><input id="recovery-email" type="email" autoComplete="email" maxLength={254} value={recoveryEmail} onChange={(event) => setRecoveryEmail(event.target.value)} placeholder="ex. name@example.com" aria-describedby="recovery-help" /></div>
                    <button type="submit" className="button-primary auth-primary" disabled={busy || !username.trim() || !recoveryEmail.trim()}>{busy ? <><span className="spinner" /> Envoi…</> : <>Envoyer le code <span aria-hidden="true">→</span></>}</button>
                  </form>
                ) : (
                  <form id="auth-form-recover" className="auth-form" onSubmit={(event) => { event.preventDefault(); void authenticate('recover', { code: recoveryCode }); }}>
                    <label htmlFor="recovery-code">Code reçu par e-mail</label>
                    <div className="input-wrap"><span aria-hidden="true">#</span><input id="recovery-code" className="otp-field" value={recoveryCode} onChange={(event) => setRecoveryCode(event.target.value.toUpperCase())} placeholder="K7M-4P2" maxLength={8} autoComplete="one-time-code" /></div>
                    <p className="recovery-warning" role="note"><strong>Attention :</strong> de nouvelles clés seront créées sur cet appareil et remplaceront les anciennes. Les anciens messages restent illisibles, vos autres appareils sont déconnectés et vos contacts verront que votre clé a changé.</p>
                    <button type="submit" className="button-primary auth-primary" disabled={busy || recoveryCode.replace(/[\s-]/g, '').length !== 6}>{busy ? <><span className="spinner" /> Récupération…</> : 'Remplacer mes clés et me connecter'}</button>
                    <button type="button" className="button-quiet" onClick={() => { setRecoveryStep('request'); setRecoveryMessage(''); }} disabled={busy}>← Redemander un code</button>
                  </form>
                )}
              </div>
            )}

            {authTab === 'import' && (
              <form id="auth-form-import" className="auth-form" onSubmit={(event) => { event.preventDefault(); void restoreBackup(false); }}>
                <p className="input-caption" id="login-backup-help">Sur un nouvel appareil, restaurez le fichier JSON avec son mot de passe. Le compte doit déjà exister.</p>
                <label className="button-secondary auth-secondary import-file-label">{backupFile ? 'Changer de fichier' : 'Choisir le fichier JSON'}
                  <input id="login-backup-file" type="file" accept="application/json,.json" hidden onChange={(event) => void selectBackupFile(event)} />
                </label>
                {backupFile && <p className="input-caption" role="status">Fichier : <strong>{backupFile.name}</strong>{backupFileUsername ? <> · compte détecté : <strong>{backupFileUsername}</strong></> : null} · <button type="button" className="button-quiet" onClick={clearBackupFile}>Retirer</button></p>}
                <label htmlFor="login-backup-pass">Mot de passe de sauvegarde</label>
                <div className="input-wrap"><span aria-hidden="true">⌑</span><input id="login-backup-pass" type="password" autoComplete="current-password" aria-describedby="login-backup-help" value={backupPassphrase} onChange={(event) => setBackupPassphrase(event.target.value)} /></div>
                <button type="submit" id="login-backup-submit" className="button-primary auth-primary" disabled={busy || !backupFile || backupPassphrase.length < 10}>{busy ? <><span className="spinner" /> Restauration…</> : 'Restaurer et se connecter'}</button>
              </form>
            )}
          </div>

          <div className="auth-privacy"><span aria-hidden="true">♧</span><p><strong>Pas de mot de passe d’authentification serveur.</strong> Votre identité est prouvée par une signature Ed25519 ; la clé privée reste chiffrée dans IndexedDB.</p></div>
          <p className="auth-legal">Environnement de démonstration · Cryptographie côté navigateur</p>
        </div>
      </section>
    </main>
  );
}

/** AJOUT : icônes des onglets de connexion (traits simples, héritent de la couleur du texte). */
function AuthTabIcon({ name }) {
  const paths = {
    login: <><path d="M10 17l5-5-5-5" /><path d="M15 12H3" /><path d="M14 3h5a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-5" /></>,
    register: <><circle cx="10" cy="8" r="4" /><path d="M2 21a8 8 0 0 1 13.3-6" /><path d="M19 15v6M16 18h6" /></>,
    recover: <><rect x="3" y="5" width="18" height="14" rx="2" /><path d="M3 7l9 6 9-6" /></>,
    import: <><path d="M12 15V3" /><path d="M7 8l5-5 5 5" /><path d="M5 15v4a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-4" /></>,
  };
  return (
    <svg className="auth-tab-icon" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false">
      {paths[name]}
    </svg>
  );
}
