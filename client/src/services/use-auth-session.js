import { useCallback, useEffect, useRef, useState } from 'react';
import { getAccessTokenUsername, getCurrentUser, login, logout as logoutApi, recoverAndLogin, refreshAccessToken, registerAndLogin, setSessionOwner } from './api.js';
import { ensureUnlocked, lockAllIdentities } from '../crypto/identity-cache.js';
import { isValidUsername, USERNAME_RULES_MESSAGE } from './validation.js';

/**
 * Single owner for browser authentication state: cookie restore, Ed25519 login,
 * in-memory access JWT, refresh scheduling, cross-tab logout and local cleanup.
 * It never persists the access JWT or reads the HttpOnly refresh cookie.
 */
export function useAuthSession({ baseUrl = '' } = {}) {
  const [username, setUsername] = useState('');
  const [authenticated, setAuthenticated] = useState(false);
  const [authToken, setAuthToken] = useState('');
  const [tokenExpiresAt, setTokenExpiresAt] = useState(0);
  const [authRestoring, setAuthRestoring] = useState(true);
  const [identityState, setIdentityState] = useState('checking');
  const [authError, setAuthError] = useState('');
  // AJOUT : code machine de la dernière erreur (ex. IDENTITY_NOT_FOUND) pour proposer la récupération.
  const [authErrorCode, setAuthErrorCode] = useState('');
  const [restoredFromCookie, setRestoredFromCookie] = useState(false);
  const [restoredAccountNotice, setRestoredAccountNotice] = useState('');
  const tokenRef = useRef('');
  const channelRef = useRef(null);
  const activeRef = useRef(true);
  // Compte réellement authentifié dans CET onglet (null si déconnecté).
  const ownerRef = useRef(null);
  // Vrai si un autre compte s'est connecté dans un autre onglet : le cookie de rafraîchissement
  // HttpOnly (un seul par navigateur) ne nous appartient plus. On ne doit alors jamais le révoquer.
  const foreignCookieRef = useRef(false);

  const applyAccessToken = useCallback((session) => {
    if (!session || typeof session.token !== 'string' || !session.token) return;
    const tokenUser = getAccessTokenUsername(session.token);
    if (ownerRef.current && tokenUser && tokenUser !== ownerRef.current) return; // JWT d'un autre compte : ignoré
    tokenRef.current = session.token;
    setAuthToken(session.token);
    setTokenExpiresAt(Number.isFinite(session.expiresAt) ? session.expiresAt : Date.now() + 14 * 60_000);
  }, []);

  const clearLocalAuth = useCallback((message = '', { lock = true, keepUsername = '' } = {}) => {
    tokenRef.current = '';
    ownerRef.current = null;
    setSessionOwner(null);
    setAuthToken('');
    setTokenExpiresAt(0);
    setAuthenticated(false);
    setUsername(keepUsername);
    setIdentityState('unlocked');
    if (lock) lockAllIdentities();
    setAuthError(message);
    setAuthErrorCode('');
    setRestoredAccountNotice('');
  }, []);

  // Un autre compte a remplacé le cookie de session dans ce navigateur : déconnexion LOCALE uniquement
  // (pas de /auth/logout : il révoquerait la session de l'autre compte).
  const handleOwnerMismatch = useCallback((otherUser, expectedUser) => {
    foreignCookieRef.current = true;
    clearLocalAuth(
      `Le compte « ${otherUser} » s’est connecté dans ce navigateur et a remplacé la session de « ${expectedUser} ». Reconnectez-vous (un navigateur ou un profil par compte évite ce conflit).`,
      { keepUsername: expectedUser },
    );
  }, [clearLocalAuth]);

  const broadcast = useCallback((message) => {
    try { channelRef.current?.postMessage(message); } catch { /* BroadcastChannel indisponible */ }
  }, []);

  const forceSignOut = useCallback((message = 'Votre session a expiré. Reconnectez-vous.') => {
    const departing = ownerRef.current;
    const revoke = !foreignCookieRef.current;
    clearLocalAuth(message);
    if (revoke) void logoutApi({ baseUrl }).catch(() => {});
    broadcast({ type: 'logout', username: departing });
  }, [baseUrl, broadcast, clearLocalAuth]);

  const signOut = useCallback(async ({ revoke = true } = {}) => {
    const departing = ownerRef.current;
    const shouldRevoke = revoke && !foreignCookieRef.current;
    // Tear down authenticated WebSockets immediately. Waiting for the HTTP logout
    // round-trip left the server presence map alive during slow/offline requests.
    clearLocalAuth('');
    broadcast({ type: 'logout', username: departing });
    if (shouldRevoke) await logoutApi({ baseUrl }).catch(() => {});
  }, [baseUrl, broadcast, clearLocalAuth]);

  const refresh = useCallback(async () => {
    const refreshed = await refreshAccessToken({ baseUrl });
    applyAccessToken(refreshed);
    return refreshed;
  }, [applyAccessToken, baseUrl]);

  // AJOUT : 3e paramètre `options`.
  //   mode 'register' : options.isPublic (défaut true) et options.email (facultatif) ;
  //   mode 'recover'  : options.code, le code reçu par e-mail (nouvelle identité générée ici).
  const authenticate = useCallback(async (mode, accountName, options = {}) => {
    const localUsername = String(accountName ?? username).trim();
    if (!isValidUsername(localUsername)) throw new Error(USERNAME_RULES_MESSAGE);
    let result;
    if (mode === 'register') {
      result = await registerAndLogin({ baseUrl, username: localUsername, isPublic: options.isPublic !== false, email: options.email ?? '' });
    } else if (mode === 'recover') {
      result = await recoverAndLogin({ baseUrl, username: localUsername, code: options.code ?? '' });
    } else {
      result = await login({ baseUrl, username: localUsername });
    }
    if (!result?.authenticated || typeof result.token !== 'string' || !result.token) {
      throw new Error('Le serveur n’a pas confirmé l’authentification avec un JWT valide.');
    }
    // Ce navigateur appartient désormais à ce compte (le cookie vient d'être réécrit par /auth/verify).
    ownerRef.current = localUsername;
    foreignCookieRef.current = false;
    setSessionOwner(localUsername, { onMismatch: handleOwnerMismatch });
    applyAccessToken(result);
    setUsername(localUsername);
    setIdentityState('unlocked');
    setAuthenticated(true);
    setAuthError('');
    setAuthErrorCode('');
    setRestoredFromCookie(false);
    setRestoredAccountNotice('');
    broadcast({ type: 'login', username: localUsername });
    return result;
  }, [applyAccessToken, baseUrl, broadcast, handleOwnerMismatch, username]);

  // Aucun nom n'est conservé dans le stockage Web : le cookie HttpOnly est la seule autorité.
  // POST /auth/refresh rend un JWT, GET /auth/me donne le compte.
  // Cas multi-comptes : un navigateur n'a qu'UN cookie de rafraîchissement. Si deux comptes sont
  // ouverts dans deux onglets, après un rechargement l'onglet reprend le compte du cookie (le
  // dernier connecté). Ce n'est jamais silencieux : `restoredAccountNotice` l'annonce, et si la
  // clé locale de ce compte manque sur l'appareil, la session serveur est fermée (IDENTITY_NOT_FOUND).
  // Les onglets restés ouverts sans rechargement sont protégés par ownerRef + BroadcastChannel.
  useEffect(() => {
    activeRef.current = true;
    let cancelled = false;
    const restore = async () => {
      try {
        const refreshed = await refreshAccessToken({ baseUrl });
        const currentUser = await getCurrentUser({ baseUrl, token: refreshed.token });
        if (cancelled || !activeRef.current) return;
        const localIdentity = await ensureUnlocked(currentUser.username);
        if (cancelled || !activeRef.current) return;
        if (localIdentity === 'missing') {
          await logoutApi({ baseUrl }).catch(() => {});
          clearLocalAuth(`Aucune clé privée locale pour « ${currentUser.username} » sur cet appareil. Importez une sauvegarde de cette identité, ou récupérez le compte par e-mail.`, { keepUsername: currentUser.username });
          setAuthErrorCode('IDENTITY_NOT_FOUND');
          return;
        }
        ownerRef.current = currentUser.username;
        foreignCookieRef.current = false;
        setSessionOwner(currentUser.username, { onMismatch: handleOwnerMismatch });
        applyAccessToken(refreshed);
        setUsername(currentUser.username);
        setIdentityState(localIdentity === 'unlocked' ? 'unlocked' : 'locked');
        setAuthenticated(true);
        setRestoredFromCookie(true);
        setRestoredAccountNotice(`Session restaurée pour le compte « ${currentUser.username} » (celui de ce navigateur). Pour un autre compte, déconnectez-vous puis reconnectez-vous.`);
        setAuthError('');
      } catch (error) {
        if (cancelled || !activeRef.current) return;
        tokenRef.current = '';
        setAuthToken('');
        setTokenExpiresAt(0);
        setAuthenticated(false);
        setIdentityState('unlocked');
        if (error?.status === 401) {
          // Pas de session serveur : écran de connexion, rien à restaurer.
          setAuthError('');
        } else {
          setAuthError(`Restauration de session impossible : ${error instanceof Error ? error.message : 'erreur réseau'}`);
        }
      } finally {
        if (!cancelled && activeRef.current) setAuthRestoring(false);
      }
    };
    void restore();
    return () => { cancelled = true; activeRef.current = false; };
  }, [applyAccessToken, baseUrl, clearLocalAuth, handleOwnerMismatch]);

  // One refresh scheduler for every authenticated screen and transport.
  useEffect(() => {
    if (!authenticated || !authToken || !tokenExpiresAt) return undefined;
    let cancelled = false;
    let timer = null;
    const schedule = (delay) => {
      if (timer !== null) clearTimeout(timer);
      timer = setTimeout(renew, Math.max(0, delay));
    };
    const renew = async () => {
      try {
        await refresh();
      } catch (error) {
        if (cancelled) return;
        if (error?.code === 'SESSION_OWNER_MISMATCH') return; // déjà traité par handleOwnerMismatch
        if (error?.status === 401 || Date.now() >= tokenExpiresAt) {
          forceSignOut('Votre session a expiré. Reconnectez-vous.');
          return;
        }
        schedule(Math.min(15_000, Math.max(1_000, tokenExpiresAt - Date.now() - 5_000)));
      }
    };
    schedule(Math.max(1_000, tokenExpiresAt - Date.now() - 60_000));
    const onVisible = () => {
      if (document.visibilityState === 'visible' && Date.now() >= tokenExpiresAt - 60_000) void renew();
    };
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      cancelled = true;
      if (timer !== null) clearTimeout(timer);
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, [authenticated, authToken, forceSignOut, refresh, tokenExpiresAt]);

  // A logout in one tab invalidates the UI session in every tab. Refresh-cookie
  // rotation itself is serialized by the Web Locks API when available.
  useEffect(() => {
    if (typeof BroadcastChannel === 'undefined') return undefined;
    const channel = new BroadcastChannel('secureline-auth-session');
    channelRef.current = channel;
    channel.onmessage = (event) => {
      const { type, username: otherUser } = event.data ?? {};
      // Un message ne concerne que le compte nommé : la déconnexion d'un compte ne doit pas
      // fermer la session d'un AUTRE compte ouvert dans un autre onglet du même navigateur.
      if (type === 'logout' && ownerRef.current && (!otherUser || otherUser === ownerRef.current)) {
        clearLocalAuth('Session fermée dans un autre onglet.');
      } else if (type === 'login' && ownerRef.current && otherUser && otherUser !== ownerRef.current) {
        foreignCookieRef.current = true; // le cookie de rafraîchissement a changé de propriétaire
      }
    };
    return () => {
      channel.close();
      if (channelRef.current === channel) channelRef.current = null;
    };
  }, [clearLocalAuth]);

  return {
    username, setUsername, authenticated, authToken, tokenExpiresAt, tokenRef,
    authRestoring, identityState, setIdentityState, authError, authErrorCode, restoredFromCookie, restoredAccountNotice,
    applyAccessToken, authenticate, refresh, signOut, forceSignOut,
  };
}
