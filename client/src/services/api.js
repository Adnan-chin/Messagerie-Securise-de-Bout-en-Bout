/** REST client for the endpoints actually exposed by server/src/routes. */
import { bytesToUuid, fromB64, toB64 } from '../crypto/encoding.js';
import { generateIdentity, publicBundle } from '../crypto/keygen.js';
import {
  deleteIdentity, identityStatus, loadIdentity, saveIdentity,
} from '../crypto/keystore.js';
import { getUnlockedIdentity, setUnlockedIdentity } from '../crypto/identity-cache.js';
import { signChallenge, signEmailChange } from '../crypto/signatures.js';
import { isOfflineHeaderB64 } from '../crypto/offline-init.js';
import { isValidUsername, USERNAME_RULES_MESSAGE } from './validation.js';

const ACCESS_TOKEN_TTL_MS = 15 * 60 * 1000; // server/src/middleware/jwt.js: ACCESS_EXPIRES_IN = '15m'
let refreshInFlight = null;

export class ApiError extends Error {
  constructor(message, { status = 0, code = '' } = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

function endpoint(baseUrl = '', path) {
  const base = typeof baseUrl === 'string' ? baseUrl.replace(/\/$/, '') : '';
  return `${base}${path}`;
}

async function requestJson({ baseUrl = '', path, method = 'GET', body, token, retrySafe = method === 'GET', timeoutMs = 12_000 }) {
  const headers = { Accept: 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (token) headers.Authorization = `Bearer ${token}`;
  const serializedBody = body === undefined ? undefined : JSON.stringify(body);
  const attempts = retrySafe ? 3 : 1;
  let lastNetworkError = null;

  for (let attempt = 0; attempt < attempts; attempt += 1) {
    const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
    let response;
    try {
      response = await fetch(endpoint(baseUrl, path), {
        method,
        headers,
        credentials: 'include',
        cache: 'no-store',
        ...(serializedBody === undefined ? {} : { body: serializedBody }),
        ...(controller ? { signal: controller.signal } : {}),
      });
    } catch (cause) {
      lastNetworkError = cause;
      if (attempt + 1 < attempts) {
        await wait([250, 700][attempt] ?? 700);
        continue;
      }
      throw new ApiError(
        `API inaccessible. Vérifiez que le serveur écoute et que l’adresse ${baseUrl || '(même origine)'} est correcte.`,
        { code: controller?.signal.aborted ? 'NETWORK_TIMEOUT' : 'NETWORK_UNAVAILABLE' },
      );
    } finally {
      if (timer !== null) clearTimeout(timer);
    }

    if (retrySafe && [429, 502, 503, 504].includes(response.status) && attempt + 1 < attempts) {
      const retryAfter = Number(response.headers?.get?.('Retry-After'));
      await wait(Number.isFinite(retryAfter) && retryAfter > 0 ? Math.min(retryAfter * 1000, 2_000) : [250, 700][attempt] ?? 700);
      continue;
    }

    // The provided server's /auth/logout intentionally returns HTTP 204 with no body.
    if (response.status === 204) {
      if (!response.ok) throw new ApiError(`Échec HTTP ${response.status} sur ${path}.`, { status: response.status });
      return null;
    }

    let payload;
    try { payload = await response.json(); } catch { payload = null; }
    if (!response.ok) {
      const errorObject = payload?.error && typeof payload.error === 'object' ? payload.error : null;
      const message = errorObject?.message
        ?? payload?.message
        ?? (typeof payload?.error === 'string' ? payload.error : '')
        ?? `Échec HTTP ${response.status} sur ${path}.`;
      const code = errorObject?.code ?? (typeof payload?.error === 'string' ? payload.error : '');
      if (response.status === 429 && (code === 'rate_limited' || !code)) {
        // Limites du serveur (ex. 10 défis/min, 20 vérifications/15 min par IP) : message actionnable.
        const retryAfter = Number(response.headers?.get?.('Retry-After'));
        const wait = Number.isFinite(retryAfter) && retryAfter > 0 ? ` Réessayez dans ${Math.ceil(retryAfter)} s.` : ' Patientez un instant avant de réessayer.';
        throw new ApiError(`Trop de requêtes vers le serveur.${wait}`, { status: 429, code: 'rate_limited' });
      }
      throw new ApiError(String(message || `Échec HTTP ${response.status} sur ${path}.`), {
        status: response.status,
        code: String(code || ''),
      });
    }

    if (!payload || typeof payload !== 'object') {
      throw new ApiError(`Réponse JSON invalide sur ${path}.`, { status: response.status });
    }
    return payload;
  }

  throw new ApiError('La requête a échoué après plusieurs tentatives réseau.', { code: lastNetworkError ? 'NETWORK_UNAVAILABLE' : 'REQUEST_FAILED' });
}

function assertUsername(username) {
  if (!isValidUsername(username)) throw new ApiError(USERNAME_RULES_MESSAGE, { code: 'INVALID_USERNAME' });
}

/**
 * Reads exp only to schedule a refresh. The token is still validated exclusively
 * by the server; if the PQ-JWT payload cannot be decoded, use the server's 15m
 * access-token contract as a conservative scheduling fallback.
 */
export function getAccessTokenExpiry(token, now = Date.now()) {
  try {
    const payloadPart = token.split('.')[1];
    if (!payloadPart) throw new Error('missing JWT payload');
    const base64 = payloadPart.replace(/-/g, '+').replace(/_/g, '/');
    const padded = base64.padEnd(Math.ceil(base64.length / 4) * 4, '=');
    const binary = globalThis.atob(padded);
    const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
    const payload = JSON.parse(new TextDecoder().decode(bytes));
    bytes.fill(0);
    if (Number.isFinite(payload.exp) && payload.exp > 0) return payload.exp * 1000;
  } catch {
    // Keep login compatible with JWT implementations whose payload encoding
    // is not exposed in a browser-friendly form.
  }
  return now + ACCESS_TOKEN_TTL_MS;
}

function authResult(username, token) {
  if (typeof token !== 'string' || token.length === 0) {
    throw new ApiError('Réponse du serveur sans JWT attendu : la session n’a pas été ouverte.', { code: 'TOKEN_MISSING' });
  }
  // Une seule lecture de l'horloge : deux Date.now() successifs donnaient 899 s au lieu de 900 s.
  const now = Date.now();
  const expiresAt = getAccessTokenExpiry(token, now);
  return {
    authenticated: true,
    username,
    token,
    expiresAt,
    expiresIn: Math.max(1, Math.round((expiresAt - now) / 1000)),
    authType: 'bearer-jwt',
  };
}

/** Lit le nom d'utilisateur (claim `username`) du JWT, sans le valider : la validation reste côté serveur. */
export function getAccessTokenUsername(token) {
  try {
    const payloadPart = String(token).split('.')[1];
    if (!payloadPart) return '';
    const base64 = payloadPart.replace(/-/g, '+').replace(/_/g, '/');
    const padded = base64.padEnd(Math.ceil(base64.length / 4) * 4, '=');
    const bytes = Uint8Array.from(globalThis.atob(padded), (char) => char.charCodeAt(0));
    const payload = JSON.parse(new TextDecoder().decode(bytes));
    return typeof payload?.username === 'string' ? payload.username : '';
  } catch {
    return '';
  }
}

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Propriétaire attendu du cookie de rafraîchissement HttpOnly. Le cookie `rt` est UNIQUE par navigateur :
 * si un autre compte se connecte dans un autre onglet, il le remplace, et /auth/refresh renverrait alors
 * le JWT de CET autre compte. Tant qu'un propriétaire est déclaré, un JWT d'un autre utilisateur est
 * refusé avant d'atteindre l'application (jamais adopté, jamais envoyé au serveur comme s'il était le nôtre).
 */
let sessionOwner = null;
let ownerMismatchHandler = null;
export function setSessionOwner(username, { onMismatch = null } = {}) {
  sessionOwner = typeof username === 'string' && username ? username : null;
  ownerMismatchHandler = sessionOwner ? onMismatch : null;
}

async function performRefresh(baseUrl) {
  // The backend returns 409 while another tab is rotating the same cookie.
  // Retry after that response so the browser can send the newly-set cookie.
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      const result = await requestJson({ baseUrl, path: '/auth/refresh', method: 'POST' });
      const tokenUser = getAccessTokenUsername(result.token);
      if (sessionOwner && tokenUser && tokenUser !== sessionOwner) {
        const expected = sessionOwner;
        try { ownerMismatchHandler?.(tokenUser, expected); } catch { /* le handler ne doit pas masquer l'erreur */ }
        throw new ApiError(
          `Le compte « ${tokenUser} » s’est connecté dans ce navigateur et a remplacé la session de « ${expected} ». Reconnectez-vous.`,
          { code: 'SESSION_OWNER_MISMATCH' },
        );
      }
      return authResult(tokenUser, result.token);
    } catch (error) {
      if (error?.status !== 409 || error?.code !== 'refresh_in_progress' || attempt === 2) throw error;
      await wait(200 * (attempt + 1));
    }
  }
  throw new ApiError('Impossible de renouveler la session.', { code: 'REFRESH_FAILED' });
}

/**
 * POST /auth/refresh: the browser sends the HttpOnly `rt` cookie automatically.
 * Concurrent callers in this tab share one rotation request; the server handles
 * cross-tab races with a short 409 grace window.
 */
export function refreshAccessToken({ baseUrl = '' } = {}) {
  if (refreshInFlight?.baseUrl === baseUrl) return refreshInFlight.promise;
  const lockManager = globalThis.navigator?.locks;
  const refresh = lockManager?.request
    ? lockManager.request('secureline-auth-cookie-refresh', () => performRefresh(baseUrl))
    : performRefresh(baseUrl);
  const promise = refresh.finally(() => {
    if (refreshInFlight?.promise === promise) refreshInFlight = null;
  });
  refreshInFlight = { baseUrl, promise };
  return promise;
}

/** GET /auth/me gives the authenticated account name after cookie-based restore. */
export async function getCurrentUser({ baseUrl = '', token }) {
  if (typeof token !== 'string' || token.length === 0) {
    throw new ApiError('JWT de session manquant.', { code: 'TOKEN_MISSING' });
  }
  const result = await requestJson({ baseUrl, path: '/auth/me', token });
  if (!Number.isSafeInteger(result.userId) || result.userId <= 0 || !isValidUsername(result.username)) {
    throw new ApiError('Réponse invalide sur /auth/me : identité authentifiée mal formée.');
  }
  return { userId: result.userId, username: result.username };
}

function encodePublicBundle(identity) {
  const bundle = publicBundle(identity);
  return {
    sign_pub: toB64(bundle.signPub),
    x25519_pub: toB64(bundle.xPub),
    kem_pub: toB64(bundle.kemPub),
    bundle_sig: toB64(bundle.bundleSig),
  };
}

async function loadLocalIdentity(username, passphrase) {
  // Identité déjà déverrouillée dans cet onglet : pas besoin de relire IndexedDB.
  const cached = getUnlockedIdentity(username);
  if (cached) return cached;
  // Le magasin chiffre automatiquement les anciens enregistrements en clair ; seule la migration
  // de l'ancien format Argon2id/XChaCha consomme encore une phrase historique.
  const identity = await loadIdentity(username, passphrase === undefined ? {} : { passphrase });
  if (!(identity?.signPriv instanceof Uint8Array) || !(identity?.signPub instanceof Uint8Array)) {
    throw new ApiError(
      `Aucune identité privée locale pour « ${username} » sur cet appareil. Restaurez une sauvegarde JSON, ou utilisez « Clé perdue ? Récupérer par e-mail » si un e-mail de récupération confirmé est lié au compte.`,
      { code: 'IDENTITY_NOT_FOUND' },
    );
  }
  return identity;
}

async function loginWithIdentity(baseUrl, username, identity) {
  // POST /auth/challenge -> a one-use 32-byte Base64 nonce.
  const challenge = await requestJson({ baseUrl, path: '/auth/challenge', method: 'POST', body: { username } });
  if (typeof challenge.nonce !== 'string') {
    throw new ApiError('Le serveur n’a pas renvoyé le nonce attendu (Base64).');
  }

  let nonce;
  try {
    nonce = fromB64(challenge.nonce);
  } catch {
    throw new ApiError('Le nonce renvoyé par le serveur n’est pas un Base64 valide.');
  }
  if (nonce.length !== 32) {
    nonce.fill(0);
    throw new ApiError('Taille de nonce incorrecte : le serveur doit renvoyer 32 octets.');
  }

  // The server verifies UTF8('auth-v1') || nonce || UTF8(username).
  const signature = signChallenge(nonce, username, identity.signPriv);
  try {
    const result = await requestJson({
      baseUrl,
      path: '/auth/verify',
      method: 'POST',
      body: { username, nonce: challenge.nonce, signature: toB64(signature) },
    });
    return authResult(username, result.token);
  } finally {
    nonce.fill(0);
    signature.fill(0);
  }
}

/**
 * Creates a long-term identity locally, publishes only its public keys, then signs in.
 * Le stockage local est toujours chiffré par une CryptoKey AES-GCM non extractible.
 */
/**
 * AJOUT : `isPublic` (par défaut true) est envoyé au serveur dans `is_public`.
 *   true  -> le compte apparaît dans la liste GET /users de tout le monde ;
 *   false -> compte privé : trouvable seulement avec son nom exact.
 * Le choix peut être changé plus tard avec setMyVisibility().
 */
export async function registerAndLogin({ baseUrl = '', username, isPublic = true, email = '' }) {
  assertUsername(username);
  // E-mail de récupération facultatif : vérifié AVANT de générer la moindre clé.
  const recoveryEmail = normalizeEmailInput(email);
  if (recoveryEmail === null) {
    throw new ApiError('Adresse e-mail de récupération invalide.', { code: 'INVALID_EMAIL' });
  }
  const existing = (await identityStatus(username)) !== 'none';
  if (existing) {
    throw new ApiError(
      `Une identité locale existe déjà pour « ${username} ». Utilisez « Se connecter » afin de conserver les mêmes clés.`,
      { code: 'IDENTITY_ALREADY_EXISTS' },
    );
  }

  const identity = generateIdentity(username);
  await saveIdentity(username, identity);

  let registration;
  try {
    registration = await requestJson({
      baseUrl,
      path: '/auth/register',
      method: 'POST',
      // AJOUT : is_public doit être un vrai booléen (le serveur refuse "true" ou 1).
      // `email` n'est envoyé que s'il a été saisi (le serveur le confirme ensuite par code).
      body: {
        username,
        ...encodePublicBundle(identity),
        is_public: isPublic !== false,
        ...(recoveryEmail ? { email: recoveryEmail } : {}),
      },
    });
  } catch (error) {
    // On an explicit HTTP rejection registration did not succeed: remove this new key.
    // A network error is ambiguous; keep it because the server may have committed it.
    if (error instanceof ApiError && error.status > 0) {
      await deleteIdentity(username).catch(() => {});
    }
    throw error;
  }

  // Keep the key if registration succeeded but challenge-response later fails.
  setUnlockedIdentity(username, identity);
  const session = await loginWithIdentity(baseUrl, username, identity);
  // 'sent' | 'pending' (envoi en cours) | 'failed' (le serveur n'a pas pu envoyer le courriel) | 'none'.
  return { ...session, emailVerification: normalizeEmailVerification(registration?.email_verification) };
}

/** Authentification Ed25519 par défi ; les clés privées ne sont jamais envoyées au serveur. */
export async function login({ baseUrl = '', username, passphrase }) {
  assertUsername(username);
  const identity = await loadLocalIdentity(username, passphrase);
  setUnlockedIdentity(username, identity);
  return loginWithIdentity(baseUrl, username, identity);
}

// ---------------------------------------------------------------------------
// AJOUT : e-mail de récupération et récupération de compte par e-mail.
//
// Le serveur ne stocke que des clés PUBLIQUES : il ne peut pas rendre une clé
// privée perdue. La récupération génère donc une NOUVELLE identité dans ce
// navigateur et la fait remplacer côté serveur, après preuve de possession de
// l'e-mail confirmé (code à usage unique). Les anciens messages chiffrés pour
// l'ancienne clé restent illisibles ; les contacts verront un changement de clé.
// ---------------------------------------------------------------------------
// Même règle que server/src/lib/validation.js (EMAIL_RE) : atomes séparés par des points, domaine à
// libellés alphanumériques, TLD alphabétique de 2 caractères ou plus ; ni espace, ni guillemet, ni chevron.
const EMAIL_ATOM = "[\\p{L}\\p{N}!#$%&'*+/=?^_`{|}~-]+";
const EMAIL_LABEL = '[\\p{L}\\p{N}](?:[\\p{L}\\p{N}-]{0,61}[\\p{L}\\p{N}])?';
const EMAIL_RE = new RegExp(`^${EMAIL_ATOM}(?:\\.${EMAIL_ATOM})*@(?:${EMAIL_LABEL}\\.)+[\\p{L}]{2,63}$`, 'u');
const OTP_LETTERS = 'ABCDEFGHJKLMNPQRSTUVWXYZ';        // même alphabet que server/src/lib/otp.js

/** '' -> '' (pas d'e-mail) ; adresse valide -> minuscules ; sinon null. */
export function normalizeEmailInput(value) {
  if (value === undefined || value === null) return '';
  if (typeof value !== 'string') return null;
  const email = value.trim().toLowerCase();
  if (!email) return '';
  const at = email.lastIndexOf('@');
  return email.length <= 254 && at >= 1 && at <= 64 && EMAIL_RE.test(email) ? email : null;
}

/** « k7m-4p2 » -> « K7M4P2 » ; null si ce ne peut pas être un code (3 lettres + 3 chiffres, sans I ni O). */
export function normalizeOtpInput(value) {
  if (typeof value !== 'string' || value.length > 16) return null;
  const code = value.toUpperCase().replace(/[\s-]/g, '');
  if (!/^[A-Z0-9]{6}$/.test(code)) return null;
  let letters = 0;
  let digits = 0;
  for (const char of code) {
    if (OTP_LETTERS.includes(char)) letters += 1;
    else if (char >= '0' && char <= '9') digits += 1;
    else return null;
  }
  return letters === 3 && digits === 3 ? code : null;
}

const OTP_FORMAT_MESSAGE = 'Le code comporte 6 caractères : 3 lettres et 3 chiffres (ex. K7M-4P2).';

function assertToken(token) {
  if (typeof token !== 'string' || token.length === 0) {
    throw new ApiError('JWT de session manquant.', { code: 'TOKEN_MISSING' });
  }
}

/** Traduit les refus du serveur liés aux codes en messages compréhensibles. */
function otpError(error) {
  if (error instanceof ApiError) {
    if (error.code === 'invalid_code') return new ApiError('Code invalide, déjà utilisé ou expiré. Demandez un nouveau code.', { status: error.status, code: 'invalid_code' });
    if (error.code === 'cooldown') return new ApiError('Un code vient d’être envoyé. Patientez une minute avant d’en redemander un.', { status: error.status, code: 'cooldown' });
    if (error.code === 'mail_unavailable') return new ApiError('Le serveur n’a pas pu envoyer le courriel (service de messagerie indisponible). Réessayez dans quelques instants ; si cela persiste, contactez l’administrateur.', { status: error.status, code: 'mail_unavailable' });
  }
  return error;
}

const EMAIL_VERIFICATION_STATES = new Set(['sent', 'pending', 'failed', 'none']);
function normalizeEmailVerification(value) {
  return EMAIL_VERIFICATION_STATES.has(value) ? value : 'none';
}

/** GET /auth/email -> { hasEmail, emailVerified, emailMasked } (adresse masquée par le serveur). */
export async function getEmailStatus({ baseUrl = '', token }) {
  assertToken(token);
  const result = await requestJson({ baseUrl, path: '/auth/email', token });
  return {
    hasEmail: result.has_email === true,
    emailVerified: result.email_verified === true,
    emailMasked: typeof result.email_masked === 'string' ? result.email_masked : '',
  };
}

/** POST /auth/email/confirm : confirme l'e-mail de récupération avec le code reçu. */
export async function confirmEmail({ baseUrl = '', token, code }) {
  assertToken(token);
  const clean = normalizeOtpInput(code);
  if (!clean) throw new ApiError(OTP_FORMAT_MESSAGE, { code: 'INVALID_CODE_FORMAT' });
  try {
    const result = await requestJson({ baseUrl, path: '/auth/email/confirm', method: 'POST', token, body: { code: clean } });
    return result.email_verified === true;
  } catch (error) {
    throw otpError(error);
  }
}

/** POST /auth/email/resend : renvoie le code de confirmation (délai minimal d'une minute). */
export async function resendEmailCode({ baseUrl = '', token }) {
  assertToken(token);
  try {
    const result = await requestJson({ baseUrl, path: '/auth/email/resend', method: 'POST', token });
    return result?.email_verified === true ? 'already_verified' : 'sent';
  } catch (error) {
    throw otpError(error);
  }
}

/**
 * PUT /auth/email : définit, change (email = adresse) ou supprime (email = '' / null) l'e-mail de
 * récupération APRÈS connexion. Facultatif, comme à l'inscription.
 *
 * Le JWT seul ne suffit pas : changer cet e-mail permettrait de remplacer les clés du compte par
 * récupération. Le client prouve donc qu'il détient la clé d'identité en signant un défi frais
 * (voir signEmailChange) ; la clé privée ne quitte jamais l'appareil.
 *
 * Retourne { hasEmail, emailVerified, emailMasked, emailVerification } avec emailVerification =
 * 'sent' | 'pending' | 'failed' | 'none'. Un nouvel e-mail n'est utilisable pour la récupération
 * qu'après confirmation par code (confirmEmail).
 */
export async function setRecoveryEmail({ baseUrl = '', token, username, email }) {
  assertToken(token);
  assertUsername(username);
  const wanted = email === null || email === undefined ? '' : normalizeEmailInput(email);
  if (wanted === null) throw new ApiError('Adresse e-mail de récupération invalide.', { code: 'INVALID_EMAIL' });

  // Identité déverrouillée (cache) ou relue depuis IndexedDB ; sinon IDENTITY_NOT_FOUND (message explicite).
  const identity = await loadLocalIdentity(username);
  const challenge = await requestJson({ baseUrl, path: '/auth/challenge', method: 'POST', body: { username } });
  let nonce;
  try {
    nonce = fromB64(challenge.nonce);
  } catch {
    throw new ApiError('Le nonce renvoyé par le serveur n’est pas un Base64 valide.');
  }
  if (nonce.length !== 32) {
    nonce.fill(0);
    throw new ApiError('Taille de nonce incorrecte : le serveur doit renvoyer 32 octets.');
  }
  const signature = signEmailChange(nonce, username, wanted, identity.signPriv);
  try {
    const result = await requestJson({
      baseUrl,
      path: '/auth/email',
      method: 'PUT',
      token,
      body: { email: wanted === '' ? null : wanted, nonce: challenge.nonce, signature: toB64(signature) },
    });
    return {
      hasEmail: result.has_email === true,
      emailVerified: result.email_verified === true,
      emailMasked: typeof result.email_masked === 'string' ? result.email_masked : '',
      emailVerification: normalizeEmailVerification(result.email_verification),
    };
  } catch (error) {
    throw otpError(error);
  } finally {
    nonce.fill(0);
    signature.fill(0);
  }
}

/**
 * POST /auth/recovery/start : demande un code de récupération.
 * Le serveur répond toujours 202 (il ne révèle pas si le compte ou l'e-mail existe) ;
 * le code n'est envoyé que si le nom ET l'e-mail correspondent à un e-mail confirmé.
 */
export async function startRecovery({ baseUrl = '', username, email }) {
  assertUsername(username);
  const recoveryEmail = normalizeEmailInput(email);
  if (!recoveryEmail) throw new ApiError('Saisissez l’adresse e-mail de récupération liée au compte.', { code: 'INVALID_EMAIL' });
  const result = await requestJson({ baseUrl, path: '/auth/recovery/start', method: 'POST', body: { username, email: recoveryEmail } });
  return { expiresIn: Number.isFinite(result?.expires_in) ? result.expires_in : 600 };
}

function wipeIdentity(identity) {
  for (const field of ['signPriv', 'xPriv', 'kemPriv']) identity?.[field]?.fill?.(0);
}

/**
 * POST /auth/recovery/complete puis connexion Ed25519 avec la NOUVELLE clé.
 * La nouvelle identité n'est écrite dans IndexedDB qu'après acceptation par le serveur :
 * un code refusé ne touche jamais à une éventuelle identité locale existante.
 */
export async function recoverAndLogin({ baseUrl = '', username, code }) {
  assertUsername(username);
  const clean = normalizeOtpInput(code);
  if (!clean) throw new ApiError(OTP_FORMAT_MESSAGE, { code: 'INVALID_CODE_FORMAT' });

  const identity = generateIdentity(username);
  try {
    await requestJson({
      baseUrl,
      path: '/auth/recovery/complete',
      method: 'POST',
      body: { username, code: clean, ...encodePublicBundle(identity) },
    });
  } catch (error) {
    wipeIdentity(identity);
    if (error instanceof ApiError && error.status === 0) {
      throw new ApiError('Réponse du serveur perdue pendant la récupération. Si les clés ont été remplacées, le code est consommé : demandez un nouveau code et recommencez.', { code: error.code });
    }
    throw otpError(error);
  }

  // Le serveur détient maintenant les nouvelles clés publiques : on remplace l'identité locale
  // et on efface les sessions chiffrées liées à l'ancienne clé (elles ne pourraient plus servir).
  await deleteIdentity(username).catch(() => {});
  await saveIdentity(username, identity);
  setUnlockedIdentity(username, identity);
  return loginWithIdentity(baseUrl, username, identity);
}

/**
 * GET /users -> [{ username, online }], authenticated with a Bearer JWT.
 *
 * AJOUT (comptes publics / privés) :
 * - sans `q` : le serveur renvoie les comptes PUBLICS uniquement ;
 * - avec `q` : comptes publics dont le nom commence par `q`, PLUS le compte
 *   dont le nom vaut exactement `q`, même s'il est privé. C'est la seule façon
 *   de trouver un compte privé.
 * `q` suit la règle des noms (minuscules, chiffres, _), 0 à 20 caractères.
 */
export async function getUsers({ baseUrl = '', token, q } = {}) {
  if (typeof token !== 'string' || token.length === 0) {
    throw new ApiError('JWT de session manquant.', { code: 'TOKEN_MISSING' });
  }
  let path = '/users';
  if (q !== undefined && q !== '') {
    if (typeof q !== 'string' || !/^[a-z0-9_]{1,20}$/.test(q)) {
      throw new ApiError(USERNAME_RULES_MESSAGE, { code: 'INVALID_USERNAME' });
    }
    path = `/users?${new URLSearchParams({ q })}`;
  }
  const result = await requestJson({ baseUrl, path, token });
  if (!Array.isArray(result)) {
    throw new ApiError('Réponse invalide sur /users : un tableau de contacts était attendu.');
  }
  return result.map((user) => {
    if (!user || typeof user.username !== 'string' || user.username.length < 1 || user.username.length > 64 || typeof user.online !== 'boolean') {
      throw new ApiError('Réponse invalide sur /users : contact ou état de présence mal formé.');
    }
    // Existing databases may contain names accepted by auth.js but rejected by
    // users.js' stricter key route. Keep listing those records, but mark them unusable.
    return { username: user.username, online: user.online, compatible: isValidUsername(user.username) };
  });
}

/**
 * AJOUT : GET /users/me/visibility -> true (public) ou false (privé).
 * Sert à afficher l'état du réglage « Profil public » du compte connecté.
 */
export async function getMyVisibility({ baseUrl = '', token }) {
  if (typeof token !== 'string' || token.length === 0) {
    throw new ApiError('JWT de session manquant.', { code: 'TOKEN_MISSING' });
  }
  const result = await requestJson({ baseUrl, path: '/users/me/visibility', token });
  if (typeof result.is_public !== 'boolean') {
    throw new ApiError('Réponse invalide sur /users/me/visibility.');
  }
  return result.is_public;
}

/**
 * AJOUT : PATCH /users/me/visibility { is_public }.
 * Le serveur met aussi à jour la présence en direct : passer en privé retire
 * le compte des listes des autres utilisateurs (sauf ceux qui l'ont cherché
 * par son nom exact).
 */
export async function setMyVisibility({ baseUrl = '', token, isPublic }) {
  if (typeof token !== 'string' || token.length === 0) {
    throw new ApiError('JWT de session manquant.', { code: 'TOKEN_MISSING' });
  }
  if (typeof isPublic !== 'boolean') throw new ApiError('isPublic doit être un booléen.');
  const result = await requestJson({
    baseUrl, path: '/users/me/visibility', method: 'PATCH', token, body: { is_public: isPublic },
  });
  if (typeof result.is_public !== 'boolean') {
    throw new ApiError('Réponse invalide sur /users/me/visibility.');
  }
  return result.is_public;
}

/** GET /users/:username/keys. The caller must verify bundle_sig before using these keys. */
export async function getPublicBundle({ baseUrl = '', token, username }) {
  assertUsername(username);
  if (typeof token !== 'string' || token.length === 0) {
    throw new ApiError('JWT de session manquant.', { code: 'TOKEN_MISSING' });
  }
  const encodedUsername = encodeURIComponent(username);
  return requestJson({ baseUrl, path: `/users/${encodedUsername}/keys`, token });
}


// REST store-and-forward contract implemented by server/src/routes/messages.js.
// `header` is a small version marker for the opaque client frame. The server
// stores it verbatim and the client verifies it before processing a mailbox row.
export const MAILBOX_HEADER_B64 = 'U0xNMQ=='; // UTF-8 "SLM1"
const UUID_V4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

/** Curseur de page : le serveur renvoie `next_after: "0"` quand la boîte est vide (aucun message). */
function normalizeCursor(value) {
  if (value === '0' || value === 0) return '0';
  return normalizeMessageId(value);
}

function normalizeMessageId(value) {
  if (typeof value === 'string' && /^[1-9][0-9]{0,18}$/.test(value)) return value;
  if (Number.isSafeInteger(value) && value > 0) return String(value);
  throw new ApiError('Identifiant de message retourné par le serveur invalide.');
}

/** Stores one already encrypted ratchet message. POST /messages is idempotent for the same session/epoch/counter/bytes. */
export async function storeMailboxMessage({ baseUrl = '', token, to, frame }) {
  assertUsername(to);
  if (typeof token !== 'string' || !token) throw new ApiError('JWT de session manquant.', { code: 'TOKEN_MISSING' });
  if (frame?.type !== 'message' || typeof frame.sid !== 'string'
    || !Number.isInteger(frame.epoch) || frame.epoch < 0 || frame.epoch > 0x7fffffff
    || !Number.isInteger(frame.counter) || frame.counter < 0 || frame.counter > 0x7fffffff
    || typeof frame.nonce !== 'string' || typeof frame.ct !== 'string') {
    throw new ApiError('Trame chiffrée incompatible avec le contrat de la boîte aux lettres.', { code: 'INVALID_MAILBOX_FRAME' });
  }
  // Mêmes bornes que POST /messages côté serveur : on refuse avant tout appel réseau
  // une trame que le serveur rejetterait (nonce XChaCha20 de 24 octets, ciphertext 16 o – 64 Ko).
  try {
    const nonceBytes = fromB64(frame.nonce);
    const ctBytes = fromB64(frame.ct);
    const sizeOk = nonceBytes.length === 24 && ctBytes.length >= 16 && ctBytes.length <= 64 * 1024;
    nonceBytes.fill(0);
    ctBytes.fill(0);
    if (!sizeOk) throw new RangeError('size');
  } catch {
    throw new ApiError('Trame chiffrée incompatible avec le contrat de la boîte aux lettres : nonce (24 octets) ou ciphertext (16 o – 64 Ko) invalide.', { code: 'INVALID_MAILBOX_FRAME' });
  }
  let sessionId;
  try {
    const sidBytes = fromB64(frame.sid);
    sessionId = bytesToUuid(sidBytes);
    sidBytes.fill(0);
  } catch {
    throw new ApiError('Identifiant de session chiffré invalide.', { code: 'INVALID_MAILBOX_SESSION' });
  }
  if (!UUID_V4_RE.test(sessionId)) throw new ApiError('La session doit utiliser un UUID v4.', { code: 'INVALID_MAILBOX_SESSION' });
  // `hdr` : en-tête d'ouverture hors ligne (SLM2) ; sinon simple marqueur de version (SLM1).
  if (frame.hdr !== undefined && !isOfflineHeaderB64(frame.hdr)) {
    throw new ApiError('En-tête d’ouverture hors ligne invalide.', { code: 'INVALID_MAILBOX_FRAME' });
  }
  const mailboxHeader = frame.hdr ?? MAILBOX_HEADER_B64;
  const result = await requestJson({
    baseUrl,
    path: '/messages',
    method: 'POST',
    token,
    retrySafe: true, // the server guarantees idempotency on (session_id, epoch, counter)
    body: {
      to,
      session_id: sessionId,
      epoch: frame.epoch,
      counter: frame.counter,
      header: mailboxHeader,
      nonce: frame.nonce,
      ciphertext: frame.ct,
    },
  });
  return { id: normalizeMessageId(result.id), duplicate: result.duplicate === true, createdAt: result.created_at ?? null };
}

/** Fetches the authenticated user's own mailbox. Message ids remain decimal strings (BIGINT-safe). */
export async function fetchMailboxMessages({ baseUrl = '', token, after = '0', limit = 50 }) {
  if (typeof token !== 'string' || !token) throw new ApiError('JWT de session manquant.', { code: 'TOKEN_MISSING' });
  if (!(after === '0' || /^[1-9][0-9]{0,18}$/.test(String(after)))) throw new ApiError('Curseur de boîte aux lettres invalide.');
  if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw new ApiError('Taille de page de boîte aux lettres invalide.');
  const query = new URLSearchParams({ after: String(after), limit: String(limit) });
  const result = await requestJson({ baseUrl, path: `/messages?${query}`, token, retrySafe: true });
  if (!Array.isArray(result.messages) || typeof result.more !== 'boolean') {
    throw new ApiError('Réponse invalide de /messages : boîte aux lettres mal formée.');
  }
  const messages = result.messages.map((item) => {
    const id = normalizeMessageId(item?.id);
    if (!isValidUsername(item.from) || typeof item.session_id !== 'string' || !UUID_V4_RE.test(item.session_id)
      || !Number.isInteger(item.epoch) || item.epoch < 0 || item.epoch > 0x7fffffff
      || !Number.isInteger(item.counter) || item.counter < 0 || item.counter > 0x7fffffff
      || !(item.header === MAILBOX_HEADER_B64 || isOfflineHeaderB64(item.header)) || typeof item.nonce !== 'string' || typeof item.ciphertext !== 'string') {
      throw new ApiError(`Message ${id} de la boîte aux lettres non conforme au contrat client.`);
    }
    // Validate canonical Base64 and server-enforced sizes before passing it to the crypto module.
    try {
      const nonce = fromB64(item.nonce);
      const ct = fromB64(item.ciphertext);
      if (nonce.length !== 24 || ct.length < 16 || ct.length > 64 * 1024) throw new Error('size');
      nonce.fill(0);
      ct.fill(0);
    } catch {
      throw new ApiError(`Message ${id} contient un ciphertext ou un nonce invalide.`);
    }
    return { id, from: item.from, session_id: item.session_id, epoch: item.epoch, counter: item.counter,
      header: item.header, nonce: item.nonce, ciphertext: item.ciphertext, created_at: item.created_at ?? null };
  });
  const nextAfter = result.next_after === undefined ? String(after) : normalizeCursor(result.next_after);
  return { messages, next_after: nextAfter, more: result.more };
}

/** Deletes only messages that the client has authenticated and persisted locally. */
export async function acknowledgeMailboxMessages({ baseUrl = '', token, ids }) {
  if (!Array.isArray(ids) || ids.length < 1 || ids.length > 500) throw new ApiError('La liste d’acquittement doit contenir 1 à 500 identifiants.');
  const clean = ids.map(normalizeMessageId);
  if (new Set(clean).size !== clean.length) throw new ApiError('La liste d’acquittement contient des doublons.');
  const result = await requestJson({ baseUrl, path: '/messages/ack', method: 'POST', token, retrySafe: true, body: { ids: clean } });
  if (!Number.isInteger(result.deleted) || result.deleted < 0) throw new ApiError('Réponse invalide de /messages/ack.');
  return result.deleted;
}

/**
 * Scans the pending mailbox to discover senders after login/reconnect.
 * The backend only pushes `inbox` notifications while a recipient is online;
 * it does not replay notifications emitted before login, so the client must
 * poll this endpoint until the mailbox is drained.
 */
export async function discoverPendingMailboxSenders({ baseUrl = '', token, limit = 100, maxPages = 3 } = {}) {
  if (typeof token !== 'string' || !token) throw new ApiError('JWT de session manquant.', { code: 'TOKEN_MISSING' });
  if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw new ApiError('Taille de page de découverte invalide.');
  if (!Number.isInteger(maxPages) || maxPages < 1 || maxPages > 20) throw new ApiError('Nombre de pages de découverte invalide.');

  const senders = new Set();
  let after = '0';
  let scanned = 0;
  let more = false;
  for (let pageIndex = 0; pageIndex < maxPages; pageIndex += 1) {
    const page = await fetchMailboxMessages({ baseUrl, token, after, limit });
    for (const message of page.messages) senders.add(message.from);
    scanned += page.messages.length;
    more = page.more;
    if (!page.more || page.messages.length === 0 || page.next_after === after) {
      more = false;
      break;
    }
    after = page.next_after;
  }
  return { senders: [...senders], scanned, more };
}


/** Revokes the current device's refresh-token family using the HttpOnly cookie. */
export async function logout({ baseUrl = '' } = {}) {
  // Do not let an in-flight rotation set a fresh cookie after logout clears it.
  if (refreshInFlight) await refreshInFlight.promise.catch(() => {});
  return requestJson({ baseUrl, path: '/auth/logout', method: 'POST' });
}
