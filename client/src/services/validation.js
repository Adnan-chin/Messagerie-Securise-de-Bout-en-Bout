/**
 * Règle de nom d'utilisateur du client : `^[a-z0-9_]{3,20}$` (minuscules ASCII, chiffres, underscore).
 *
 * C'est le sous-ensemble sûr commun à toutes les routes : le serveur applique cette même règle
 * partout (lib/validation.js : /auth/register, /challenge, /verify, /recovery/*, /users, trames
 * WebSocket, contrainte CHECK de la base). Appliquée ici AVANT tout appel réseau (formulaires,
 * api.js, sauvegarde importée, contacts mémorisés, trames `watch`), elle évite d'envoyer un nom
 * que le serveur refuserait. Le serveur reste l'autorité : cette vérification n'est qu'un confort.
 */
export const USERNAME_PATTERN = /^[a-z0-9_]{3,20}$/;

export function isValidUsername(value) {
  return typeof value === 'string' && USERNAME_PATTERN.test(value);
}

export const USERNAME_RULES_MESSAGE =
  'Le nom doit contenir 3 à 20 caractères : lettres minuscules, chiffres ou underscore (_).';
