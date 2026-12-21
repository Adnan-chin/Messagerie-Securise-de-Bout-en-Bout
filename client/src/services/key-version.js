/**
 * Version des clés d'un contact (`key_version`, servie par GET /users/:username/keys).
 *
 * Le serveur part de 1 à l'inscription et ajoute 1 à chaque récupération de compte par e-mail
 * (POST /auth/recovery/complete) : le contact a alors généré de NOUVELLES clés.
 *
 * RÈGLE DE CONFIANCE : cet entier vient du serveur, donc d'un tiers non fiable pour la sécurité.
 * Le client ne l'utilise QUE pour expliquer ce qui se passe (« ce contact a récupéré son compte »).
 * Il n'accepte jamais une clé à cause de lui : l'acceptation d'une nouvelle `sign_pub` reste la
 * décision explicite de l'utilisateur (épinglage TOFU, contact-pins.js).
 *
 * États renvoyés par assessKeyVersion() :
 *   'unavailable'      le serveur n'envoie pas de key_version (ancien serveur) : rien à dire
 *   'baseline'         aucune version mémorisée : on la mémorise, sans avertissement
 *   'same'             version identique, clé identique
 *   'recovered'        version en hausse ET nouvelle clé d'identité : « a récupéré son compte »
 *   'recovered_same_key' version en hausse mais clé inchangée : incohérent, à signaler
 *   'unexpected_change' nouvelle clé SANS hausse de version : changement inattendu (plus grave)
 *   'rollback'         version plus basse que déjà vue : le serveur présente d'anciennes clés
 */

/** Entier >= 1 ou null (valeur absente, non entière, négative : traitée comme « non fournie »). */
export function normalizeKeyVersion(value) {
  return Number.isSafeInteger(value) && value >= 1 ? value : null;
}

/**
 * @param {{pinnedVersion?: *, receivedVersion?: *, keyChanged: boolean}} input
 *   keyChanged : la sign_pub présentée diffère de l'empreinte épinglée.
 * @returns {{state: string, recovered: boolean, from: number|null, to: number|null, message: string|null}}
 */
export function assessKeyVersion({ pinnedVersion, receivedVersion, keyChanged }) {
  const to = normalizeKeyVersion(receivedVersion);
  const from = normalizeKeyVersion(pinnedVersion);
  const make = (state, message = null) => ({ state, recovered: state === 'recovered' || state === 'recovered_same_key', from, to, message });

  if (to === null) {
    return make(keyChanged ? 'unexpected_change' : 'unavailable');
  }
  if (from === null) {
    // Épingle antérieure à cette fonction (ou premier contact) : pas de point de comparaison.
    // Une version > 1 avec une clé différente prouve au moins une récupération depuis l'épinglage.
    if (keyChanged) return to > 1 ? make('recovered') : make('unexpected_change');
    return make('baseline');
  }
  if (to < from) return make('rollback');
  if (to > from) return keyChanged ? make('recovered') : make('recovered_same_key');
  return keyChanged ? make('unexpected_change') : make('same');
}

/** Texte français affiché à l'utilisateur ; `peer` est le nom du contact. */
export function describeKeyVersion(assessment, peer) {
  const { state, from, to } = assessment;
  const versions = from ? `version des clés ${from} → ${to}` : `version des clés ${to}`;
  switch (state) {
    case 'recovered':
      return `${peer} a récupéré son compte (${versions}) : nouvelle clé d’identité. C’est normal s’il a perdu son appareil, mais vérifiez le numéro de sécurité par un autre canal avant d’accepter.`;
    case 'recovered_same_key':
      return `Le serveur indique que ${peer} a récupéré son compte (${versions}), mais sa clé d’identité n’a pas changé. Cette incohérence est inhabituelle : vérifiez le numéro de sécurité par un autre canal.`;
    case 'unexpected_change':
      return `La clé d’identité de ${peer} a changé SANS récupération de compte déclarée (la version des clés n’a pas augmenté). C’est inhabituel : ce peut être une substitution de clé par le serveur. Vérifiez le numéro de sécurité par un autre canal.`;
    case 'rollback':
      return `Le serveur présente pour ${peer} une version des clés plus ancienne que celle déjà vue (${to} au lieu de ${from}) : retour en arrière suspect. Vérifiez le numéro de sécurité.`;
    default:
      return null;
  }
}
