import { ed25519 } from '@noble/curves/ed25519.js';
import { SIZES } from './keygen.js';
import { assertBytes, concatBytes, encodeParts, utf8ToBytes } from './bytes.js';
import { bundleMessage, assertUsername } from './bundle.js';

// Contrat du serveur : UTF8("auth-v1") || nonce || UTF8(username).
const AUTH_CONTEXT = 'auth-v1';

/** Signe le défi d'authentification en liant explicitement le nom d'utilisateur. */
export function signChallenge(nonce, username, signPriv) {
  assertBytes(nonce, 32, 'nonce');
  assertUsername(username);
  assertBytes(signPriv, SIZES.ED_PRIV, 'clé privée Ed25519');
  const msg = concatBytes(utf8ToBytes(AUTH_CONTEXT), nonce, utf8ToBytes(username));
  return ed25519.sign(msg, signPriv);
}

// Contrat du serveur (PUT /auth/email) :
//   UTF8("email-v1") || nonce || UTF8(username) || 0x00 || UTF8(email normalisé, ou "" pour supprimer).
// L'adresse est dans les octets signés : la preuve ne vaut que pour CETTE adresse, et le préfixe
// « email-v1 » empêche de la rejouer comme signature de connexion (« auth-v1 »).
const EMAIL_CONTEXT = 'email-v1';

/** Preuve de possession de la clé d'identité pour définir, changer (email) ou supprimer ('' ) l'e-mail de récupération. */
export function signEmailChange(nonce, username, email, signPriv) {
  assertBytes(nonce, 32, 'nonce');
  assertUsername(username);
  if (typeof email !== 'string') throw new TypeError('E-mail invalide.');
  assertBytes(signPriv, SIZES.ED_PRIV, 'clé privée Ed25519');
  const msg = concatBytes(utf8ToBytes(EMAIL_CONTEXT), nonce, utf8ToBytes(username), new Uint8Array([0]), utf8ToBytes(email));
  return ed25519.sign(msg, signPriv);
}

/** Vérifie une signature de défi du serveur existant. */
export function verifyChallenge(signature, nonce, username, signPub) {
  try {
    assertBytes(nonce, 32, 'nonce');
    assertUsername(username);
    assertBytes(signature, SIZES.ED_SIG, 'signature');
    assertBytes(signPub, SIZES.ED_PUB, 'clé publique Ed25519');
  } catch {
    return false;
  }
  const msg = concatBytes(utf8ToBytes(AUTH_CONTEXT), nonce, utf8ToBytes(username));
  return safeVerify(signature, msg, signPub);
}

/** Vérifie le bundle public : sa signature couvre le domaine, le nom et les clés publiques. */
export function verifyBundle(bundle, username = bundle?.username) {
  try {
    assertUsername(username);
    const { signPub, xPub, kemPub, bundleSig } = bundle ?? {};
    assertBytes(signPub, SIZES.ED_PUB, 'signPub');
    assertBytes(xPub, SIZES.X_PUB, 'xPub');
    assertBytes(kemPub, SIZES.KEM_PUB, 'kemPub');
    assertBytes(bundleSig, SIZES.ED_SIG, 'bundleSig');

    return safeVerify(
      bundleSig,
      bundleMessage({ username, signPub, xPub, kemPub }),
      signPub,
    );
  } catch {
    return false;
  }
}

/** Signe un message de protocole avec encodage canonique et séparateur de domaine. */
export function signTranscript(signPriv, label, ...parts) {
  assertBytes(signPriv, SIZES.ED_PRIV, 'clé privée Ed25519');
  if (typeof label !== 'string' || label.length === 0) throw new TypeError('Domaine de signature invalide.');
  return ed25519.sign(encodeParts(label, ...parts), signPriv);
}

export function verifyTranscript(signature, signPub, label, ...parts) {
  if (typeof label !== 'string' || label.length === 0) return false;
  try {
    assertBytes(signature, SIZES.ED_SIG, 'signature');
    assertBytes(signPub, SIZES.ED_PUB, 'clé publique Ed25519');
    return safeVerify(signature, encodeParts(label, ...parts), signPub);
  } catch {
    return false;
  }
}

function safeVerify(signature, msg, pub) {
  try {
    return ed25519.verify(signature, msg, pub);
  } catch {
    return false;
  }
}
