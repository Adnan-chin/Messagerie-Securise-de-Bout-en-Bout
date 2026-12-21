// Chiffrement authentifié XChaCha20-Poly1305 (AEAD) avec @noble/ciphers.
//
// Remarque : le guide recommandait libsodium (crypto_aead_xchacha20poly1305_ietf_*).
// La construction est identique (XChaCha20-Poly1305 « IETF », nonce de 24 octets,
// tag de 16 octets) ; test/aead-interop.test.js vérifie l'interopérabilité dans les
// deux sens avec libsodium (conservé en devDependency). Avantage : plus de module
// WebAssembly de ~1 Mo dans le bundle, et même famille de bibliothèques (noble) que
// le reste du module crypto.
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { concatBytes } from '@noble/hashes/utils.js';
import { assertBytes } from './bytes.js';

export const AEAD_SIZES = Object.freeze({ KEY: 32, NONCE: 24, TAG: 16, SID: 16 });

const toU32BE = (value, name) => {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new RangeError(`${name} doit être un entier non signé sur 32 bits.`);
  }
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, false);
  return out;
};

/** AAD canonique du contrat : sid(16) || epoch(4 BE) || counter(4 BE) || rekey(1). */
export function buildAAD({ sid, epoch, counter, rekey = false }) {
  assertBytes(sid, AEAD_SIZES.SID, 'sid');
  if (typeof rekey !== 'boolean') throw new TypeError('rekey doit être un booléen.');
  return concatBytes(
    sid,
    toU32BE(epoch, 'epoch'),
    toU32BE(counter, 'counter'),
    new Uint8Array([rekey ? 1 : 0]),
  );
}

function asPlainBytes(plaintext) {
  if (typeof plaintext === 'string') return new TextEncoder().encode(plaintext);
  assertBytes(plaintext, undefined, 'plaintext');
  return plaintext;
}

/** Chiffre. `ct` inclut le tag Poly1305 de 16 octets. Le nonce est tiré au hasard (24 octets). */
export async function encryptBytes(key, plaintext, metadata, nonce) {
  assertBytes(key, AEAD_SIZES.KEY, 'clé AEAD');
  const message = asPlainBytes(plaintext);
  const aad = buildAAD(metadata);
  const actualNonce = nonce === undefined
    ? globalThis.crypto.getRandomValues(new Uint8Array(AEAD_SIZES.NONCE))
    : nonce;
  assertBytes(actualNonce, AEAD_SIZES.NONCE, 'nonce');
  const ct = xchacha20poly1305(key, actualNonce, aad).encrypt(message);
  return { nonce: new Uint8Array(actualNonce), ct: new Uint8Array(ct) };
}

/** Déchiffre et authentifie le texte ainsi que son en-tête (AAD). */
export async function decryptBytes(key, ct, nonce, metadata) {
  assertBytes(key, AEAD_SIZES.KEY, 'clé AEAD');
  assertBytes(nonce, AEAD_SIZES.NONCE, 'nonce');
  assertBytes(ct, undefined, 'ciphertext');
  if (ct.length < AEAD_SIZES.TAG) throw new Error('Ciphertext trop court.');
  const aad = buildAAD(metadata);
  try {
    return new Uint8Array(xchacha20poly1305(key, nonce, aad).decrypt(ct));
  } catch {
    throw new Error('Authentification AEAD échouée : message modifié ou mauvaise clé.');
  }
}

export async function encryptText(key, text, metadata) {
  if (typeof text !== 'string') throw new TypeError('Le message doit être une chaîne.');
  return encryptBytes(key, new TextEncoder().encode(text), metadata);
}

export async function decryptText(key, envelope, metadata) {
  const plaintext = await decryptBytes(key, envelope.ct, envelope.nonce, metadata);
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(plaintext);
  } catch {
    throw new Error('Le contenu déchiffré n’est pas du texte UTF-8 valide.');
  } finally {
    plaintext.fill(0);
  }
}
