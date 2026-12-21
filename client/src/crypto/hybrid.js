import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { expectLen } from './transcript.js';

// Séparateur de domaine : la clé racine ne peut pas être confondue avec une autre dérivation.
const INFO_ROOT = utf8ToBytes('secure-messenger/v1/root');

/**
 * Dérive la clé racine hybride à partir des secrets ML-KEM et X25519.
 * Les buffers secrets passés en entrée sont consommés et écrasés après HKDF.
 * Les copies et intermédiaires sensibles créés pour HKDF sont également effacés :
 * le Garbage Collector JavaScript ne garantit pas leur nettoyage.
 * Le résultat (clé racine) est le seul buffer secret retourné par cette fonction.
 */
export function combine(ssMlkem, ssX25519, transcriptBytes) {
  let ikm;
  let salt;
  try {
    expectLen(ssMlkem, 32, 'ss_mlkem');
    expectLen(ssX25519, 32, 'ss_x25519');
    if (!(transcriptBytes instanceof Uint8Array)) {
      throw new TypeError('transcript doit être un Uint8Array');
    }

    ikm = concatBytes(ssMlkem, ssX25519);
    salt = sha256(transcriptBytes);
    return hkdf(sha256, ikm, salt, INFO_ROOT, 32);
  } finally {
    // Effacement explicite immédiat, même si la validation ou HKDF échoue.
    ikm?.fill(0);
    salt?.fill(0);
    if (ssMlkem instanceof Uint8Array) ssMlkem.fill(0);
    if (ssX25519 instanceof Uint8Array) ssX25519.fill(0);
  }
}
