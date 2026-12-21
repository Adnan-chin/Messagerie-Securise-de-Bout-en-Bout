// Remplissage (padding) des messages avant chiffrement : masque la longueur exacte du
// texte au serveur (qui voit la taille du ciphertext). Format du clair :
//   longueur(4 octets, big-endian) || données || zéros jusqu'à un multiple de BLOCK.
// Le déchiffrement vérifie que le remplissage est canonique (zéros uniquement).
import { concatBytes } from '@noble/hashes/utils.js';

export const PAD_BLOCK = 256;
// 4000 caractères (limite de l'interface) × 4 octets UTF-8 au maximum.
export const MAX_PLAINTEXT_BYTES = 16_000;

export function padPlaintext(data, block = PAD_BLOCK) {
  if (!(data instanceof Uint8Array)) throw new TypeError('padPlaintext attend un Uint8Array.');
  if (data.length > MAX_PLAINTEXT_BYTES) throw new RangeError(`Message trop long (${MAX_PLAINTEXT_BYTES} octets maximum).`);
  const total = Math.ceil((data.length + 4) / block) * block;
  const out = new Uint8Array(total);
  new DataView(out.buffer).setUint32(0, data.length, false);
  out.set(data, 4);
  return out;
}

export function unpadPlaintext(padded, block = PAD_BLOCK) {
  if (!(padded instanceof Uint8Array) || padded.length < block || padded.length % block !== 0) {
    throw new Error('Remplissage invalide : longueur non conforme.');
  }
  const length = new DataView(padded.buffer, padded.byteOffset, padded.byteLength).getUint32(0, false);
  if (length > padded.length - 4 || length > MAX_PLAINTEXT_BYTES) throw new Error('Remplissage invalide : longueur annoncée incohérente.');
  if (padded.length - (length + 4) >= block) throw new Error('Remplissage invalide : trop long.');
  for (let i = 4 + length; i < padded.length; i += 1) {
    if (padded[i] !== 0) throw new Error('Remplissage invalide : octets non nuls.');
  }
  return concatBytes(padded.subarray(4, 4 + length));
}
