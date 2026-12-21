import { sha512 } from '@noble/hashes/sha2.js';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';

const DOMAIN = utf8ToBytes('secure-messenger/v1/safety-number');

function cmp(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}

/** Matériel public d'une identité : Ed25519 || X25519 || ML-KEM (le serveur ne peut en changer aucun sans changer le numéro). */
export function identityMaterial({ signPub, xPub, kemPub }) {
  return concatBytes(signPub, xPub ?? new Uint8Array(0), kemPub ?? new Uint8Array(0));
}

/**
 * 12 groupes de 5 chiffres (60 chiffres), identiques pour Alice et Bob.
 * Dérivation : SHA-512(domaine || min(idA,idB) || max(idA,idB)), puis 5 octets (40 bits)
 * par groupe réduits modulo 100000 (biais < 1e-7, contre une plage tronquée à 0..65535
 * dans la version précédente). `idA`/`idB` peuvent être des clés Ed25519 seules ou
 * identityMaterial() pour couvrir aussi les clés X25519 et ML-KEM.
 */
export function safetyNumber(idA, idB) {
  const [lo, hi] = cmp(idA, idB) <= 0 ? [idA, idB] : [idB, idA];
  const h = sha512(concatBytes(DOMAIN, lo, hi));
  const groups = [];
  for (let i = 0; i < 12; i++) {
    let v = 0;
    for (let j = 0; j < 5; j++) v = v * 256 + h[i * 5 + j];
    groups.push(String(v % 100000).padStart(5, '0'));
  }
  return groups.join(' ');
}

/** Empreinte hexadécimale (SHA-512 tronquée à 128 bits) d'une clé d'identité, pour l'épinglage local. */
export function keyFingerprintHex(bytes) {
  const h = sha512(concatBytes(utf8ToBytes('secure-messenger/v1/pin'), bytes));
  return Array.from(h.subarray(0, 16), (b) => b.toString(16).padStart(2, '0')).join('');
}
