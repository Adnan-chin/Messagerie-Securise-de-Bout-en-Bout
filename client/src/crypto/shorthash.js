// Empreinte courte (8 hex) pour le journal de développement / le mode démonstration.
// Ne sert qu'à montrer qu'une valeur change ; jamais à dériver quoi que ce soit.
import { sha256 } from '@noble/hashes/sha2.js';

export function shortHash(bytes) {
  if (!(bytes instanceof Uint8Array)) return '--------';
  return Array.from(sha256(bytes).subarray(0, 4), (b) => b.toString(16).padStart(2, '0')).join('');
}
