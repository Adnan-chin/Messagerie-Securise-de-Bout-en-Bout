/**
 * Couleur d'avatar propre à chaque compte : une teinte stable dérivée du nom (FNV-1a).
 * Purement visuel — ce n'est PAS une empreinte de sécurité (voir fingerprint.js pour ça).
 */
export function avatarHue(name = '') {
  let hash = 0x811c9dc5;
  for (const char of String(name)) {
    hash ^= char.codePointAt(0);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash % 360;
}

export const avatarStyle = (name) => ({ '--avatar-hue': avatarHue(name) });
