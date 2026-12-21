/**
 * Règles de l'import d'une sauvegarde d'identité (.json) — pures, testables sans navigateur.
 * La sélection du fichier ne déclenche JAMAIS l'import : l'utilisateur doit d'abord saisir le mot de
 * passe de sauvegarde (et, si besoin, le nom du compte) puis cliquer sur le bouton dédié.
 */
import { MIN_PASSPHRASE_LENGTH } from '../crypto/keystore.js';
import { isValidUsername, USERNAME_RULES_MESSAGE } from './validation.js';

export const MAX_BACKUP_FILE_BYTES = 1024 * 1024; // une sauvegarde fait quelques Ko ; au-delà, ce n'est pas un export valide

/** Nom de compte inscrit dans l'en-tête JSON de la sauvegarde, ou '' si illisible. */
export function readBackupUsername(fileText) {
  try {
    const payload = JSON.parse(fileText);
    return typeof payload?.username === 'string' && isValidUsername(payload.username) ? payload.username : '';
  } catch {
    return '';
  }
}

/**
 * Vérifie, SANS appel réseau, que l'import peut partir. Retourne { ok, message, username }.
 * `typedUsername` est le champ du formulaire ; à défaut, on utilise le compte inscrit dans le fichier.
 */
export function validateBackupImport({ file, passphrase, typedUsername = '', fileUsername = '' }) {
  if (!file) return { ok: false, message: 'Choisissez d’abord un fichier de sauvegarde (.json).', username: '' };
  if (file.size > MAX_BACKUP_FILE_BYTES) return { ok: false, message: 'Ce fichier est trop volumineux pour être une sauvegarde d’identité.', username: '' };
  const username = (typedUsername || fileUsername || '').trim();
  if (!username) return { ok: false, message: 'Indiquez le nom du compte à restaurer (il n’est pas lisible dans le fichier).', username: '' };
  if (!isValidUsername(username)) return { ok: false, message: USERNAME_RULES_MESSAGE, username: '' };
  if (typeof passphrase !== 'string' || passphrase.length < MIN_PASSPHRASE_LENGTH) {
    return { ok: false, message: `Saisissez le mot de passe de sauvegarde (${MIN_PASSPHRASE_LENGTH} caractères minimum), puis cliquez sur le bouton.`, username };
  }
  return { ok: true, message: '', username };
}
