
import { encodeParts } from './bytes.js';

export const BUNDLE_DOMAIN = 'bundle-v2';

const USERNAME_PATTERN = /^[a-z0-9_]{3,20}$/;

export function assertUsername(username) {
  if (typeof username !== 'string') {
    throw new TypeError('username doit etre une chaine de caracteres');
  }

  if (!USERNAME_PATTERN.test(username)) {
    throw new RangeError('username invalide');
  }

  return username;
}

export function bundleMessage({ username, signPub, xPub, kemPub }) {
  assertUsername(username);

  return encodeParts(
    BUNDLE_DOMAIN,
    username,
    signPub,
    xPub,
    kemPub
  );
}
