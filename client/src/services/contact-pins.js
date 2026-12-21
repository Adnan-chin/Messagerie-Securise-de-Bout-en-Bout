/**
 * Épinglage local des clés d'identité des contacts (TOFU : « trust on first use »).
 * La première clé Ed25519 vue pour un contact est mémorisée ; si le serveur en présente
 * une autre plus tard, le client le signale au lieu de l'accepter en silence.
 * Stockage : localStorage (persistant, propre au navigateur et au compte local).
 */
import { keyFingerprintHex } from '../crypto/fingerprint.js';
import { assessKeyVersion, normalizeKeyVersion } from './key-version.js';

const key = (owner) => `secureline.pins.v1.${owner}`;

function defaultStorage() {
  try { return typeof window === 'undefined' ? null : window.localStorage; } catch { return null; }
}

function read(owner, storage) {
  if (!storage) return {};
  try {
    const parsed = JSON.parse(storage.getItem(key(owner)) ?? '{}');
    return parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch { return {}; }
}

function write(owner, pins, storage) {
  if (!storage) return false;
  try { storage.setItem(key(owner), JSON.stringify(pins)); return true; } catch { return false; }
}

/**
 * Compare la clé présentée à l'épingle : 'new' (épinglée maintenant), 'match' ou 'changed' (non écrasée).
 * `keyVersion` (facultatif, servi par le serveur) ne sert qu'à EXPLIQUER le résultat : voir
 * `keyCheck` (key-version.js). Il ne change jamais `status` : seule la sign_pub décide.
 * La version est mémorisée dans l'épingle (nouveau contact, première mesure, récupération sans
 * changement de clé) ; en cas de `changed` elle ne l'est qu'à l'acceptation (acceptChangedPin).
 */
export function evaluatePin({ owner, peer, signPub, keyVersion, storage = defaultStorage(), now = Date.now() }) {
  const fingerprint = keyFingerprintHex(signPub);
  const received = normalizeKeyVersion(keyVersion);
  const pins = read(owner, storage);
  const existing = pins[peer];
  if (!existing || typeof existing.fingerprint !== 'string') {
    const pin = { fingerprint, firstSeenAt: now, verified: false, ...(received ? { keyVersion: received } : {}) };
    pins[peer] = pin;
    write(owner, pins, storage);
    return { status: 'new', pin, fingerprint, keyCheck: assessKeyVersion({ pinnedVersion: null, receivedVersion: received, keyChanged: false }) };
  }
  const keyChanged = existing.fingerprint !== fingerprint;
  const keyCheck = assessKeyVersion({ pinnedVersion: existing.keyVersion, receivedVersion: received, keyChanged });
  if (keyChanged) return { status: 'changed', pin: existing, fingerprint, keyCheck };
  if (received && ['baseline', 'recovered_same_key'].includes(keyCheck.state)) {
    const pin = { ...existing, keyVersion: received };
    pins[peer] = pin;
    write(owner, pins, storage);
    return { status: 'match', pin, fingerprint, keyCheck };
  }
  return { status: 'match', pin: existing, fingerprint, keyCheck };
}

/** Accepte explicitement la nouvelle clé d'un contact (perd l'état « vérifié »). */
export function acceptChangedPin({ owner, peer, signPub, keyVersion, storage = defaultStorage(), now = Date.now() }) {
  const pins = read(owner, storage);
  const received = normalizeKeyVersion(keyVersion);
  pins[peer] = {
    fingerprint: keyFingerprintHex(signPub), firstSeenAt: now, verified: false, changedAt: now,
    ...(received ? { keyVersion: received } : {}),
  };
  write(owner, pins, storage);
  return pins[peer];
}

/** Marque le contact comme vérifié (numéro de sécurité comparé par un autre canal). */
export function setVerified({ owner, peer, verified = true, storage = defaultStorage() }) {
  const pins = read(owner, storage);
  if (!pins[peer]) return false;
  pins[peer] = { ...pins[peer], verified: Boolean(verified) };
  return write(owner, pins, storage);
}

export function getPin({ owner, peer, storage = defaultStorage() }) {
  return read(owner, storage)[peer] ?? null;
}
