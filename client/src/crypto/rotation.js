import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { expectLen, same } from './transcript.js';

const INFO_REKEY = utf8ToBytes('secure-messenger/v1/rekey');
const SIZE = Object.freeze({ sid: 16, identity: 32, x: 32, sig: 64, ek: 1184, ct: 1088 });
export const REKEY_FIELDS = Object.freeze({
  rekey_init: ['sid', 'epoch', 'eph_pub', 'sig'],
  rekey_response: ['sid', 'epoch', 'eph_pub', 'ek', 'sig'],
  rekey_finish: ['sid', 'epoch', 'ct', 'sig'],
});

function requireEpoch(epoch) {
  if (!Number.isInteger(epoch) || epoch < 1 || epoch > 0xffffffff) {
    throw new RangeError('L’époque de rotation doit être un entier entre 1 et 2^32−1.');
  }
  const encoded = new Uint8Array(4);
  new DataView(encoded.buffer).setUint32(0, epoch, false);
  return encoded;
}

function requirePair(me, peer) {
  expectLen(me?.signPriv, SIZE.identity, 'clé privée Ed25519 locale');
  expectLen(me?.signPub, SIZE.identity, 'clé publique Ed25519 locale');
  expectLen(peer?.signPub, SIZE.identity, 'clé publique Ed25519 du pair');
}

function signed1(sid, epoch, idA, idB, ephA) {
  return concatBytes(utf8ToBytes('rk-1'), sid, requireEpoch(epoch), idA, idB, ephA);
}
function signed2(sid, epoch, idA, idB, ephA, ephB, ekB) {
  return concatBytes(utf8ToBytes('rk-2'), sid, requireEpoch(epoch), idA, idB, ephA, ephB, ekB);
}
function rotationTranscript(sid, epoch, idA, idB, ephA, ephB, ekB, ct) {
  return concatBytes(sid, requireEpoch(epoch), idA, idB, ephA, ephB, ekB, ct);
}
function signed3(...args) {
  return concatBytes(utf8ToBytes('rk-3'), rotationTranscript(...args));
}
function verifyOrThrow(signature, message, publicKey, label) {
  let valid;
  try { valid = ed25519.verify(signature, message, publicKey); } catch { valid = false; }
  if (!valid) throw new Error(`Signature de rotation invalide (${label}).`);
}
function deriveNewRoot(rootKey, ssMlkem, ssX25519, epoch) {
  let ikm;
  let info;
  try {
    expectLen(rootKey, 32, 'root_key courante');
    expectLen(ssMlkem, 32, 'ss_mlkem');
    expectLen(ssX25519, 32, 'ss_x25519');
    ikm = concatBytes(ssMlkem, ssX25519);
    info = concatBytes(INFO_REKEY, requireEpoch(epoch));
    // La racine précédente est le sel HKDF ; le secret hybride frais est l'IKM.
    return hkdf(sha256, ikm, rootKey, info, 32);
  } finally {
    // Les secrets sources et les intermédiaires ne sont plus nécessaires après HKDF.
    ikm?.fill(0);
    info?.fill(0);
    if (ssMlkem instanceof Uint8Array) ssMlkem.fill(0);
    if (ssX25519 instanceof Uint8Array) ssX25519.fill(0);
  }
}
function random32() {
  return globalThis.crypto.getRandomValues(new Uint8Array(32));
}

/** Premier message de la rotation : rekey_init. Aucun appel réseau dans ce module. */
export function startRotation({ sid, epoch, me, peer }) {
  expectLen(sid, SIZE.sid, 'sid');
  requireEpoch(epoch);
  requirePair(me, peer);
  const eph = random32();
  const eph_pub = x25519.getPublicKey(eph);
  let sig;
  try {
    sig = ed25519.sign(signed1(sid, epoch, me.signPub, peer.signPub, eph_pub), me.signPriv);
  } catch (error) {
    eph.fill(0);
    throw error;
  }
  return {
    state: { sid: sid.slice(), epoch, eph, eph_pub, role: 'initiator' },
    wire: { sid: sid.slice(), epoch, eph_pub, sig },
  };
}

/** Vérifie rekey_init, puis crée des valeurs éphémères pour rekey_response. */
export function respondToRotation({ me, peer, init }) {
  requirePair(me, peer);
  expectLen(init?.sid, SIZE.sid, 'sid');
  expectLen(init?.eph_pub, SIZE.x, 'eph_pub');
  expectLen(init?.sig, SIZE.sig, 'sig');
  requireEpoch(init.epoch);
  verifyOrThrow(
    init.sig,
    signed1(init.sid, init.epoch, peer.signPub, me.signPub, init.eph_pub),
    peer.signPub,
    'rk-1',
  );

  const eph = random32();
  const eph_pub = x25519.getPublicKey(eph);
  const kem = ml_kem768.keygen();
  let sig;
  try {
    sig = ed25519.sign(
      signed2(init.sid, init.epoch, peer.signPub, me.signPub, init.eph_pub, eph_pub, kem.publicKey),
      me.signPriv,
    );
  } catch (error) {
    eph.fill(0);
    kem.secretKey.fill(0);
    throw error;
  }

  return {
    state: {
      sid: init.sid.slice(), epoch: init.epoch, ephA_pub: init.eph_pub.slice(),
      eph, eph_pub, ek: kem.publicKey, dk: kem.secretKey, role: 'responder',
    },
    wire: { sid: init.sid.slice(), epoch: init.epoch, eph_pub, ek: kem.publicKey, sig },
  };
}

/** Vérifie rekey_response, calcule la nouvelle racine, et produit rekey_finish. */
export function finishRotation({ me, peer, state, response, rootKey }) {
  requirePair(me, peer);
  if (state?.role !== 'initiator') throw new Error('État initiateur de rotation invalide.');
  if (!same(response?.sid, state.sid) || response?.epoch !== state.epoch) {
    throw new Error('Session ou époque inattendue dans rekey_response.');
  }
  expectLen(response.eph_pub, SIZE.x, 'eph_pub');
  expectLen(response.ek, SIZE.ek, 'ek');
  expectLen(response.sig, SIZE.sig, 'sig');
  verifyOrThrow(
    response.sig,
    signed2(state.sid, state.epoch, me.signPub, peer.signPub, state.eph_pub, response.eph_pub, response.ek),
    peer.signPub,
    'rk-2',
  );

  let ssMlkem;
  let ssX25519;
  let root;
  try {
    const encapsulated = ml_kem768.encapsulate(response.ek);
    const ct = encapsulated.cipherText;
    ssMlkem = encapsulated.sharedSecret;
    ssX25519 = x25519.getSharedSecret(state.eph, response.eph_pub);
    const args = [state.sid, state.epoch, me.signPub, peer.signPub, state.eph_pub, response.eph_pub, response.ek, ct];
    root = deriveNewRoot(rootKey, ssMlkem, ssX25519, state.epoch);
    const sig = ed25519.sign(signed3(...args), me.signPriv);
    return { root, wire: { sid: state.sid.slice(), epoch: state.epoch, ct, sig } };
  } catch (error) {
    root?.fill(0);
    throw error;
  } finally {
    ssMlkem?.fill(0);
    ssX25519?.fill(0);
    state.eph.fill(0);
  }
}

/** Vérifie rekey_finish avant de dériver la même nouvelle racine côté répondeur. */
export function completeRotation({ me, peer, state, finish, rootKey }) {
  requirePair(me, peer);
  if (state?.role !== 'responder') throw new Error('État répondeur de rotation invalide.');
  if (!same(finish?.sid, state.sid) || finish?.epoch !== state.epoch) {
    throw new Error('Session ou époque inattendue dans rekey_finish.');
  }
  expectLen(finish.ct, SIZE.ct, 'ct');
  expectLen(finish.sig, SIZE.sig, 'sig');
  const args = [state.sid, state.epoch, peer.signPub, me.signPub, state.ephA_pub, state.eph_pub, state.ek, finish.ct];
  verifyOrThrow(finish.sig, signed3(...args), peer.signPub, 'rk-3');

  let ssX25519;
  let ssMlkem;
  try {
    ssX25519 = x25519.getSharedSecret(state.eph, state.ephA_pub);
    ssMlkem = ml_kem768.decapsulate(finish.ct, state.dk);
    return { root: deriveNewRoot(rootKey, ssMlkem, ssX25519, state.epoch) };
  } finally {
    ssX25519?.fill(0);
    ssMlkem?.fill(0);
    state.eph.fill(0);
    state.dk.fill(0);
  }
}

/** Effacement au mieux de l'état en attente si une session est annulée. */
export function wipeRotationState(state) {
  if (!state) return;
  for (const key of ['eph', 'dk', 'sid', 'ephA_pub', 'eph_pub', 'ek']) {
    if (state[key] instanceof Uint8Array) state[key].fill(0);
  }
}
