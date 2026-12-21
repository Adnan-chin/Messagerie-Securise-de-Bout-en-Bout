import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import { assertBytes } from './bytes.js';

const SIZE = 32;
const MAX_COUNTER = 0xffffffff;
export const MAX_SKIPPED_MESSAGES = 200;
const INFO = Object.freeze({
  A_TO_B: utf8ToBytes('secure-messenger/v1/chain-A->B'),
  B_TO_A: utf8ToBytes('secure-messenger/v1/chain-B->A'),
  MESSAGE: utf8ToBytes('secure-messenger/v1/msg'),
  NEXT: utf8ToBytes('secure-messenger/v1/next'),
});

function derive(input, salt, info) {
  return hkdf(sha256, input, salt, info, SIZE);
}

/** Initialise deux chaînes directionnelles indépendantes à partir de root_key. */
export function createRatchet(rootKey, { sid, isInitiator, epoch = 0 }) {
  assertBytes(rootKey, SIZE, 'root_key');
  assertBytes(sid, 16, 'sid');
  if (typeof isInitiator !== 'boolean') throw new TypeError('isInitiator doit être booléen.');
  if (!Number.isInteger(epoch) || epoch < 0 || epoch > MAX_COUNTER) {
    throw new RangeError('epoch invalide.');
  }

  const aToB = derive(rootKey, sid, INFO.A_TO_B);
  const bToA = derive(rootKey, sid, INFO.B_TO_A);
  return {
    sid: sid.slice(),
    epoch,
    sendChainKey: isInitiator ? aToB : bToA,
    receiveChainKey: isInitiator ? bToA : aToB,
    sendCounter: 0,
    receiveCounter: 0,
    // Clés de message des compteurs sautés (réception hors ordre), bornées à
    // MAX_SKIPPED_MESSAGES et effacées avec l'époque (guide §6.2 : table `skipped`).
    skipped: new Map(),
  };
}

function nextFrom(chainKey) {
  assertBytes(chainKey, SIZE, 'chain_key');
  return {
    messageKey: derive(chainKey, undefined, INFO.MESSAGE),
    nextChainKey: derive(chainKey, undefined, INFO.NEXT),
  };
}

/** Tire la prochaine clé d’envoi et avance irréversiblement la chaîne. */
export function nextSendKey(ratchet) {
  if (!ratchet || !(ratchet.sendChainKey instanceof Uint8Array)) {
    throw new TypeError('État ratchet invalide.');
  }
  if (!Number.isInteger(ratchet.sendCounter) || ratchet.sendCounter > MAX_COUNTER) {
    throw new RangeError('Compteur d’envoi épuisé. Une rotation est nécessaire.');
  }

  const counter = ratchet.sendCounter;
  const { messageKey, nextChainKey } = nextFrom(ratchet.sendChainKey);
  ratchet.sendChainKey.fill(0);
  ratchet.sendChainKey = nextChainKey;
  ratchet.sendCounter += 1;
  return { key: messageKey, counter, epoch: ratchet.epoch };
}

/**
 * Avance une chaîne de réception jusqu’au compteur reçu. Rejette les replays et les
 * sauts de plus de 200 messages. Les clés des compteurs sautés sont conservées (au plus
 * 200, les plus anciennes sont effacées) afin d’accepter un message arrivé en retard ;
 * chacune ne peut servir qu’une fois (anti-rejeu).
 * Pour éviter un déni de service via un faux ciphertext, travaillez sur
 * cloneReceiveState() et ne validez avec commitReceiveState() qu’après authentification AEAD.
 */
export function stepTo(ratchet, targetCounter, { maxSkipped = MAX_SKIPPED_MESSAGES } = {}) {
  if (!ratchet || !(ratchet.receiveChainKey instanceof Uint8Array)) {
    throw new TypeError('État ratchet de réception invalide.');
  }
  if (!Number.isInteger(targetCounter) || targetCounter < 0 || targetCounter > MAX_COUNTER) {
    throw new RangeError('Compteur de réception invalide.');
  }
  if (!Number.isInteger(maxSkipped) || maxSkipped < 0 || maxSkipped > MAX_SKIPPED_MESSAGES) {
    throw new RangeError('maxSkipped doit être entre 0 et 200.');
  }
  if (targetCounter < ratchet.receiveCounter) {
    const late = ratchet.skipped?.get(targetCounter);
    if (!late) throw new Error('REPLAY_DETECTED : compteur déjà reçu.');
    ratchet.skipped.delete(targetCounter); // usage unique
    return { key: late, counter: targetCounter, epoch: ratchet.epoch };
  }
  if (targetCounter - ratchet.receiveCounter > maxSkipped) {
    throw new Error(`MESSAGE_GAP_TOO_LARGE : plus de ${maxSkipped} messages manqués.`);
  }
  if (!(ratchet.skipped instanceof Map)) ratchet.skipped = new Map();

  let lastMessageKey;
  while (ratchet.receiveCounter <= targetCounter) {
    const current = nextFrom(ratchet.receiveChainKey);
    ratchet.receiveChainKey.fill(0);
    ratchet.receiveChainKey = current.nextChainKey;
    if (ratchet.receiveCounter === targetCounter) {
      lastMessageKey = current.messageKey;
    } else {
      ratchet.skipped.set(ratchet.receiveCounter, current.messageKey);
      while (ratchet.skipped.size > MAX_SKIPPED_MESSAGES) {
        const oldest = ratchet.skipped.keys().next().value;
        ratchet.skipped.get(oldest).fill(0);
        ratchet.skipped.delete(oldest);
      }
    }
    ratchet.receiveCounter += 1;
  }

  return { key: lastMessageKey, counter: targetCounter, epoch: ratchet.epoch };
}

/** Copie de travail de l’état de réception (chaîne + clés sautées), à valider ou à effacer. */
export function cloneReceiveState(ratchet) {
  return {
    receiveChainKey: ratchet.receiveChainKey.slice(),
    receiveCounter: ratchet.receiveCounter,
    epoch: ratchet.epoch,
    skipped: new Map(Array.from(ratchet.skipped ?? [], ([counter, key]) => [counter, key.slice()])),
  };
}

/** Remplace l’état réel par la copie validée ; efface les anciens secrets. */
export function commitReceiveState(ratchet, trial) {
  ratchet.receiveChainKey.fill(0);
  for (const key of ratchet.skipped?.values() ?? []) key.fill(0);
  ratchet.receiveChainKey = trial.receiveChainKey;
  ratchet.receiveCounter = trial.receiveCounter;
  ratchet.skipped = trial.skipped;
}

/** Efface une copie de travail rejetée. */
export function discardReceiveState(trial) {
  trial.receiveChainKey.fill(0);
  for (const key of trial.skipped.values()) key.fill(0);
  trial.skipped.clear();
}

/** Efface le mieux possible les chaînes actives avant une rotation ou fermeture. */
export function wipeRatchet(ratchet) {
  if (!ratchet) return;
  for (const k of ['sendChainKey', 'receiveChainKey', 'sid']) {
    if (ratchet[k] instanceof Uint8Array) ratchet[k].fill(0);
  }
  for (const key of ratchet.skipped?.values() ?? []) key.fill(0);
  ratchet.skipped?.clear();
  ratchet.sendCounter = 0;
  ratchet.receiveCounter = 0;
}
