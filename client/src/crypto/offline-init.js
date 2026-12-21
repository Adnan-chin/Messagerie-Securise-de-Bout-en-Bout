/**
 * Ouverture de session HORS LIGNE (premier message vers un contact déconnecté).
 *
 * Le handshake interactif (hs_hello / hs_response / hs_finish / hs_confirm) exige que les deux
 * utilisateurs soient en ligne. Pour déposer un message dans la boîte serveur d'un contact
 * qui n'a encore aucune session avec nous, l'expéditeur dérive la racine à partir des clés
 * LONG TERME du contact, déjà publiées et signées dans l'annuaire (bundle) :
 *
 *   ss_x = X25519(eA, x25519_pub_B)             eA : clé éphémère de l'expéditeur
 *   (ct, ss_k) = ML-KEM-768.Encaps(kem_pub_B)
 *   root = HKDF(ss_k || ss_x, SHA-256(transcript hors ligne))
 *   sig  = Ed25519(sign_priv_A, "off-sig-1" || transcript)
 *
 * Le triplet (eA_pub, ct, sig) voyage dans le champ `header` de POST /messages (≤ 4 Ko,
 * prévu par le serveur pour « une clé X25519 + un chiffré ML-KEM-768 »). Format du header :
 *
 *   "SLM2" (4 o) || eA_pub (32 o) || ct ML-KEM (1088 o) || sig Ed25519 (64 o)  = 1188 octets
 *
 * Compromis de sécurité (à citer dans le rapport) : sans clé « one-time prekey », la
 * confidentialité persistante du premier envol dépend des clés privées long terme du
 * destinataire (comme PQXDH sans prékey à usage unique). La première rotation interactive
 * (rekey avec clés éphémères neuves) rétablit la forward secrecy dès que les deux sont en ligne.
 */
import { x25519, ed25519 } from '@noble/curves/ed25519.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { combine } from './hybrid.js';
import { SIZE, expectLen, transcript } from './transcript.js';
import { fromB64, toB64, uuidToBytes } from './encoding.js';

export const OFFLINE_HEADER_MAGIC = utf8ToBytes('SLM2');
export const OFFLINE_HEADER_LENGTH = 4 + SIZE.x + SIZE.ct + SIZE.sig; // 1188
const TAG_ROOT = utf8ToBytes('off-1');
const TAG_SIG = utf8ToBytes('off-sig-1');

const rand32 = () => crypto.getRandomValues(new Uint8Array(32));

function verifies(sig, msg, pub) {
  try { return ed25519.verify(sig, msg, pub); } catch { return false; }
}

/** Transcript lié aux deux identités ET aux clés long terme du destinataire (anti-substitution). */
function offlineTranscript({ sid, senderSignPub, recipientSignPub, eA_pub, recipientXPub, recipientKemPub, ct }) {
  return transcript(sid, senderSignPub, recipientSignPub, eA_pub, recipientXPub, recipientKemPub, ct);
}

/** true si la chaîne Base64 est un header d'ouverture hors ligne bien formé (magic + longueur). */
export function isOfflineHeaderB64(value) {
  if (typeof value !== 'string' || value.length === 0) return false;
  try {
    const bytes = fromB64(value);
    const ok = bytes.length === OFFLINE_HEADER_LENGTH && OFFLINE_HEADER_MAGIC.every((byte, index) => bytes[index] === byte);
    bytes.fill(0);
    return ok;
  } catch {
    return false;
  }
}

/**
 * Côté expéditeur. me = identité locale ; recipient = bundle déjà vérifié (signPub, xPub, kemPub).
 * Retourne { sid, root, header } ; l'appelant efface `root` après usage.
 */
export function createOfflineInit({ me, recipient }) {
  expectLen(recipient?.signPub, SIZE.x, 'signPub du contact');
  expectLen(recipient?.xPub, SIZE.x, 'xPub du contact');
  expectLen(recipient?.kemPub, SIZE.ek, 'kemPub du contact');
  const sid = uuidToBytes(crypto.randomUUID());
  const eA = rand32();
  let ssX;
  let ssK;
  let root;
  try {
    const eA_pub = x25519.getPublicKey(eA);
    ssX = x25519.getSharedSecret(eA, recipient.xPub);
    const encapsulated = ml_kem768.encapsulate(recipient.kemPub);
    const ct = encapsulated.cipherText;
    ssK = encapsulated.sharedSecret;
    const t = offlineTranscript({
      sid, senderSignPub: me.signPub, recipientSignPub: recipient.signPub,
      eA_pub, recipientXPub: recipient.xPub, recipientKemPub: recipient.kemPub, ct,
    });
    root = combine(ssK, ssX, concatBytes(TAG_ROOT, t));
    const sig = ed25519.sign(concatBytes(TAG_SIG, t), me.signPriv);
    return { sid, root, header: concatBytes(OFFLINE_HEADER_MAGIC, eA_pub, ct, sig) };
  } catch (error) {
    root?.fill(0);
    sid.fill(0);
    throw error;
  } finally {
    eA.fill(0);
    ssX?.fill(0);
    ssK?.fill(0);
  }
}

/**
 * Côté destinataire. me = identité locale complète (xPriv, kemPriv, signPub, xPub, kemPub) ;
 * sender = { signPub } du contact (clé déjà épinglée/vérifiée) ; header = 1188 octets ; sid = 16 octets.
 * Lève une Error si la signature, le magic ou les tailles sont invalides.
 */
export function acceptOfflineInit({ me, sender, header, sid }) {
  expectLen(sid, SIZE.sid, 'sid');
  expectLen(sender?.signPub, SIZE.x, 'signPub du contact');
  if (!(header instanceof Uint8Array) || header.length !== OFFLINE_HEADER_LENGTH
    || !OFFLINE_HEADER_MAGIC.every((byte, index) => header[index] === byte)) {
    throw new Error('En-tête d’ouverture hors ligne invalide.');
  }
  const eA_pub = header.slice(4, 4 + SIZE.x);
  const ct = header.slice(4 + SIZE.x, 4 + SIZE.x + SIZE.ct);
  const sig = header.slice(4 + SIZE.x + SIZE.ct);
  const t = offlineTranscript({
    sid, senderSignPub: sender.signPub, recipientSignPub: me.signPub,
    eA_pub, recipientXPub: me.xPub, recipientKemPub: me.kemPub, ct,
  });
  if (!verifies(sig, concatBytes(TAG_SIG, t), sender.signPub)) {
    throw new Error('Signature invalide (ouverture hors ligne).');
  }
  let ssX;
  let ssK;
  try {
    ssX = x25519.getSharedSecret(me.xPriv, eA_pub);
    ssK = ml_kem768.decapsulate(ct, me.kemPriv);
    return { root: combine(ssK, ssX, concatBytes(TAG_ROOT, t)) };
  } finally {
    ssX?.fill(0);
    ssK?.fill(0);
  }
}

export const offlineHeaderToB64 = (header) => toB64(header);
