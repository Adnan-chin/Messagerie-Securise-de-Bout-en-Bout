const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const UINT32_FIELDS = new Set(['epoch', 'counter']);
const FRAME_SCHEMAS = Object.freeze({
  hs_hello:       { fields: ['sid', 'eA_pub', 'sigA'], sizes: { eA_pub: 32, sigA: 64 } },
  hs_response:    { fields: ['sid', 'eB_pub', 'ekB', 'sigB'], sizes: { eB_pub: 32, ekB: 1184, sigB: 64 } },
  hs_finish:      { fields: ['sid', 'ct', 'sigA2'], sizes: { ct: 1088, sigA2: 64 } },
  hs_confirm:     { fields: ['sid', 'proof'], sizes: { proof: 32 } },
  message:        { fields: ['sid', 'epoch', 'counter', 'nonce', 'ct'], sizes: { nonce: 24, ct: { min: 16, max: 32 * 1024 } } },
  rekey_init:     { fields: ['sid', 'epoch', 'eph_pub', 'sig'], sizes: { eph_pub: 32, sig: 64 } },
  rekey_response: { fields: ['sid', 'epoch', 'eph_pub', 'ek', 'sig'], sizes: { eph_pub: 32, ek: 1184, sig: 64 } },
  rekey_finish:   { fields: ['sid', 'epoch', 'ct', 'sig'], sizes: { ct: 1088, sig: 64 } },
  ack:            { fields: ['sid', 'epoch', 'counter'], sizes: {} },
});

export function toB64(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new TypeError('toB64 attend un Uint8Array.');
  // Évite l’expansion `...bytes` qui peut dépasser la limite d’arguments sur les gros buffers.
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

/** Décode uniquement le Base64 standard canonique (alphabet + padding compris). */
export function fromB64(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length % 4 !== 0) {
    throw new TypeError('Base64 invalide.');
  }
  // Le serveur impose le Base64 standard, avec padding : pas d’espaces ni d’alphabet URL-safe.
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw new TypeError('Base64 invalide : alphabet standard et padding requis.');
  }
  let binary;
  try { binary = atob(value); } catch { throw new TypeError('Base64 invalide.'); }
  const out = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  if (toB64(out) !== value) throw new TypeError('Base64 non canonique.');
  return out;
}

export function uuidToBytes(value) {
  if (typeof value !== 'string' || !UUID_RE.test(value)) throw new TypeError('UUID de session invalide.');
  const hex = value.replaceAll('-', '');
  return Uint8Array.from({ length: 16 }, (_, index) => Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16));
}

export function bytesToUuid(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 16) {
    throw new TypeError('Un UUID doit être représenté par 16 octets.');
  }
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function assertWireSid(value) {
  if (!(value instanceof Uint8Array) || value.length !== 16) {
    throw new TypeError('sid doit représenter un UUID v4 de 16 octets.');
  }
  if ((value[6] >> 4) !== 4 || (value[8] >> 6) !== 0b10) {
    throw new TypeError('sid doit être un UUID v4 valide.');
  }
}

function assertWireField(type, key, value) {
  const schema = FRAME_SCHEMAS[type];
  if (!schema || !schema.fields.includes(key)) {
    throw new TypeError(`Champ ${key} inattendu pour la trame ${type}.`);
  }
  if (key === 'sid') {
    assertWireSid(value);
    return;
  }
  if (UINT32_FIELDS.has(key)) {
    if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
      throw new RangeError(`${key} doit être un entier non signé sur 32 bits.`);
    }
    return;
  }
  const size = schema.sizes[key];
  if (!size || !(value instanceof Uint8Array)) {
    throw new TypeError(`${key} doit être un champ binaire Uint8Array.`);
  }
  const min = typeof size === 'number' ? size : size.min;
  const max = typeof size === 'number' ? size : size.max;
  if (value.length < min || value.length > max) {
    throw new RangeError(`${key} doit contenir ${min === max ? min : `${min}–${max}`} octets.`);
  }
}

/**
 * Encode une trame JSON conforme à server/src/ws/frames.js : sid ET tous les
 * champs binaires sont du Base64 standard rembourré. Les entiers restent des nombres.
 */
export function toWire(type, to, fields) {
  if (typeof type !== 'string' || !type) throw new TypeError('Type de trame manquant.');
  if (typeof to !== 'string' || !to) throw new TypeError('Destinataire manquant.');
  if (!fields || typeof fields !== 'object' || Array.isArray(fields)) throw new TypeError('Champs de trame invalides.');
  const schema = FRAME_SCHEMAS[type];
  if (!schema) throw new TypeError(`Type de trame inconnu : ${type}.`);
  const received = Object.keys(fields);
  const missing = schema.fields.filter((key) => !Object.hasOwn(fields, key));
  const extra = received.filter((key) => !schema.fields.includes(key));
  if (missing.length || extra.length) {
    throw new TypeError(`Champs invalides pour ${type} (manquants : ${missing.join(', ') || 'aucun'} ; inattendus : ${extra.join(', ') || 'aucun'}).`);
  }
  const out = { type, to };
  for (const [key, value] of Object.entries(fields)) {
    assertWireField(type, key, value);
    out[key] = value instanceof Uint8Array ? toB64(value) : value;
  }
  return out;
}

/** Décode les champs demandés et vérifie strictement le contrat Base64 du serveur. */
export function fromWire(frame, keys) {
  if (!frame || typeof frame !== 'object' || Array.isArray(frame) || !Array.isArray(keys)) {
    throw new TypeError('Trame invalide.');
  }
  if (typeof frame.type !== 'string' || !FRAME_SCHEMAS[frame.type]) {
    throw new TypeError('Type de trame inconnu.');
  }
  const out = {};
  for (const key of keys) {
    if (!FRAME_SCHEMAS[frame.type].fields.includes(key)) {
      throw new TypeError(`Champ ${key} inattendu pour la trame ${frame.type}.`);
    }
    if (typeof frame[key] === 'undefined' || frame[key] === null) {
      throw new Error(`Champ manquant : ${key}`);
    }
    if (key === 'sid') {
      const decoded = fromB64(frame.sid);
      assertWireField(frame.type, key, decoded);
      out.sid = decoded;
    } else if (UINT32_FIELDS.has(key)) {
      assertWireField(frame.type, key, frame[key]);
      out[key] = frame[key];
    } else {
      const decoded = fromB64(frame[key]);
      assertWireField(frame.type, key, decoded);
      out[key] = decoded;
    }
  }
  return out;
}
