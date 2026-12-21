// frames.js
// -----------------------------------------------------------------------------
// Validation of the client -> client frames relayed by the gateway (Step 7).
//
// The server never decrypts or verifies anything here: it only checks that
// every field has the right TYPE and the right SIZE (contract §6, rule 2:
// "the server rejects any value of incorrect size before any processing").
// Signature checks stay on the client side.
//
// validateRelayFrame(frame) returns a CLEAN copy of the frame that contains
// only the fields listed in the contract for that type. Anything else is
// dropped, in particular a `from` field sent by the client: the gateway adds
// `from` itself, from the authenticated socket (contract §6, rule 3).
//
// On error it throws a FrameError with a contract error code:
//   BAD_REQUEST   field missing or of the wrong type / format
//   INVALID_SIZE  base64 field whose decoded length is wrong
// -----------------------------------------------------------------------------

// Same username rule and base64 rule as the REST routes and the SQL CHECK
// constraint (lib/validation.js): standard alphabet, padding required.
import { USERNAME_RE, B64_RE } from '../lib/validation.js';

export class FrameError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'FrameError';
    this.code = code;
  }
}


const UINT32_MAX = 0xffff_ffff; // epoch and counter are 4 bytes big-endian in the AAD

// ---------- Field checkers ---------------------------------------------------
// Each checker receives (name, value) and returns the value to keep,
// or throws a FrameError.

// Number of bytes a valid base64 string decodes to, without decoding it.
function decodedLength(s) {
  const padding = s.endsWith('==') ? 2 : s.endsWith('=') ? 1 : 0;
  return (s.length / 4) * 3 - padding;
}

// Base64 field whose decoded length must be exactly `size` bytes,
// or within [min, max] if an object is given.
function bytes(size) {
  const min = typeof size === 'number' ? size : size.min;
  const max = typeof size === 'number' ? size : size.max;
  return (name, value) => {
    if (typeof value !== 'string' || !B64_RE.test(value)) {
      throw new FrameError('BAD_REQUEST', `${name}: base64 attendu`);
    }
    const len = decodedLength(value);
    if (len < min || len > max) {
      throw new FrameError('INVALID_SIZE', `${name}: taille invalide (${len} octets)`);
    }
    return value; // kept as base64: the server never needs the raw bytes
  };
}

// sid: UUID v4 sent as its 16 bytes in base64 (see the field list at the end
// of gateway.js). Besides the size, the version (4) and variant (10xx) bits
// are checked, so a random 16-byte string that is not a UUID v4 is refused.
function sid(name, value) {
  bytes(16)(name, value);
  const b = Buffer.from(value, 'base64');
  if ((b[6] >> 4) !== 4 || (b[8] >> 6) !== 0b10) {
    throw new FrameError('BAD_REQUEST', `${name}: UUID v4 attendu`);
  }
  return value;
}

// epoch / counter: integer that fits in 4 unsigned bytes.
function uint32(name, value) {
  if (!Number.isInteger(value) || value < 0 || value > UINT32_MAX) {
    throw new FrameError('BAD_REQUEST', `${name}: entier 0..2^32-1 attendu`);
  }
  return value;
}

// to: recipient username.
function username(name, value) {
  if (typeof value !== 'string' || !USERNAME_RE.test(value)) {
    throw new FrameError('BAD_REQUEST', `${name}: nom d'utilisateur invalide`);
  }
  return value;
}

// ---------- Schemas (contract §6, WebSocket table) ---------------------------
// Sizes are in bytes AFTER base64 decoding.

const ED25519_SIG = bytes(64);
const X25519_PUB = bytes(32);
const MLKEM_EK = bytes(1184);
const MLKEM_CT = bytes(1088);

// AEAD ciphertext of a chat message: at least the 16-byte Poly1305 tag.
// The upper bound keeps the frame under MAX_FRAME_BYTES (64 KiB) once encoded
// in base64 (x 4/3) with the other fields: 32 KiB of ciphertext is plenty
// for text messages.
const AEAD_CT = bytes({ min: 16, max: 32 * 1024 });

export const SCHEMAS = {
  hs_hello:       { to: username, sid, eA_pub: X25519_PUB, sigA: ED25519_SIG },
  hs_response:    { to: username, sid, eB_pub: X25519_PUB, ekB: MLKEM_EK, sigB: ED25519_SIG },
  hs_finish:      { to: username, sid, ct: MLKEM_CT, sigA2: ED25519_SIG },
  hs_confirm:     { to: username, sid, proof: bytes(32) },
  message:        { to: username, sid, epoch: uint32, counter: uint32, nonce: bytes(24), ct: AEAD_CT },
  rekey_init:     { to: username, sid, epoch: uint32, eph_pub: X25519_PUB, sig: ED25519_SIG },
  rekey_response: { to: username, sid, epoch: uint32, eph_pub: X25519_PUB, ek: MLKEM_EK, sig: ED25519_SIG },
  rekey_finish:   { to: username, sid, epoch: uint32, ct: MLKEM_CT, sig: ED25519_SIG },
  ack:            { to: username, sid, epoch: uint32, counter: uint32 },
};

// The gateway uses this set to recognise relay frames.
export const RELAY_TYPES = new Set(Object.keys(SCHEMAS));

// ---------- Entry point ------------------------------------------------------

export function validateRelayFrame(frame) {
  const schema = SCHEMAS[frame.type];
  if (!schema) throw new FrameError('BAD_REQUEST', 'type de trame inconnu');

  const clean = { type: frame.type };
  for (const [name, check] of Object.entries(schema)) {
    if (!Object.hasOwn(frame, name)) {
      throw new FrameError('BAD_REQUEST', `${name}: champ manquant`);
    }
    clean[name] = check(name, frame[name]);
  }
  return clean; // unknown fields (including a forged `from`) are not copied
}