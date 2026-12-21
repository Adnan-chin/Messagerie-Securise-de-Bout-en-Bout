import test from 'node:test';
import assert from 'node:assert/strict';
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import { generateIdentity, SIZES } from '../src/crypto/keygen.js';
import { safetyNumber } from '../src/crypto/fingerprint.js';
import { signChallenge, verifyChallenge, verifyBundle } from '../src/crypto/signatures.js';
import { combine } from '../src/crypto/hybrid.js';
import { createRatchet, nextSendKey, stepTo, wipeRatchet } from '../src/crypto/ratchet.js';
import { encryptText, decryptText } from '../src/crypto/aead.js';

test('identity generation returns correctly sized ECC and ML-KEM keys with a valid signed bundle', () => {
  const identity = generateIdentity("alice");
  assert.equal(identity.signPriv.length, SIZES.ED_PRIV);
  assert.equal(identity.signPub.length, SIZES.ED_PUB);
  assert.equal(identity.xPriv.length, SIZES.X_PRIV);
  assert.equal(identity.xPub.length, SIZES.X_PUB);
  assert.equal(identity.kemPub.length, SIZES.KEM_PUB);
  assert.equal(identity.kemPriv.length, SIZES.KEM_PRIV);
  assert.equal(identity.bundleSig.length, SIZES.ED_SIG);
  assert.equal(
  verifyBundle({
    username: 'alice',
    signPub: identity.signPub,
    xPub: identity.xPub,
    kemPub: identity.kemPub,
    bundleSig: identity.bundleSig
  }),
  true
);
});

test('bundle-v2 signature is bound to the signing key itself (no signPub substitution)', () => {
  const alice = generateIdentity('alice');
  const mallory = ed25519.keygen();
  const bundle = { username: 'alice', signPub: alice.signPub, xPub: alice.xPub, kemPub: alice.kemPub, bundleSig: alice.bundleSig };
  assert.equal(verifyBundle(bundle), true);
  // Substituting the identity key while keeping the old signature must fail.
  assert.equal(verifyBundle({ ...bundle, signPub: mallory.publicKey }), false);
});

test('auth-v1 signature verifies only for the original nonce and username', () => {
  const identity = generateIdentity('alice');
  const nonce = new Uint8Array(32).fill(5);
  const signature = signChallenge(nonce, 'alice', identity.signPriv);
  assert.equal(signature.length, 64);
  assert.equal(verifyChallenge(signature, nonce, 'alice', identity.signPub), true);
  assert.equal(verifyChallenge(signature, nonce, 'bob', identity.signPub), false);
  assert.equal(verifyChallenge(signature, new Uint8Array(32).fill(6), 'alice', identity.signPub), false);
});

test('X25519 shared secrets match on both clients', () => {
  const alice = x25519.keygen();
  const bob = x25519.keygen();
  assert.deepEqual(x25519.getSharedSecret(alice.secretKey, bob.publicKey), x25519.getSharedSecret(bob.secretKey, alice.publicKey));
});

test('ML-KEM-768 encapsulation and decapsulation yield the same 32-byte secret', () => {
  const bob = ml_kem768.keygen();
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(bob.publicKey);
  const recovered = ml_kem768.decapsulate(cipherText, bob.secretKey);
  assert.equal(cipherText.length, SIZES.KEM_CT);
  assert.equal(sharedSecret.length, SIZES.KEM_SS);
  assert.deepEqual(recovered, sharedSecret);
});

test('hybrid HKDF binds both secrets to the transcript', () => {
  const mlkemSecret = new Uint8Array(32).fill(1);
  const xSecret = new Uint8Array(32).fill(2);
  const transcript = utf8ToBytes('handshake one');
  const mlkemInput = mlkemSecret.slice();
  const xInput = xSecret.slice();
  const root1 = combine(mlkemInput, xInput, transcript);
  assert.deepEqual(mlkemInput, new Uint8Array(32), 'le secret ML-KEM fourni est effacé après HKDF');
  assert.deepEqual(xInput, new Uint8Array(32), 'le secret X25519 fourni est effacé après HKDF');
  const root2 = combine(mlkemSecret.slice(), xSecret.slice(), transcript);
  const root3 = combine(mlkemSecret.slice(), xSecret.slice(), utf8ToBytes('handshake two'));
  assert.equal(root1.length, 32);
  assert.deepEqual(root1, root2);
  assert.notDeepEqual(root1, root3);

  const invalidInput = new Uint8Array(32).fill(9);
  assert.throws(() => combine(invalidInput, new Uint8Array(8), transcript), /ss_x25519/);
  assert.deepEqual(invalidInput, new Uint8Array(32), 'les secrets valides sont aussi effacés si une autre entrée est invalide');
});

test('safety number is deterministic, symmetric and formatted as 12 groups of 5 digits', () => {
  const alice = ed25519.keygen().publicKey;
  const bob = ed25519.keygen().publicKey;
  const ab = safetyNumber(alice, bob);
  assert.equal(ab, safetyNumber(bob, alice));
  assert.match(ab, /^(\d{5} ){11}\d{5}$/);
});

test('directional ratchets derive the same message keys and reject replay/gap attacks', () => {
  const rootKey = sha256(utf8ToBytes('test root key'));
  const sid = new Uint8Array(16).fill(8);
  const alice = createRatchet(rootKey, { sid, isInitiator: true });
  const bob = createRatchet(rootKey, { sid, isInitiator: false });
  const sent = nextSendKey(alice);
  const received = stepTo(bob, sent.counter);
  assert.equal(sent.counter, 0);
  assert.deepEqual(received.key, sent.key);
  assert.equal(received.epoch, sent.epoch);
  assert.throws(() => stepTo(bob, 0), /REPLAY_DETECTED/);
  assert.throws(() => stepTo(bob, 300), /MESSAGE_GAP_TOO_LARGE/);
  sent.key.fill(0);
  received.key.fill(0);
  wipeRatchet(alice);
  wipeRatchet(bob);
});

test('AEAD protects plaintext and rejects modified ciphertext or authenticated metadata', async () => {
  const key = new Uint8Array(32).fill(11);
  const metadata = { sid: new Uint8Array(16).fill(9), epoch: 2, counter: 4, rekey: false };
  const encrypted = await encryptText(key, 'message confidentiel', metadata);
  assert.notEqual(new TextDecoder().decode(encrypted.ct), 'message confidentiel');
  assert.equal(await decryptText(key, encrypted, metadata), 'message confidentiel');
  const modified = { ...encrypted, ct: encrypted.ct.slice() };
  modified.ct[0] ^= 1;
  await assert.rejects(decryptText(key, modified, metadata), /Authentification AEAD échouée/);
  await assert.rejects(decryptText(key, encrypted, { ...metadata, counter: 5 }), /Authentification AEAD échouée/);
});

test('bundle signature is bound to username', () => {
  const identity = generateIdentity('alice');

  const bundle = {
    username: 'alice',
    signPub: identity.signPub,
    xPub: identity.xPub,
    kemPub: identity.kemPub,
    bundleSig: identity.bundleSig
  };

  assert.equal(verifyBundle(bundle), true);

  assert.equal(
    verifyBundle(bundle, 'bob'),
    false
  );

  assert.equal(
    verifyBundle({ ...bundle, username: '' }),
    false
  );

  assert.equal(
    verifyBundle({ ...bundle, username: 'Alice' }),
    false
  );
});