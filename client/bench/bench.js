// Benchmark indicatif sous Node (pas dans un navigateur) : `npm run bench`.
import process from 'node:process';
import { performance } from 'node:perf_hooks';
import { x25519 } from '@noble/curves/ed25519.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { encryptBytes, decryptBytes } from '../src/crypto/aead.js';
import { makePair } from '../test/helpers/relay.js';

async function time(label, n, fn) {
  await fn();
  const t0 = performance.now();
  for (let i = 0; i < n; i += 1) await fn();
  const ms = (performance.now() - t0) / n;
  console.log(`${label.padEnd(34)} ${ms.toFixed(3).padStart(9)} ms/op  (${n} itérations)`);
  return ms;
}

const key = new Uint8Array(32).fill(1);
const meta = { sid: new Uint8Array(16), epoch: 0, counter: 0 };
const kb = new Uint8Array(1024).fill(7);
console.log(`Node ${process.version}\n`);
const priv = x25519.utils.randomSecretKey();
const pub = x25519.getPublicKey(priv);
await time('X25519 ECDH', 200, () => x25519.getSharedSecret(priv, pub));
const kp = ml_kem768.keygen();
const enc = ml_kem768.encapsulate(kp.publicKey);
await time('ML-KEM-768 keygen', 50, () => ml_kem768.keygen());
await time('ML-KEM-768 encapsulate', 50, () => ml_kem768.encapsulate(kp.publicKey));
await time('ML-KEM-768 decapsulate', 50, () => ml_kem768.decapsulate(enc.cipherText, kp.secretKey));
const box = await encryptBytes(key, kb, meta);
await time('XChaCha20-Poly1305 chiffre 1 Ko', 2000, () => encryptBytes(key, kb, meta));
await time('XChaCha20-Poly1305 déchiffre 1 Ko', 2000, () => decryptBytes(key, box.ct, box.nonce, meta));
await time('Handshake complet (3 trames)', 20, async () => { const p = await makePair(); await p.connect(); p.cleanup(); });
const p = await makePair(); await p.connect();
await time('Rotation d’époque (3 trames)', 20, () => p.sessions.alice.rotateNow('manual'));
await time('Message de bout en bout (1 Ko)', 300, () => p.sessions.alice.sendText('x'.repeat(1000)));
p.cleanup();
