import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createConversationRegistry,
  createDoubleRatchetExtension,
  createPostQuantumSignatureExtension,
  createPrekeyExtension,
  ExtensionUnavailableError,
} from '../src/crypto/future-extensions.js';

test('points d’extension : non activés sans fournisseur, erreur explicite', async () => {
  for (const extension of [createPrekeyExtension(), createDoubleRatchetExtension(), createPostQuantumSignatureExtension()]) {
    assert.equal(extension.available, false);
    await assert.rejects(extension.invoke(extension.name === 'prekeys' ? 'publishSignedPrekeys' : extension.name === 'double-ratchet' ? 'advanceDhRatchet' : 'signBundle'),
      (error) => error instanceof ExtensionUnavailableError && error.code === 'EXTENSION_UNAVAILABLE');
  }
});

test('point d’extension : fournisseur injecté et registre ferme/efface les sessions', async () => {
  const extension = createPrekeyExtension({ publishSignedPrekeys: async (bundle) => ({ accepted: true, bundle }), claimOneTimePrekey: async (user) => ({ user }) });
  assert.equal(extension.available, true);
  assert.deepEqual(await extension.invoke('publishSignedPrekeys', { id: 'test' }), { accepted: true, bundle: { id: 'test' } });

  const registry = createConversationRegistry();
  let closed = 0;
  registry.set('alice:bob', { close: () => { closed += 1; } });
  assert.equal(registry.size, 1);
  assert.equal(registry.close('alice:bob'), true);
  assert.equal(registry.get('alice:bob'), null);
  registry.set('alice:carol', { close: () => { closed += 1; } });
  registry.closeAll();
  assert.equal(registry.size, 0);
  assert.equal(closed, 2);
});
