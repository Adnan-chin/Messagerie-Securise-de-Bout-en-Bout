import { Buffer } from 'node:buffer';
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateIdentity } from '../src/crypto/keygen.js';
import { createSession } from '../src/crypto/session.js';
import { fromB64 } from '../src/crypto/encoding.js';

function forwarded(frame, from) {
  // Reproduit le comportement documenté de gateway.js : le serveur ajoute
  // le nom authentifié de l’émetteur et relaie les champs binaires inchangés.
  return { ...frame, from };
}

test('dynamic session waits for the receiver to accept hs_hello before completing the hybrid handshake', async () => {
  const aliceIdentity = generateIdentity('alice');
  const bobIdentity = generateIdentity('bob');
  const aliceFrames = [];
  const bobFrames = [];
  const bobMessages = [];
  const aliceMessages = [];
  let alice;
  let bob;
  let pendingHello = null;

  alice = createSession({
    identity: aliceIdentity,
    peer: { username: 'bob', signPub: bobIdentity.signPub },
    username: 'alice',
    send: async (frame) => {
      aliceFrames.push(frame);
      if (frame.type === 'hs_hello') {
        pendingHello = forwarded(frame, 'alice'); // waiting for the receiver's user confirmation
        return;
      }
      await bob.handleFrame(forwarded(frame, 'alice'));
    },
  });
  bob = createSession({
    identity: bobIdentity,
    peer: { username: 'alice', signPub: aliceIdentity.signPub },
    username: 'bob',
    send: async (frame) => {
      bobFrames.push(frame);
      await alice.handleFrame(forwarded(frame, 'bob'));
    },
  });
  bob.on('message', (message) => bobMessages.push(message));
  alice.on('message', (message) => aliceMessages.push(message));

  try {
    await Promise.all([alice.open(), bob.open()]);
    assert.equal(alice.getState().phase, 'waitingHandshake');
    assert.equal(bob.getState().phase, 'waitingHandshake');
    assert.equal(aliceFrames.length, 0, 'ouvrir le chat ne doit pas envoyer automatiquement hs_hello');
    assert.equal(bobFrames.length, 0, 'le répondeur n’envoie rien avant la demande et son acceptation');

    await alice.startHandshake();
    assert.deepEqual(aliceFrames.map((frame) => frame.type), ['hs_hello']);
    assert.deepEqual(bobFrames, [], 'le répondeur ne répond pas avant l’acceptation explicite du hs_hello');
    assert.equal(bob.getState().phase, 'waitingHandshake');
    assert.ok(pendingHello);

    // This is the action performed by the receiver's “Accepter et répondre” button.
    await bob.handleFrame(pendingHello);
    assert.deepEqual(aliceFrames.map((frame) => frame.type), ['hs_hello', 'hs_finish']);
    assert.equal(aliceFrames[1].sid, aliceFrames[0].sid,
      'hs_finish must retain the original, valid SID after ephemeral-state cleanup');
    assert.deepEqual(bobFrames.map((frame) => frame.type), ['hs_response', 'hs_confirm']);
    assert.equal(alice.getState().phase, 'keyReady');
    assert.equal(bob.getState().phase, 'secure');
    assert.deepEqual(alice.getState().sid, bob.getState().sid);

    for (const frame of [...aliceFrames, ...bobFrames]) {
      assert.equal(typeof frame.sid, 'string');
      assert.equal(fromB64(frame.sid).length, 16, 'sid doit être Base64 des 16 octets de l’UUID');
      assert.ok(frame.to === 'alice' || frame.to === 'bob');
    }

    await alice.sendText('Bonjour Bob');
    await bob.sendText('Bonjour Alice');
    assert.equal(bobMessages.length, 1);
    assert.equal(bobMessages[0].text, 'Bonjour Bob');
    assert.equal(aliceMessages.length, 1);
    assert.equal(aliceMessages[0].text, 'Bonjour Alice');
    assert.equal(aliceMessages[0].counter, 0);
    assert.equal(bobMessages[0].counter, 0);

    await alice.rotateNow();
    assert.equal(alice.getState().phase, 'secure');
    assert.equal(bob.getState().phase, 'secure');
    assert.equal(alice.getState().epoch, 1);
    assert.equal(bob.getState().epoch, 1);
    assert.deepEqual(alice.getState().sid, bob.getState().sid);

    await alice.sendText('Message après rotation');
    assert.equal(bobMessages.at(-1).text, 'Message après rotation');
    assert.equal(bobMessages.at(-1).epoch, 1);
    assert.equal(bobMessages.at(-1).counter, 0);
  } finally {
    alice.close();
    bob.close();
    for (const key of ['signPriv', 'xPriv', 'kemPriv']) {
      aliceIdentity[key]?.fill(0);
      bobIdentity[key]?.fill(0);
    }
  }
});

test('incoming hs_hello is verified and answered by the receiver session', async () => {
  const initiatorIdentity = generateIdentity('alice');
  const responderIdentity = generateIdentity('bob');
  const sentByInitiator = [];
  const sentByResponder = [];
  let initiator;
  let responder;
  initiator = createSession({
    identity: initiatorIdentity,
    peer: { username: 'responder', signPub: responderIdentity.signPub },
    username: 'initiator',
    send: async (frame) => {
      sentByInitiator.push(frame);
      await responder.handleFrame(forwarded(frame, 'initiator'));
    },
  });
  responder = createSession({
    identity: responderIdentity,
    peer: { username: 'initiator', signPub: initiatorIdentity.signPub },
    username: 'responder',
    send: async (frame) => {
      sentByResponder.push(frame);
      await initiator.handleFrame(forwarded(frame, 'responder'));
    },
  });

  try {
    await Promise.all([initiator.open(), responder.open()]);
    await initiator.startHandshake();
    assert.deepEqual(sentByResponder.map((frame) => frame.type), ['hs_response', 'hs_confirm']);
    assert.equal(responder.getState().phase, 'secure');
    assert.equal(initiator.getState().phase, 'keyReady');
  } finally {
    initiator.close();
    responder.close();
    for (const key of ['signPriv', 'xPriv', 'kemPriv']) {
      initiatorIdentity[key]?.fill(0);
      responderIdentity[key]?.fill(0);
    }
  }
});

test('a handshake with a forged hs_hello signature fails closed without deriving a session key', async () => {
  const aliceIdentity = generateIdentity('alice');
  const bobIdentity = generateIdentity('bob');
  const emittedErrors = [];
  const sent = [];
  const alice = createSession({
    identity: aliceIdentity,
    peer: { username: 'bob', signPub: bobIdentity.signPub },
    username: 'alice',
    send: async (frame) => sent.push(frame),
  });
  const bob = createSession({
    identity: bobIdentity,
    peer: { username: 'alice', signPub: aliceIdentity.signPub },
    username: 'bob',
    send: async () => {},
  });
  bob.on('error', (error) => emittedErrors.push(error));

  try {
    await Promise.all([alice.open(), bob.open()]);
    await alice.startHandshake();
    const hello = { ...sent[0], from: 'alice', sigA: sent[0].sigA.slice() };
    const decodedSig = fromB64(hello.sigA);
    decodedSig[0] ^= 1;
    const { toB64 } = await import('../src/crypto/encoding.js');
    hello.sigA = toB64(decodedSig);
    await bob.handleFrame(hello);
    assert.equal(bob.getState().phase, 'failed');
    assert.match(emittedErrors[0]?.message ?? '', /Signature invalide/);
    assert.deepEqual(bob.getState().sid, null);
  } finally {
    alice.close();
    bob.close();
    for (const key of ['signPriv', 'xPriv', 'kemPriv']) {
      aliceIdentity[key]?.fill(0);
      bobIdentity[key]?.fill(0);
    }
  }
});

test('automatic counter rotation renews both peers with the fresh hybrid secret', async () => {
  const aliceIdentity = generateIdentity('alice');
  const bobIdentity = generateIdentity('bob');
  let alice;
  let bob;
  const basePolicy = { enabled: true, intervalMs: 300_000, maxMessages: 1 };
  alice = createSession({
    identity: aliceIdentity,
    peer: { username: 'bob', signPub: bobIdentity.signPub },
    username: 'alice',
    rotationPolicy: basePolicy,
    send: async (frame) => { await bob.handleFrame(forwarded(frame, 'alice')); },
  });
  bob = createSession({
    identity: bobIdentity,
    peer: { username: 'alice', signPub: aliceIdentity.signPub },
    username: 'bob',
    rotationPolicy: basePolicy,
    send: async (frame) => { await alice.handleFrame(forwarded(frame, 'bob')); },
  });

  try {
    await Promise.all([alice.open(), bob.open()]);
    await alice.startHandshake();
    assert.equal(alice.getState().phase, 'keyReady');
    assert.equal(bob.getState().phase, 'secure');

    await alice.sendText('Message qui déclenche la rotation automatique');
    assert.equal(alice.getState().epoch, 1);
    assert.equal(bob.getState().epoch, 1);
    assert.equal(alice.getState().phase, 'secure');
    assert.equal(bob.getState().phase, 'secure');
  } finally {
    alice.close();
    bob.close();
    for (const key of ['signPriv', 'xPriv', 'kemPriv']) {
      aliceIdentity[key]?.fill(0);
      bobIdentity[key]?.fill(0);
    }
  }
});

test('a delayed message from the previous epoch is decrypted during the 30-second rekey grace window', async () => {
  const aliceIdentity = generateIdentity('alice');
  const bobIdentity = generateIdentity('bob');
  const aliceMessages = [];
  let alice;
  let bob;
  let delayedBobMessage = null;

  alice = createSession({
    identity: aliceIdentity,
    peer: { username: 'bob', signPub: bobIdentity.signPub },
    username: 'alice',
    rotationPolicy: { enabled: false },
    send: async (frame) => { await bob.handleFrame(forwarded(frame, 'alice')); },
  });
  bob = createSession({
    identity: bobIdentity,
    peer: { username: 'alice', signPub: aliceIdentity.signPub },
    username: 'bob',
    rotationPolicy: { enabled: false },
    send: async (frame) => {
      if (frame.type === 'message' && frame.epoch === 0) {
        // Simulate messages traveling on the peer's socket while the other
        // client finishes a rekey on its own socket.
        delayedBobMessage = forwarded(frame, 'bob');
        return;
      }
      await alice.handleFrame(forwarded(frame, 'bob'));
    },
  });
  alice.on('message', (message) => aliceMessages.push(message));

  try {
    await Promise.all([alice.open(), bob.open()]);
    await alice.startHandshake();
    assert.equal(alice.getState().epoch, 0);
    assert.equal(bob.getState().epoch, 0);

    await bob.sendText('Message envoyé avant le rekey, reçu après');
    assert.ok(delayedBobMessage);
    assert.equal(aliceMessages.length, 0);

    await alice.rotateNow();
    assert.equal(alice.getState().epoch, 1);
    assert.equal(bob.getState().epoch, 1);

    assert.equal(await alice.handleFrame(delayedBobMessage), true);
    assert.equal(aliceMessages.length, 1);
    assert.equal(aliceMessages[0].text, 'Message envoyé avant le rekey, reçu après');
    assert.equal(aliceMessages[0].epoch, 0);
  } finally {
    alice.close();
    bob.close();
    for (const key of ['signPriv', 'xPriv', 'kemPriv']) {
      aliceIdentity[key]?.fill(0);
      bobIdentity[key]?.fill(0);
    }
  }
});

test('simultaneous Connecter actions resolve deterministically to one handshake', async () => {
  const aliceIdentity = generateIdentity('alice');
  const bobIdentity = generateIdentity('bob');
  let alice;
  let bob;
  let aliceHello;
  let bobHello;
  const aliceSent = [];
  const bobSent = [];
  alice = createSession({
    identity: aliceIdentity,
    peer: { username: 'bob', signPub: bobIdentity.signPub },
    username: 'alice',
    rotationPolicy: { enabled: false },
    send: async (frame) => {
      aliceSent.push(frame);
      if (frame.type === 'hs_hello') aliceHello = forwarded(frame, 'alice');
      else await bob.handleFrame(forwarded(frame, 'alice'));
    },
  });
  bob = createSession({
    identity: bobIdentity,
    peer: { username: 'alice', signPub: aliceIdentity.signPub },
    username: 'bob',
    rotationPolicy: { enabled: false },
    send: async (frame) => {
      bobSent.push(frame);
      if (frame.type === 'hs_hello') bobHello = forwarded(frame, 'bob');
      else await alice.handleFrame(forwarded(frame, 'bob'));
    },
  });

  try {
    await Promise.all([alice.open(), bob.open()]);
    await Promise.all([alice.startHandshake(), bob.startHandshake()]);
    assert.ok(aliceHello && bobHello);
    // alice < bob: Bob adopts Alice's initiation; Alice retains hers.
    await bob.handleFrame(aliceHello);
    await alice.handleFrame(bobHello);
    assert.equal(alice.getState().phase, 'keyReady');
    assert.equal(bob.getState().phase, 'secure');
    assert.equal(alice.getState().epoch, 0);
    assert.equal(bob.getState().epoch, 0);
    assert.deepEqual(aliceSent.map((frame) => frame.type), ['hs_hello', 'hs_finish']);
    assert.deepEqual(bobSent.map((frame) => frame.type), ['hs_hello', 'hs_response', 'hs_confirm']);
  } finally {
    alice.close();
    bob.close();
    for (const key of ['signPriv', 'xPriv', 'kemPriv']) {
      aliceIdentity[key]?.fill(0);
      bobIdentity[key]?.fill(0);
    }
  }
});


test('une réception issue de la boîte persiste son identifiant avec le ratchet avant acquittement', async () => {
  const aliceIdentity = generateIdentity('alice');
  const bobIdentity = generateIdentity('bob');
  const bobSnapshots = [];
  let alice;
  let bob;
  alice = createSession({
    identity: aliceIdentity,
    peer: { username: 'bob', signPub: bobIdentity.signPub },
    username: 'alice',
    send: async (frame) => bob.handleFrame(forwarded(frame, 'alice'),
      frame.type === 'message' ? { mailboxId: '9007199254740993' } : {}),
  });
  bob = createSession({
    identity: bobIdentity,
    peer: { username: 'alice', signPub: aliceIdentity.signPub },
    username: 'bob',
    persistState: async (snapshot) => { bobSnapshots.push(structuredClone(snapshot)); },
    onIncomingPrepared: async () => true,
    send: async (frame) => alice.handleFrame(forwarded(frame, 'bob')),
  });
  try {
    await Promise.all([alice.open(), bob.open()]);
    await alice.startHandshake();
    await alice.sendText('déposé en boîte');
    const snapshot = bobSnapshots.at(-1);
    assert.equal(snapshot.lastMailboxId, '9007199254740993', 'BIGINT must be stored losslessly');
    assert.equal(bob.hasProcessedMailboxMessage('9007199254740993'), true);
    assert.equal(bob.hasProcessedMessage(0, 0), true);
  } finally {
    alice.close();
    bob.close();
    for (const key of ['signPriv', 'xPriv', 'kemPriv']) {
      aliceIdentity[key]?.fill(0);
      bobIdentity[key]?.fill(0);
    }
  }
});


test('Alice stays non-ready until it verifies Bob’s SID-bound hs_confirm proof', async () => {
  const aliceIdentity = generateIdentity('alice');
  const bobIdentity = generateIdentity('bob');
  let alice;
  let bob;
  let heldConfirm;
  alice = createSession({
    identity: aliceIdentity,
    peer: { username: 'bob', signPub: bobIdentity.signPub },
    username: 'alice',
    send: async (frame) => {
      if (frame.type === 'hs_hello' || frame.type === 'hs_finish') {
        await bob.handleFrame(forwarded(frame, 'alice'));
      }
    },
  });
  bob = createSession({
    identity: bobIdentity,
    peer: { username: 'alice', signPub: aliceIdentity.signPub },
    username: 'bob',
    send: async (frame) => {
      if (frame.type === 'hs_response') await alice.handleFrame(forwarded(frame, 'bob'));
      else if (frame.type === 'hs_confirm') heldConfirm = forwarded(frame, 'bob');
    },
  });
  try {
    await Promise.all([alice.open(), bob.open()]);
    await alice.startHandshake();
    assert.equal(bob.getState().phase, 'secure', 'Bob may be ready only after sending hs_confirm');
    assert.equal(alice.getState().phase, 'confirming', 'Alice must wait for hs_confirm');
    await assert.rejects(alice.sendText('trop tôt'), /Aucune clé de session prête/);
    assert.ok(heldConfirm);
    assert.equal(await alice.handleFrame(heldConfirm), true);
    assert.equal(alice.getState().phase, 'keyReady');
    assert.equal(alice.getState().sid.join(','), bob.getState().sid.join(','));
    assert.equal(alice.exportState().rootKey, bob.exportState().rootKey, 'both peers derive exactly the same root key');
  } finally {
    alice.close(); bob.close();
    for (const key of ['signPriv', 'xPriv', 'kemPriv']) {
      aliceIdentity[key]?.fill(0); bobIdentity[key]?.fill(0);
    }
  }
});

test('unexpected and stale handshake SIDs are ignored without terminating the active exchange', async () => {
  const aliceIdentity = generateIdentity('alice');
  const bobIdentity = generateIdentity('bob');
  const aliceSent = [];
  let alice;
  let bob;
  alice = createSession({
    identity: aliceIdentity,
    peer: { username: 'bob', signPub: bobIdentity.signPub },
    username: 'alice',
    send: async (frame) => aliceSent.push(frame),
    handshakeTimeoutMs: 1000,
  });
  bob = createSession({
    identity: bobIdentity,
    peer: { username: 'alice', signPub: aliceIdentity.signPub },
    username: 'bob',
    send: async () => {},
    handshakeTimeoutMs: 1000,
  });
  try {
    await Promise.all([alice.open(), bob.open()]);
    await alice.startHandshake();
    const { randomUUID } = await import('node:crypto');
    const { uuidToBytes, toB64 } = await import('../src/crypto/encoding.js');
    const unexpectedSid = toB64(uuidToBytes(randomUUID()));
    const wrongResponse = { type: 'hs_response', sid: unexpectedSid, eB_pub: aliceSent[0].eA_pub,
      ekB: aliceSent[0].eA_pub, sigB: aliceSent[0].sigA, from: 'bob' };
    assert.equal(await alice.handleFrame(wrongResponse), false);
    assert.equal(alice.getState().phase, 'handshaking');
    assert.equal(await bob.handleFrame(forwarded(aliceSent[0], 'alice')), true);
    const wrongFinish = { type: 'hs_finish', sid: unexpectedSid,
      ct: Buffer.alloc(1088).toString('base64'), sigA2: Buffer.alloc(64).toString('base64'), from: 'alice' };
    assert.equal(await bob.handleFrame(wrongFinish), false);
    // Messages for another SID cannot replace or abort either active handshake.
    assert.equal(alice.getState().sid.length, 16);
    assert.equal(alice.getState().phase, 'handshaking');
    assert.equal(bob.getState().phase, 'handshaking');
    assert.equal(aliceSent.length, 1);
  } finally {
    alice.close(); bob.close();
    for (const key of ['signPriv', 'xPriv', 'kemPriv']) {
      aliceIdentity[key]?.fill(0); bobIdentity[key]?.fill(0);
    }
  }
});

test('a transport interruption restarts the initiator handshake with a fresh SID', async () => {
  const aliceIdentity = generateIdentity('alice');
  const bobIdentity = generateIdentity('bob');
  const sent = [];
  const alice = createSession({
    identity: aliceIdentity,
    peer: { username: 'bob', signPub: bobIdentity.signPub },
    username: 'alice',
    send: async (frame) => sent.push(frame),
    handshakeTimeoutMs: 1000,
    handshakeMaxAttempts: 3,
  });
  try {
    await alice.open();
    await alice.startHandshake();
    const firstSid = sent[0].sid;
    alice.onTransportDisconnected();
    assert.equal(alice.getState().phase, 'waitingHandshake');
    alice.onTransportReconnected();
    await new Promise((resolve) => setTimeout(resolve, 0));
    assert.equal(sent.filter((frame) => frame.type === 'hs_hello').length, 2);
    assert.notEqual(sent.at(-1).sid, firstSid, 'restart must use a new session identifier');
    const staleConfirm = { type: 'hs_confirm', sid: firstSid, proof: Buffer.alloc(32).toString('base64'), from: 'bob' };
    const staleResponse = { type: 'hs_response', sid: firstSid, eB_pub: sent[0].eA_pub,
      ekB: sent[0].eA_pub, sigB: sent[0].sigA, from: 'bob' };
    assert.equal(await alice.handleFrame(staleResponse), false, 'a delayed response from the retired SID is ignored');
    assert.equal(await alice.handleFrame(staleConfirm), false);
    assert.equal(alice.getState().phase, 'handshaking');
  } finally {
    alice.close();
    for (const key of ['signPriv', 'xPriv', 'kemPriv']) aliceIdentity[key]?.fill(0);
    for (const key of ['signPriv', 'xPriv', 'kemPriv']) bobIdentity[key]?.fill(0);
  }
});

test('an initiator retries with a fresh SID when an offline peer comes back online', async () => {
  const aliceIdentity = generateIdentity('alice');
  const bobIdentity = generateIdentity('bob');
  const sent = [];
  const alice = createSession({
    identity: aliceIdentity,
    peer: { username: 'bob', signPub: bobIdentity.signPub },
    username: 'alice',
    send: async (frame) => sent.push(frame),
    handshakeTimeoutMs: 1000,
    handshakeMaxAttempts: 3,
  });
  try {
    await alice.open();
    await alice.startHandshake();
    const firstSid = sent[0].sid;
    await alice.handleFrame({ type: 'error', code: 'PEER_OFFLINE', message: 'offline' });
    assert.equal(alice.getState().phase, 'waitingHandshake');
    await alice.handleFrame({ type: 'presence', user: 'bob', online: true });
    await new Promise((resolve) => setTimeout(resolve, 0));
    const hellos = sent.filter((frame) => frame.type === 'hs_hello');
    assert.equal(hellos.length, 2);
    assert.notEqual(hellos[1].sid, firstSid);
    assert.equal(alice.getState().phase, 'handshaking');
  } finally {
    alice.close();
    for (const key of ['signPriv', 'xPriv', 'kemPriv']) {
      aliceIdentity[key]?.fill(0); bobIdentity[key]?.fill(0);
    }
  }
});

test('handshake retries are bounded and timeout abandons the pending ephemeral state', async () => {
  const aliceIdentity = generateIdentity('alice');
  const bobIdentity = generateIdentity('bob');
  const sent = [];
  const notices = [];
  const alice = createSession({
    identity: aliceIdentity,
    peer: { username: 'bob', signPub: bobIdentity.signPub },
    username: 'alice',
    send: async (frame) => sent.push(frame),
    handshakeTimeoutMs: 8,
    handshakeMaxAttempts: 2,
  });
  alice.on('notice', (notice) => notices.push(notice));
  try {
    await alice.open();
    await alice.startHandshake();
    await new Promise((resolve) => setTimeout(resolve, 35));
    assert.equal(sent.filter((frame) => frame.type === 'hs_hello').length, 2);
    assert.equal(alice.getState().phase, 'waitingHandshake');
    assert.ok(notices.some((notice) => notice.code === 'HANDSHAKE_TIMEOUT'));
  } finally {
    alice.close();
    for (const key of ['signPriv', 'xPriv', 'kemPriv']) {
      aliceIdentity[key]?.fill(0); bobIdentity[key]?.fill(0);
    }
  }
});


test('a forged hs_confirm proof never moves the initiator into keyReady', async () => {
  const aliceIdentity = generateIdentity('alice');
  const bobIdentity = generateIdentity('bob');
  const aliceFrames = [];
  const bobFrames = [];
  const alice = createSession({
    identity: aliceIdentity,
    peer: { username: 'bob', signPub: bobIdentity.signPub },
    username: 'alice',
    send: async (frame) => aliceFrames.push(frame),
  });
  const bob = createSession({
    identity: bobIdentity,
    peer: { username: 'alice', signPub: aliceIdentity.signPub },
    username: 'bob',
    send: async (frame) => bobFrames.push(frame),
  });
  try {
    await Promise.all([alice.open(), bob.open()]);
    await alice.startHandshake();
    await bob.handleFrame(forwarded(aliceFrames[0], 'alice'));
    await alice.handleFrame(forwarded(bobFrames.find((frame) => frame.type === 'hs_response'), 'bob'));
    assert.equal(alice.getState().phase, 'confirming');
    await assert.rejects(alice.sendText('must not be sent'), /handshake|prête|session/i);
    await bob.handleFrame(forwarded(aliceFrames.find((frame) => frame.type === 'hs_finish'), 'alice'));
    const confirm = bobFrames.find((frame) => frame.type === 'hs_confirm');
    const { toB64 } = await import('../src/crypto/encoding.js');
    const badProof = fromB64(confirm.proof);
    badProof[0] ^= 1;
    await alice.handleFrame(forwarded({ ...confirm, proof: toB64(badProof) }, 'bob'));
    assert.equal(alice.getState().phase, 'failed');
    assert.notEqual(alice.getState().phase, 'keyReady');
  } finally {
    alice.close(); bob.close();
    for (const key of ['signPriv', 'xPriv', 'kemPriv']) {
      aliceIdentity[key]?.fill(0); bobIdentity[key]?.fill(0);
    }
  }
});

test('duplicate handshake flights are ignored after their phase has advanced', async () => {
  const aliceIdentity = generateIdentity('alice');
  const bobIdentity = generateIdentity('bob');
  const aliceFrames = [];
  const bobFrames = [];
  const alice = createSession({
    identity: aliceIdentity,
    peer: { username: 'bob', signPub: bobIdentity.signPub },
    username: 'alice', send: async (frame) => aliceFrames.push(frame),
  });
  const bob = createSession({
    identity: bobIdentity,
    peer: { username: 'alice', signPub: aliceIdentity.signPub },
    username: 'bob', send: async (frame) => bobFrames.push(frame),
  });
  try {
    await Promise.all([alice.open(), bob.open()]);
    await alice.startHandshake();
    const hello = forwarded(aliceFrames[0], 'alice');
    await bob.handleFrame(hello);
    const response = forwarded(bobFrames.find((frame) => frame.type === 'hs_response'), 'bob');
    await alice.handleFrame(response);
    assert.equal(await alice.handleFrame(response), false, 'duplicate response is stale while awaiting confirm');
    const finish = forwarded(aliceFrames.find((frame) => frame.type === 'hs_finish'), 'alice');
    await bob.handleFrame(finish);
    assert.equal(await bob.handleFrame(finish), false, 'duplicate finish is stale after confirmation was sent');
    const confirm = forwarded(bobFrames.find((frame) => frame.type === 'hs_confirm'), 'bob');
    await alice.handleFrame(confirm);
    assert.equal(alice.getState().phase, 'keyReady');
    assert.equal(await alice.handleFrame(confirm), false, 'duplicate confirmation does not re-run completion');
  } finally {
    alice.close(); bob.close();
    for (const key of ['signPriv', 'xPriv', 'kemPriv']) {
      aliceIdentity[key]?.fill(0); bobIdentity[key]?.fill(0);
    }
  }
});

test('disconnect while the responder is sending hs_confirm cannot revive an abandoned key', async () => {
  const aliceIdentity = generateIdentity('alice');
  const bobIdentity = generateIdentity('bob');
  const aliceFrames = [];
  const bobFrames = [];
  let releaseConfirm;
  const bob = createSession({
    identity: bobIdentity,
    peer: { username: 'alice', signPub: aliceIdentity.signPub },
    username: 'bob',
    handshakeTimeoutMs: 1000,
    send: async (frame) => {
      bobFrames.push(frame);
      if (frame.type === 'hs_confirm') await new Promise((resolve) => { releaseConfirm = resolve; });
    },
  });
  const alice = createSession({
    identity: aliceIdentity,
    peer: { username: 'bob', signPub: bobIdentity.signPub },
    username: 'alice', send: async (frame) => aliceFrames.push(frame),
  });
  try {
    await Promise.all([alice.open(), bob.open()]);
    await alice.startHandshake();
    await bob.handleFrame(forwarded(aliceFrames[0], 'alice'));
    await alice.handleFrame(forwarded(bobFrames.find((frame) => frame.type === 'hs_response'), 'bob'));
    const finishing = bob.handleFrame(forwarded(aliceFrames.find((frame) => frame.type === 'hs_finish'), 'alice'));
    while (!releaseConfirm) await new Promise((resolve) => setTimeout(resolve, 0));
    assert.equal(bob.getState().phase, 'confirming');
    bob.onTransportDisconnected();
    assert.equal(bob.getState().phase, 'waitingHandshake');
    releaseConfirm();
    await finishing;
    assert.equal(bob.getState().phase, 'waitingHandshake');
    assert.equal(bob.exportState(), null, 'an abandoned handshake must not expose a root-key snapshot');
  } finally {
    releaseConfirm?.();
    alice.close(); bob.close();
    for (const key of ['signPriv', 'xPriv', 'kemPriv']) {
      aliceIdentity[key]?.fill(0); bobIdentity[key]?.fill(0);
    }
  }
});

test('disconnect while responder awaits hs_finish wipes its ephemeral secrets and rejects the delayed finish', async () => {
  const aliceIdentity = generateIdentity('alice');
  const bobIdentity = generateIdentity('bob');
  const aliceFrames = [];
  const bobFrames = [];
  const alice = createSession({
    identity: aliceIdentity,
    peer: { username: 'bob', signPub: bobIdentity.signPub },
    username: 'alice', send: async (frame) => aliceFrames.push(frame),
    handshakeTimeoutMs: 1000,
  });
  const bob = createSession({
    identity: bobIdentity,
    peer: { username: 'alice', signPub: aliceIdentity.signPub },
    username: 'bob', send: async (frame) => bobFrames.push(frame),
    handshakeTimeoutMs: 1000,
  });
  try {
    await Promise.all([alice.open(), bob.open()]);
    await alice.startHandshake();
    await bob.handleFrame(forwarded(aliceFrames[0], 'alice'));
    const oldSid = bob.getState().sid.join(',');
    bob.onTransportDisconnected();
    assert.equal(bob.getState().phase, 'waitingHandshake');

    await alice.handleFrame(forwarded(bobFrames.find((frame) => frame.type === 'hs_response'), 'bob'));
    const delayedFinish = aliceFrames.find((frame) => frame.type === 'hs_finish');
    assert.equal(await bob.handleFrame(forwarded(delayedFinish, 'alice')), false);
    assert.equal(bob.getState().phase, 'waitingHandshake');

    alice.onTransportDisconnected();
    alice.onTransportReconnected();
    await new Promise((resolve) => setTimeout(resolve, 0));
    const freshHello = aliceFrames.filter((frame) => frame.type === 'hs_hello').at(-1);
    assert.notEqual(fromB64(freshHello.sid).join(','), oldSid);
    assert.equal(await bob.handleFrame(forwarded(freshHello, 'alice')), true);
    assert.equal(bob.getState().phase, 'handshaking');
  } finally {
    alice.close(); bob.close();
    for (const key of ['signPriv', 'xPriv', 'kemPriv']) {
      aliceIdentity[key]?.fill(0); bobIdentity[key]?.fill(0);
    }
  }
});

test('a confirmation delayed until after initiator reconnection is rejected', async () => {
  const aliceIdentity = generateIdentity('alice');
  const bobIdentity = generateIdentity('bob');
  const aliceFrames = [];
  const bobFrames = [];
  const alice = createSession({
    identity: aliceIdentity,
    peer: { username: 'bob', signPub: bobIdentity.signPub },
    username: 'alice', send: async (frame) => aliceFrames.push(frame),
    handshakeTimeoutMs: 1000,
  });
  const bob = createSession({
    identity: bobIdentity,
    peer: { username: 'alice', signPub: aliceIdentity.signPub },
    username: 'bob', send: async (frame) => bobFrames.push(frame),
    handshakeTimeoutMs: 1000,
  });
  try {
    await Promise.all([alice.open(), bob.open()]);
    await alice.startHandshake();
    await bob.handleFrame(forwarded(aliceFrames[0], 'alice'));
    await alice.handleFrame(forwarded(bobFrames.find((frame) => frame.type === 'hs_response'), 'bob'));
    await bob.handleFrame(forwarded(aliceFrames.find((frame) => frame.type === 'hs_finish'), 'alice'));
    const delayedConfirm = forwarded(bobFrames.find((frame) => frame.type === 'hs_confirm'), 'bob');
    assert.equal(alice.getState().phase, 'confirming');

    alice.onTransportDisconnected();
    assert.equal(alice.getState().phase, 'waitingHandshake');
    alice.onTransportReconnected();
    await new Promise((resolve) => setTimeout(resolve, 0));
    assert.equal(alice.getState().phase, 'handshaking');
    assert.equal(await alice.handleFrame(delayedConfirm), false);
    assert.equal(alice.getState().phase, 'handshaking');
  } finally {
    alice.close(); bob.close();
    for (const key of ['signPriv', 'xPriv', 'kemPriv']) {
      aliceIdentity[key]?.fill(0); bobIdentity[key]?.fill(0);
    }
  }
});
