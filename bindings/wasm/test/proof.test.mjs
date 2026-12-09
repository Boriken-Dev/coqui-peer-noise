// The proof and the session, step by step, against the JavaScript module as the responder and against the
// binding's own test responder. The dialing key is a non-extractable WebCrypto key the binding never sees.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createResponder, generateIdentity} from '../../js/coqui-peer-noise/src/index.mjs';
import {binding, dh, missing, publicKeyOf, unavailable} from './support.mjs';

const text = bytes => new TextDecoder().decode(bytes);

/** The dialer's side up to the paused Diffie-Hellman and past it: what a page does, a call at a time. */
async function dial(wasm, identity, expectedId, send) {
  const run = wasm.NoiseRun.prove(wasm.NoiseKey.fromPublicKey(publicKeyOf(identity)), expectedId);
  const [hello] = run.step(undefined);
  assert.equal(hello.length, 32);
  assert.equal(run.pendingDh, undefined);
  const [none] = [run.step(await send(hello))];
  assert.equal(none.length, 0, 'the second message is answered by a pause, not a message');
  const point = run.pendingDh;
  assert.equal(point.length, 32);
  return {run, third: run.provideDh(await dh(identity, point))};
}

test('a proof against the JavaScript responder ends in sessions that carry messages both ways', async t => {
  if (missing()) return unavailable(t, missing());
  const wasm = await binding();
  const [near, far] = [await generateIdentity(), await generateIdentity()];
  const responder = await createResponder(far, {allowClient: async id => id === near.peerId});
  const {run, third} = await dial(wasm, near, far.peerId, message => responder.challenge(message));
  assert.equal(third.length, 1);
  assert.equal(third[0].length, 64);
  const {peerId, session: atResponder} = await responder.accept(third[0]);
  assert.equal(peerId, near.peerId);
  assert.equal(run.peerId, far.peerId);
  assert.equal(run.peerKey.length, 44, 'the peer key is its SubjectPublicKeyInfo');
  assert.equal(Buffer.from(run.peerKey).toString('base64url'), far.publicKey);
  const session = run.takeSession();
  assert.equal(run.takeSession(), undefined, 'a session is taken once');
  assert.equal(text(await atResponder.open(session.seal(new TextEncoder().encode('to the agent')))), 'to the agent');
  assert.equal(text(session.open(await atResponder.seal('to the page'))), 'to the page');
  assert.equal(session.open(await atResponder.close()), undefined, 'the peer close is a none');
  const closed = session.close();
  assert.equal(await atResponder.open(closed), null);
  atResponder.verifyEnd();
});

test('a proof against the binding\'s own responder, which admits one key', async t => {
  if (missing()) return unavailable(t, missing());
  const wasm = await binding();
  const near = await generateIdentity();
  const key = wasm.TestKey.generate();
  const responder = wasm.NoiseResponder.new(key, near.peerId);
  const {run, third} = await dial(wasm, near, key.peerId, message => responder.step(message)[0]);
  const last = responder.step(third[0]);
  assert.equal(last.length, 0);
  assert.equal(responder.peerId, near.peerId);
  assert.equal(run.peerId, key.peerId);
  const [dialing, answering] = [run.takeSession(), responder.takeSession()];
  assert.deepEqual(answering.open(dialing.seal(Uint8Array.of(1, 2, 3))), Uint8Array.of(1, 2, 3));
});

test('a responder that is not the pinned agent is refused', async t => {
  if (missing()) return unavailable(t, missing());
  const wasm = await binding();
  const [near, far, other] = [await generateIdentity(), await generateIdentity(), await generateIdentity()];
  const responder = await createResponder(far, {allowClient: async () => true});
  const run = wasm.NoiseRun.prove(wasm.NoiseKey.fromPublicKey(publicKeyOf(near)), other.peerId);
  const second = await responder.challenge(run.step(undefined)[0]);
  assert.throws(() => {
    run.step(second);
    run.provideDh(new Uint8Array(32).fill(7));
  }, /./);
  assert.equal(run.peerId, undefined);
  assert.equal(run.takeSession(), undefined);
});

test('a Diffie-Hellman result of zeros or of the wrong length ends the run', async t => {
  if (missing()) return unavailable(t, missing());
  const wasm = await binding();
  for (const result of [new Uint8Array(32), new Uint8Array(31)]) {
    const [near, far] = [await generateIdentity(), await generateIdentity()];
    const responder = await createResponder(far, {allowClient: async () => true});
    const run = wasm.NoiseRun.prove(wasm.NoiseKey.fromPublicKey(publicKeyOf(near)), far.peerId);
    run.step(await responder.challenge(run.step(undefined)[0]));
    assert.equal(run.pendingDh.length, 32);
    assert.throws(() => run.provideDh(result), /./);
    assert.equal(run.takeSession(), undefined);
  }
});

test('a key is 32 bytes in its one encoding, and an id has to parse', async t => {
  if (missing()) return unavailable(t, missing());
  const wasm = await binding();
  const near = await generateIdentity();
  assert.throws(() => wasm.NoiseKey.fromPublicKey(new Uint8Array(31)), /32 bytes/);
  assert.throws(() => wasm.NoiseKey.fromPublicKey(new Uint8Array(32).fill(0xff)), /./);
  const key = wasm.NoiseKey.fromPublicKey(publicKeyOf(near));
  assert.equal(key.peerId, near.peerId);
  assert.throws(() => wasm.NoiseRun.prove(key, 'not an id'), /./);
});

test('steps out of order are refused with the words a page reports', async t => {
  if (missing()) return unavailable(t, missing());
  const wasm = await binding();
  const near = await generateIdentity();
  const run = wasm.NoiseRun.prove(wasm.NoiseKey.fromPublicKey(publicKeyOf(near)), (await generateIdentity()).peerId);
  assert.throws(() => run.provideDh(new Uint8Array(32)), /Unexpected message after the run/);
  run.step(undefined);
  assert.throws(() => run.step(undefined), /Unexpected step without a message/);
});
