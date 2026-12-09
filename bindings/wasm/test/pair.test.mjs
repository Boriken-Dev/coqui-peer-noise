// PIN pairing, step by step, against the JavaScript module's responder and its desk: a right PIN, a wrong
// one, and the ordinary method afterwards under the key that was paired.
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createInitiator, createPairingDesk, createPairingResponder, createResponder, generateIdentity,
} from '../../js/coqui-peer-noise/src/index.mjs';
import {binding, dh, missing, pipe, publicKeyOf, unavailable} from './support.mjs';

/** The page's side of a pairing and the desk's, joined over a pipe; resolves with each side's result. */
async function pairing(wasm, identity, responderIdentity, desk, typed) {
  const responder = await createPairingResponder(responderIdentity);
  const [page, far] = pipe();
  const run = wasm.NoiseRun.pair(wasm.NoiseKey.fromPublicKey(publicKeyOf(identity)), typed);
  const [hello] = run.step(undefined);
  run.step(await responder.challenge(hello));
  const [third, ...records] = run.provideDh(await dh(identity, run.pendingDh));
  const {pairing: atDesk} = await responder.accept(third);
  const accepted = [];
  const serving = atDesk.respond(desk, far, {accept: async id => { accepted.push(id); }}).then(
    result => ({result}), error => ({error}));
  for (const record of records) await page.send(record);
  while (run.peerId === undefined && run.failure === undefined) {
    const sent = run.step(await page.recv());
    for (const record of sent) await page.send(record);
  }
  return {run, accepted, served: await serving};
}

test('a PIN pairing learns the agent\'s key, and the agent keeps the page\'s', async t => {
  if (missing()) return unavailable(t, missing());
  const wasm = await binding();
  const [near, far] = [await generateIdentity(), await generateIdentity()];
  const desk = createPairingDesk();
  const {pin} = desk.showPin();
  const {run, accepted, served} = await pairing(wasm, near, far, desk, pin);
  assert.equal(served.error, undefined);
  assert.equal(run.failure, undefined);
  assert.equal(run.peerId, far.peerId);
  assert.deepEqual(accepted, [near.peerId]);
  assert.equal(run.takeSession(), undefined, 'a pairing has no session');
  // Then the ordinary method, under the key that was paired.
  const responder = await createResponder(far, {allowClient: async id => accepted.includes(id)});
  const proof = wasm.NoiseRun.prove(wasm.NoiseKey.fromPublicKey(publicKeyOf(near)), run.peerId);
  const second = await responder.challenge(proof.step(undefined)[0]);
  proof.step(second);
  const [third] = proof.provideDh(await dh(near, proof.pendingDh));
  assert.equal((await responder.accept(third)).peerId, near.peerId);
  assert.ok(proof.takeSession());
});

test('a wrong PIN is a refusal in the words a page reports, and nothing is accepted', async t => {
  if (missing()) return unavailable(t, missing());
  const wasm = await binding();
  const [near, far] = [await generateIdentity(), await generateIdentity()];
  const desk = createPairingDesk();
  const {pin} = desk.showPin();
  const wrong = pin === '000000' ? '000001' : '000000';
  const {run, accepted, served} = await pairing(wasm, near, far, desk, wrong);
  assert.equal(run.failure, 'The pairing was refused: wrong-code');
  assert.equal(run.peerId, undefined);
  assert.deepEqual(accepted, []);
  assert.equal(served.error?.refusal, 'wrong-code');
});

test('a PIN that is not digits is refused before anything is sent', async t => {
  if (missing()) return unavailable(t, missing());
  const wasm = await binding();
  const near = await generateIdentity();
  assert.throws(() => wasm.NoiseRun.pair(wasm.NoiseKey.fromPublicKey(publicKeyOf(near)), 'abc'), /./);
});
