# `coqui-peer-noise-wasm` — API header

Header-file-style reference for the WebAssembly binding of `coqui-peer-noise`: what a page calls after
`wasm-bindgen` has written its loader, so it can be used without reading the source. It is a `cdylib` (and an `rlib`, so a crate that builds it with a feature can carry it with `pub use`) for
`wasm32-unknown-unknown` with no Rust API, `publish = false`, and unreleased with the crate it wraps: name it by
git revision, the same one as `coqui-peer-noise`'s (a package inside that repository, `bindings/wasm`). The wire is
`PROTOCOL.md` of <https://github.com/Boriken-Dev/coqui-peer-noise>. The JavaScript module in `bindings/js` is the
dependency-free way to the same method; this binding is the Rust crate itself in a page, with the PIN pairing the
crate runs, driven one message at a time.

Build: `cargo build --release --locked --target wasm32-unknown-unknown`, then `wasm-bindgen --target web --no-typescript
--out-dir DIR target/wasm32-unknown-unknown/release/coqui_peer_noise_wasm.wasm`, with the `wasm-bindgen` command line at
exactly the version `Cargo.toml` pins (`=0.2.130`; a different one refuses the file). Load it with `init()` (or
`initSync({module})`) from `coqui_peer_noise_wasm.js`. Size: set `opt-level = "z"`, `lto`, `codegen-units = 1`,
`panic = "abort"` in the profile that builds it; a dependency's own `[profile.release]` is not read. One Cargo feature,
off by default: `test-peer`, a responder for tests, never in a page's build. MSRV Rust 1.89. The random generator is the
page's `crypto.getRandomValues` (`getrandom`'s `js` and `wasm_js` backends).

No `unsafe` code. Nothing here reads a clock, a file or the network, and no key bytes cross to the page: a failed step is an
`Error` whose message holds no key, PIN or handshake bytes. **A step that fails ends its run**: build another.

## The key (`NoiseKey`)

```ts
class NoiseKey {
  static fromPublicKey(publicKey: Uint8Array): NoiseKey;  // RFC 7748's 32 bytes, the one canonical encoding; else Error
  readonly peerId: string;                                // 'sha256:<hex>': the id the full key has
  free(): void;
}
```

The private half is the page's, a non-extractable WebCrypto X25519 key (`crypto.subtle.deriveBits`): the binding only
knows the public half and pauses at the one Diffie-Hellman that uses the private one. The key can dial, and cannot
respond.

## A proof or a pairing (`NoiseRun`)

```ts
class NoiseRun {
  static prove(key: NoiseKey, expectedPeerId: string): NoiseRun;   // dials the agent with that id, and no other
  static pair(key: NoiseKey, pin: string): NoiseRun;               // pairs by the typed PIN with whoever answers; Error for text that is not a PIN
  step(received?: Uint8Array): Uint8Array[];                       // the messages to send now, in order
  readonly pendingDh: Uint8Array | undefined;                      // while paused: the 32-byte point to compute X25519 with
  provideDh(shared: Uint8Array): Uint8Array[];                     // goes on with that result; zeros or another length: Error, run ended
  readonly peerId: string | undefined;                             // the id proved (a proof) or learned (a pairing), once
  readonly peerKey: Uint8Array | undefined;                        // a proof's peer key as its 44-byte SubjectPublicKeyInfo, whose hash is peerId
  readonly failure: string | undefined;                            // why a pairing ended in a refusal
  takeSession(): NoiseSession | undefined;                         // a proof's session, once; none for a pairing
  free(): void;
}
```

The order, for both: `step()` gives the first message; `step(second)` takes the responder's second message and gives
nothing; `pendingDh` then holds the point, and `provideDh(result)` gives the third message. **A proof is done there**:
`peerId`, `peerKey` and `takeSession()` hold the result, and the initiator knows nothing yet of whether the responder
accepted it. **A pairing continues**: `provideDh` also gives the first records of the exchange after the third message,
each later `step(record)` takes the responder's next record and gives the ones to send, and the run is over when `peerId`
is set (the last array holds the closing record to send last) or `failure` is set. On a refusal the array of that step
holds the record that tells the responder, so send it before reporting `failure`. A `NoiseRun` out of order is `Error`:
`Unexpected message after the run`, `Unexpected step without a message`, `Unexpected step before the static key's result`,
`Unexpected message after the proof`, `Unexpected message after the pairing`.

`failure` and a failed pairing step read `The pairing was refused: REASON`, REASON being `wrong-code`, `expired`,
`exhausted`, `throttled`, `denied`, `disabled` or `refused`. **At the joiner a `wrong-code` spends the PIN**: get a new one. Pairing
admits any key that proves itself and learns the responder's by the PIN, so the page keeps `peerId` and then dials with
`prove`.

## The session (`NoiseSession`)

```ts
class NoiseSession {
  seal(message: Uint8Array): Uint8Array;                  // one message as one record, any length; send whole, in call order
  open(record: Uint8Array): Uint8Array | undefined;       // the message, or undefined for the peer's close; a bad record ends the session
  close(): Uint8Array;                                    // the record that ends this direction, to send last
  free(): void;
}
```

Each record is a binary frame, in order, as `coqui-peer-noise`'s `Session` says. There is no `verifyEnd`: the page
notes whether the peer's close arrived (`open` returned `undefined`) when its transport ends.

## With the `test-peer` feature

```ts
class TestKey { static generate(): TestKey; readonly peerId: string; }       // a key with its private half
class NoiseResponder {
  static new(key: TestKey, allowedPeerId: string): NoiseResponder;           // the Noise method's responder admitting that id alone
  step(received: Uint8Array): Uint8Array[];                                 // takes the dialer's message, gives what to send back
  readonly peerId: string | undefined;                                      // the dialer's, once proved
  takeSession(): NoiseSession | undefined;
}
```

## Gotchas

- A non-extractable key cannot be copied out by a script, but any script in the origin can use it: `PROTOCOL.md`, "Where this
  method cannot protect".
- The proof pauses after the second message: calling `provideDh` with the DH of another point, or of another key, ends the
  run at the responder's proof, not here.
- `pendingDh` is `undefined` outside the pause, and a second `provideDh` is `Error`.
- A `NoiseSession`'s records are in order: a lost or reordered one is a bad record and ends the session.
