// Builds the binding once and loads it in Node, where WebCrypto stands for the page's. A missing cargo,
// wasm32 target or wasm-bindgen command line is a skip that says so, or with COQUI_PEER_NOISE_REQUIRE_PEERS
// set, as in CI, a failure.
import {spawnSync} from 'node:child_process';
import {existsSync, mkdtempSync, readFileSync, rmSync} from 'node:fs';
import {webcrypto} from 'node:crypto';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';

const crate = fileURLToPath(new URL('../', import.meta.url));
const NAME = 'coqui_peer_noise_wasm';

export function unavailable(t, what) {
  if (process.env.COQUI_PEER_NOISE_REQUIRE_PEERS) throw new Error(`${what} is required`);
  t.skip(`SKIPPED: ${what} is absent`);
}

const run = (command, args) => spawnSync(command, args, {stdio: 'inherit', shell: false});
const has = (command, args) => spawnSync(command, args, {stdio: 'ignore'}).status === 0;

/** The wasm32 standard library is rustup's; a test never adds it. */
function haveTarget() {
  const sysroot = spawnSync('rustc', ['--print', 'sysroot'], {encoding: 'utf8'});
  if (sysroot.status !== 0) return false;
  return existsSync(join(sysroot.stdout.trim(), 'lib', 'rustlib', 'wasm32-unknown-unknown'));
}

/** What is missing to build the binding, or null. */
export function missing() {
  if (!has('cargo', ['--version'])) return 'cargo';
  if (!haveTarget()) return 'the wasm32-unknown-unknown target';
  if (!has('wasm-bindgen', ['--version'])) return 'the wasm-bindgen command line';
  return null;
}

let loaded;

/** The binding with its test responder, built and initialised once. */
export async function binding() {
  loaded ??= (async () => {
    const built = run('cargo', ['build', '--quiet', '--release', '--target', 'wasm32-unknown-unknown', '--features', 'test-peer',
      '--manifest-path', join(crate, 'Cargo.toml')]);
    if (built.status !== 0) throw new Error('the binding does not build');
    const out = mkdtempSync(join(tmpdir(), 'coqui-noise-wasm-'));
    process.once('exit', () => rmSync(out, {recursive: true, force: true}));
    const target = process.env.CARGO_TARGET_DIR ?? join(crate, 'target');
    const linked = run('wasm-bindgen', ['--target', 'web', '--no-typescript', '--out-dir', out,
      join(target, 'wasm32-unknown-unknown', 'release', `${NAME}.wasm`)]);
    if (linked.status !== 0) throw new Error('wasm-bindgen does not link the binding');
    const module = await import(pathToFileURL(join(out, `${NAME}.js`)).href);
    module.initSync({module: readFileSync(join(out, `${NAME}_bg.wasm`))});
    return module;
  })();
  return loaded;
}

/** X25519 of a non-extractable private key with a point: what a page does between two wasm calls. */
export async function dh(identity, point) {
  const peer = await webcrypto.subtle.importKey('raw', point, 'X25519', true, []);
  return new Uint8Array(await webcrypto.subtle.deriveBits({name: 'X25519', public: peer}, identity.privateKey, 256));
}

/** An identity of the JavaScript module as the binding's key: its public half is the SPKI's last 32 bytes. */
export function publicKeyOf(identity) {
  return Uint8Array.from(Buffer.from(identity.publicKey, 'base64url').subarray(-32));
}

/** A transport of the module's pairing: what one side sends the other receives, in order. */
export function pipe() {
  const queues = [[], []];
  const waiting = [null, null];
  const end = side => ({
    async send(bytes) {
      const peer = 1 - side;
      queues[peer].push(Uint8Array.from(bytes));
      waiting[peer]?.();
    },
    async recv() {
      while (queues[side].length === 0) await new Promise(resolve => { waiting[side] = resolve; });
      return queues[side].shift();
    },
  });
  return [end(0), end(1)];
}
