// smoke.mjs — Node smoke test for the sharkpipe wasm build (M36).
//
// Usage: node smoke.mjs <wasm-path> <capture-path>
//
// Loads the wasm through the real JS glue, runs `summary()` against the
// capture, checks the output (101 frames for the repo demo.pcapng), exercises
// an error-path script, and prints the text's token estimate (chars/4).
// Exits 0 on success, 1 on any failed assertion.

import { readFile } from 'node:fs/promises';
import { basename } from 'node:path';
import { loadSharkpipe } from './sharkpipe.mjs';

function fail(message) {
  console.error(`SMOKE FAIL: ${message}`);
  process.exit(1);
}

const [, , wasmPath, capturePath] = process.argv;
if (!wasmPath || !capturePath) {
  console.error('usage: node smoke.mjs <wasm-path> <capture-path>');
  process.exit(1);
}

let sharkpipe;
try {
  const wasmBytes = await readFile(wasmPath);
  sharkpipe = await loadSharkpipe(new Uint8Array(wasmBytes));
} catch (err) {
  fail(`load failed: ${err && err.message ? err.message : err}`);
}

console.log(`sharkpipe-wasm version: ${sharkpipe.version}`);

const captureBytes = await readFile(capturePath);
const captureName = basename(capturePath);

// 1) Happy path: summary() on the capture.
const res = sharkpipe.eval(captureBytes, 'summary()');
if (!res || typeof res !== 'object') fail('eval did not return an object');
if (res.ok !== true) fail(`summary() returned ok:${res.ok} error:${res.error}`);
if (typeof res.text !== 'string' || res.text.length === 0) fail('summary() returned empty text');
if (captureName === 'demo.pcapng' && !res.text.includes('101 frames')) {
  fail(`summary() text does not contain "101 frames": ${res.text}`);
}

const tokenEstimate = Math.ceil(res.text.length / 4);
console.log('--- summary() text ---');
console.log(res.text);
console.log('----------------------');
console.log(`text chars: ${res.text.length}, token estimate (chars/4): ${tokenEstimate}`);

// 2) Empty script defaults to summary().
const resDefault = sharkpipe.eval(captureBytes, '   ');
if (resDefault.ok !== true || !resDefault.text.includes('frames')) {
  fail(`empty script did not default to summary(): ok=${resDefault.ok} error=${resDefault.error}`);
}

// 3) Error path: an invalid filter returns ok:false with a non-empty error and
//    does not crash the module.
const bad = sharkpipe.eval(captureBytes, 'filter("bogus field ==")');
if (bad.ok !== false) fail(`error-path script returned ok:${bad.ok}, expected false`);
if (typeof bad.error !== 'string' || bad.error.length === 0) fail('error-path script returned empty error');
if (bad.text !== '') fail('error-path script returned non-empty text');

// 3b) Regex filters keep working in the slimmed wasm regex build.
const rx = sharkpipe.eval(captureBytes, 'filter("dns.qry.name ~ \\"example\\"")');
if (rx.ok !== true) fail(`regex filter failed: ok=${rx.ok} error=${rx.error}`);
if (!rx.text.startsWith('filter matched ')) fail(`unexpected regex filter output: ${rx.text}`);

// 3c) wasm-only limitations report clear errors: open(path), resolve=true,
//     and schema file paths are unavailable without a filesystem.
const openErr = sharkpipe.eval(captureBytes, 'open("cap.pcapng")');
if (openErr.ok !== false || !openErr.error.includes('not available on wasm')) {
  fail(`open(path) on wasm did not report a clear error: ${JSON.stringify(openErr)}`);
}
const resolveErr = sharkpipe.eval(captureBytes, 'open("cap.pcapng", resolve=true)');
if (resolveErr.ok !== false || !resolveErr.error.includes('resolve=true')) {
  fail(`resolve=true on wasm did not report a clear error: ${JSON.stringify(resolveErr)}`);
}
const schemaErr = sharkpipe.eval(captureBytes, 'define(schema="no-such-schema.json")');
if (schemaErr.ok !== false || !schemaErr.error.includes('not available on wasm')) {
  fail(`schema file path on wasm did not report a clear error: ${JSON.stringify(schemaErr)}`);
}

// 4) Garbage capture bytes → clean error envelope, no crash, and the module
//    still works afterwards.
const garbage = new Uint8Array([1, 2, 3, 4, 5]);
const badCap = sharkpipe.eval(garbage, 'summary()');
if (badCap.ok !== false || typeof badCap.error !== 'string' || badCap.error.length === 0) {
  fail(`garbage capture did not return an error envelope: ${JSON.stringify(badCap)}`);
}
const after = sharkpipe.eval(captureBytes, 'summary()');
if (after.ok !== true) fail('module unusable after error paths');

// 5) No capture + empty script → ok:false, no panic.
const noCap = sharkpipe.eval(null, '');
if (noCap.ok !== false || typeof noCap.error !== 'string' || noCap.error.length === 0) {
  fail(`no-capture eval did not return an error envelope: ${JSON.stringify(noCap)}`);
}

console.log(`SMOKE OK: ${captureName} -> ${res.text.split('\n')[0]}`);
process.exit(0);
