// sharkpipe.mjs — ES module glue for the sharkpipe wasm build (M36).
// Works in browsers and Node 18+ (no window/document access at module scope;
// uses only globalThis: fetch, Response, TextEncoder/TextDecoder, WebAssembly).

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8');

/**
 * Load the sharkpipe wasm module.
 *
 * @param {string | URL | Response | ArrayBuffer | Uint8Array} source
 *   A URL string/URL object to fetch, a fetch Response, or raw wasm bytes.
 * @returns {Promise<{
 *   eval: (inputBytes: (Uint8Array | ArrayBuffer | ArrayBufferView | null | undefined), script: string) => {ok: boolean, text: string, data: any, error: (string | null)},
 *   version: string,
 * }>}
 * @throws {Error} when instantiation fails or an export is missing.
 */
export async function loadSharkpipe(source) {
  let bytes;
  if (typeof source === 'string' || (typeof URL !== 'undefined' && source instanceof URL)) {
    const res = await fetch(source);
    if (!res.ok) {
      throw new Error(`loadSharkpipe: failed to fetch ${source} (HTTP ${res.status})`);
    }
    bytes = await res.arrayBuffer();
  } else if (typeof Response !== 'undefined' && source instanceof Response) {
    if (!source.ok) {
      throw new Error(`loadSharkpipe: response not ok (HTTP ${source.status})`);
    }
    bytes = await source.arrayBuffer();
  } else if (source instanceof ArrayBuffer) {
    bytes = source;
  } else if (ArrayBuffer.isView(source)) {
    bytes = source;
  } else {
    throw new Error('loadSharkpipe: unsupported source (expected URL string, Response, ArrayBuffer or Uint8Array)');
  }

  let instance;
  try {
    ({ instance } = await WebAssembly.instantiate(bytes, {}));
  } catch (err) {
    throw new Error(`loadSharkpipe: wasm instantiation failed: ${err && err.message ? err.message : err}`);
  }

  const exports = instance.exports;
  for (const name of ['memory', 'sharkpipe_alloc', 'sharkpipe_free', 'sharkpipe_eval', 'sharkpipe_version']) {
    if (!(name in exports)) {
      throw new Error(`loadSharkpipe: wasm module is missing required export "${name}"`);
    }
  }

  const wasm = exports;
  // wasm32 i32 results come back as signed JS numbers; pointers are unsigned.
  const u32 = (p) => p >>> 0;
  const view = () => new Uint8Array(wasm.memory.buffer);

  /** Read a length that was written to a wasm-side `usize` (4 bytes, little-endian). */
  const readLen = (ptr) => new DataView(wasm.memory.buffer).getUint32(u32(ptr), true);

  // --- version -------------------------------------------------------------
  const version = (() => {
    const lenPtr = u32(wasm.sharkpipe_alloc(4));
    if (!lenPtr) throw new Error('loadSharkpipe: sharkpipe_alloc failed');
    try {
      const strPtr = u32(wasm.sharkpipe_version(lenPtr));
      if (!strPtr) throw new Error('loadSharkpipe: sharkpipe_version failed');
      const len = readLen(lenPtr);
      try {
        return decoder.decode(new Uint8Array(wasm.memory.buffer, strPtr, len).slice());
      } finally {
        wasm.sharkpipe_free(strPtr, len);
      }
    } finally {
      wasm.sharkpipe_free(lenPtr, 4);
    }
  })();

  /**
   * Evaluate a Pipe-DSL script against capture bytes. Deterministic and
   * synchronous after load.
   *
   * @param {Uint8Array | ArrayBuffer | null | undefined} inputBytes
   *   Capture bytes (pcap/pcapng). null/undefined/empty starts with no capture.
   * @param {string} script
   *   Pipe-DSL script; empty/whitespace-only defaults to `summary()`.
   * @returns {{ok: boolean, text: string, data: any, error: (string | null)}}
   *   The parsed JSON envelope. Never throws for script/parse errors — those
   *   come back as `{ok: false, error: "..."}`.
   */
  function evalScript(inputBytes, script) {
    let input = null;
    if (inputBytes != null) {
      if (inputBytes instanceof Uint8Array) {
        input = inputBytes;
      } else if (inputBytes instanceof ArrayBuffer) {
        input = new Uint8Array(inputBytes);
      } else if (ArrayBuffer.isView(inputBytes)) {
        input = new Uint8Array(inputBytes.buffer, inputBytes.byteOffset, inputBytes.byteLength);
      } else {
        throw new TypeError('sharkpipe.eval: inputBytes must be a Uint8Array, ArrayBuffer, or null');
      }
    }
    if (script != null && typeof script !== 'string') {
      throw new TypeError('sharkpipe.eval: script must be a string');
    }
    const scriptStr = script == null ? '' : script;
    const inputLen = input ? input.length : 0;
    const scriptBytes = encoder.encode(scriptStr);
    const scriptLen = scriptBytes.length;

    // Allocate all wasm blocks first; then re-acquire memory views (alloc may
    // grow memory and invalidate any earlier view).
    const lenPtr = u32(wasm.sharkpipe_alloc(4));
    if (!lenPtr) throw new Error('sharkpipe.eval: sharkpipe_alloc failed');
    const inPtr = inputLen > 0 ? u32(wasm.sharkpipe_alloc(inputLen)) : 0;
    const scriptPtr = scriptLen > 0 ? u32(wasm.sharkpipe_alloc(scriptLen)) : 0;
    let outPtr = 0;
    let outLen = 0;
    try {
      if (inputLen > 0 && !inPtr) throw new Error('sharkpipe.eval: sharkpipe_alloc failed');
      if (scriptLen > 0 && !scriptPtr) throw new Error('sharkpipe.eval: sharkpipe_alloc failed');
      if (inputLen > 0) view().set(input, inPtr);
      if (scriptLen > 0) view().set(scriptBytes, scriptPtr);

      outPtr = u32(wasm.sharkpipe_eval(inPtr, inputLen, scriptPtr, scriptLen, lenPtr));
      outLen = readLen(lenPtr);
      if (!outPtr || outLen === 0) {
        throw new Error('sharkpipe.eval: sharkpipe_eval returned no result');
      }
      // Copy out of wasm memory, then free the wasm-side envelope.
      const copy = new Uint8Array(wasm.memory.buffer, outPtr, outLen).slice();
      wasm.sharkpipe_free(outPtr, outLen);
      outPtr = 0;
      return JSON.parse(decoder.decode(copy));
    } finally {
      if (outPtr) wasm.sharkpipe_free(outPtr, outLen);
      if (scriptPtr) wasm.sharkpipe_free(scriptPtr, scriptLen);
      if (inPtr) wasm.sharkpipe_free(inPtr, inputLen);
      wasm.sharkpipe_free(lenPtr, 4);
    }
  }

  return { eval: evalScript, version };
}
