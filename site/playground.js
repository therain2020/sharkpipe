// sharkpipe playground — runs the sharkpipe engine fully client-side via WebAssembly.
// The glue module and the .wasm binary are served from this same origin (see
// .github/workflows/pages.yml); nothing is ever uploaded.

import { loadSharkpipe } from './sharkpipe.mjs';

const WASM_URL = new URL('./sharkpipe_wasm.wasm', import.meta.url).href;
const DEMO_URL = new URL('./demo.pcapng', import.meta.url).href;
const DEMO_NAME = 'demo.pcapng';

const $ = (id) => document.getElementById(id);

const els = {
  dropzone: $('dropzone'),
  fileInput: $('file-input'),
  demoBtn: $('demo-btn'),
  script: $('script'),
  runBtn: $('run-btn'),
  runBtnLabel: $('run-btn-label'),
  copyBtn: $('copy-btn'),
  copyLabel: $('copy-label'),
  outputPanel: $('output-panel'),
  output: $('output'),
  error: $('error'),
  errorText: $('error-text'),
  stats: $('stats'),
  statName: $('stat-name'),
  statSize: $('stat-size'),
  statFrames: $('stat-frames'),
  statMs: $('stat-ms'),
  engineBadge: $('engine-badge'),
  presets: Array.from(document.querySelectorAll('[data-preset]')),
  hints: Array.from(document.querySelectorAll('[data-copy]')),
};

const state = {
  engine: null,
  enginePromise: null,
  demoBytes: null,
  input: null, // Uint8Array of the loaded capture
  captureName: '',
  captureSize: 0,
  frames: null,
  lastMs: null,
  lastText: '',
  running: false,
};

// ---------- small helpers ----------

const fmtInt = (n) => Number(n).toLocaleString('en-US');

function formatBytes(n) {
  if (!Number.isFinite(n) || n < 0) return '';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function errMessage(err) {
  if (err && typeof err.message === 'string' && err.message) return err.message;
  return String(err);
}

// ---------- status line ----------

function renderStatus() {
  if (!state.input) {
    els.statName.textContent = 'No capture loaded';
    els.statName.removeAttribute('title');
    els.statSize.hidden = true;
    els.statFrames.hidden = true;
    els.statMs.hidden = true;
    return;
  }
  els.statName.textContent = state.captureName;
  els.statName.title = state.captureName;
  els.statSize.textContent = formatBytes(state.captureSize);
  els.statSize.hidden = false;
  if (state.frames != null) {
    els.statFrames.textContent = `${fmtInt(state.frames)} frames`;
    els.statFrames.hidden = false;
  } else {
    els.statFrames.hidden = true;
  }
  if (state.lastMs != null) {
    els.statMs.textContent = `${fmtInt(state.lastMs)} ms`;
    els.statMs.hidden = false;
  } else {
    els.statMs.hidden = true;
  }
}

// ---------- engine (lazy-initialized on first use) ----------

function getEngine() {
  if (state.engine) return Promise.resolve(state.engine);
  if (!state.enginePromise) {
    state.enginePromise = loadSharkpipe(WASM_URL)
      .then((engine) => {
        state.engine = engine;
        showEngineVersion(engine);
        return engine;
      })
      .catch((err) => {
        state.enginePromise = null; // allow a retry on the next run
        throw new Error(`Could not load the WebAssembly engine: ${errMessage(err)}`);
      });
  }
  return state.enginePromise;
}

function showEngineVersion(engine) {
  let v = engine && engine.version;
  try {
    if (typeof v === 'function') v = v();
  } catch {
    v = null;
  }
  if (v === undefined || v === null) return;
  const s = String(v).trim();
  if (!s) return;
  els.engineBadge.textContent = `engine v${s.replace(/^v/i, '')} · wasm`;
  els.engineBadge.hidden = false;
}

// ---------- capture loading ----------

function loadCapture(name, bytes) {
  state.input = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  state.captureName = name;
  state.captureSize = state.input.byteLength;
  state.frames = null;
  state.lastMs = null;
  renderStatus();
}

async function loadDemoBytes() {
  if (state.demoBytes) return state.demoBytes;
  const res = await fetch(DEMO_URL);
  if (!res.ok) throw new Error(`Could not fetch ${DEMO_NAME} (HTTP ${res.status}).`);
  state.demoBytes = new Uint8Array(await res.arrayBuffer());
  return state.demoBytes;
}

async function handleFile(file) {
  if (!file || state.running) return;
  const name = file.name || 'capture.pcapng';
  let bytes;
  try {
    bytes = new Uint8Array(await file.arrayBuffer());
  } catch (err) {
    showError(`Could not read "${name}": ${errMessage(err)}`);
    return;
  }
  if (bytes.byteLength === 0) {
    showError(`"${name}" is empty.`);
    return;
  }
  loadCapture(name, bytes);
  performRun();
}

// ---------- output rendering ----------

function setStatsText(text) {
  els.stats.hidden = false;
  els.stats.textContent = text;
}

function renderOutput(text, ms) {
  state.lastText = text;
  els.error.hidden = true;
  els.output.hidden = false;
  els.output.classList.remove('is-placeholder');
  els.output.textContent = text;
  els.copyBtn.disabled = text.length === 0;
  setStatsText(
    `≈ ${fmtInt(Math.ceil(text.length / 4))} tokens (chars/4) · ${fmtInt(text.length)} chars · ${fmtInt(ms)} ms`,
  );
}

function showError(message) {
  state.lastText = '';
  els.copyBtn.disabled = true;
  els.output.hidden = true;
  els.output.classList.remove('is-placeholder');
  els.errorText.textContent = String(message);
  els.error.hidden = false;
  els.stats.hidden = true;
}

function extractFrames(env, text) {
  const d = env && env.data;
  if (d && typeof d === 'object' && !Array.isArray(d)) {
    if (typeof d.frames === 'number') return d.frames;
    if (Array.isArray(d.outputs)) {
      for (const out of d.outputs) {
        if (out && out.data && typeof out.data.frames === 'number') return out.data.frames;
      }
    }
  }
  if (typeof text === 'string') {
    const m =
      text.match(/^summary: (\d+) frames/m) ||
      text.match(/^opened .*?: (\d+) frames/m) ||
      text.match(/\bof (\d+) frames\b/);
    if (m) return parseInt(m[1], 10);
  }
  return null;
}

// ---------- run flow ----------

function setBusy(busy) {
  els.outputPanel.classList.toggle('is-busy', busy);
  els.runBtn.disabled = busy;
  els.demoBtn.disabled = busy;
  els.runBtn.setAttribute('aria-busy', busy ? 'true' : 'false');
  els.runBtnLabel.textContent = busy ? 'Running…' : 'Run';
}

async function performRun(scriptOverride, { autoDemo = false } = {}) {
  if (state.running) return;

  if (!state.input && !autoDemo) {
    showError('No capture loaded. Drop a .pcap/.pcapng file above, or click "Try demo.pcapng".');
    return;
  }

  state.running = true;
  setBusy(true);
  try {
    if (!state.input) {
      // A preset was clicked before any capture was loaded: use the demo capture.
      setStatsText('Loading demo capture…');
      const bytes = await loadDemoBytes();
      loadCapture(DEMO_NAME, bytes);
    }
    if (!state.engine) setStatsText('Loading WebAssembly engine…');
    const engine = await getEngine();

    setStatsText('Running…');
    const script = String(scriptOverride ?? els.script.value).trim();
    const t0 = performance.now();
    const env = await engine.eval(state.input, script);
    const ms = Math.max(0, Math.round(performance.now() - t0));

    state.lastMs = ms;
    if (!env || typeof env !== 'object') {
      throw new Error('The engine returned an unexpected response.');
    }
    if (!env.ok) {
      renderStatus();
      showError(env.error || 'The query failed without an error message.');
      return;
    }
    const text = typeof env.text === 'string' ? env.text : String(env.text ?? '');
    const frames = extractFrames(env, text);
    if (frames != null) state.frames = frames;
    renderStatus();
    renderOutput(text, ms);
  } catch (err) {
    showError(errMessage(err));
  } finally {
    state.running = false;
    setBusy(false);
  }
}

// ---------- preset chips ----------

function setActivePreset(name) {
  for (const btn of els.presets) {
    btn.setAttribute('aria-pressed', btn.dataset.preset === name ? 'true' : 'false');
  }
}

function presetForScript(script) {
  const s = script.trim();
  for (const btn of els.presets) {
    if ((btn.dataset.script || '').trim() === s) return btn.dataset.preset;
  }
  return null;
}

function onPresetClick(btn) {
  const script = btn.dataset.script || '';
  els.script.value = script;
  setActivePreset(btn.dataset.preset);
  // Runs immediately; if no capture is loaded yet, the demo capture is used.
  performRun(script, { autoDemo: true });
}

// ---------- clipboard ----------

function fallbackCopy(text) {
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'fixed';
  ta.style.top = '0';
  ta.style.left = '0';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  const ok = document.execCommand('copy');
  ta.remove();
  if (!ok) throw new Error('copy failed');
}

async function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      return;
    } catch {
      // fall through to the legacy path
    }
  }
  fallbackCopy(text);
}

let copyResetTimer = 0;
async function onCopyClick() {
  if (!state.lastText) return;
  try {
    await copyText(state.lastText);
    els.copyBtn.classList.add('is-copied');
    els.copyLabel.textContent = 'Copied';
    clearTimeout(copyResetTimer);
    copyResetTimer = setTimeout(() => {
      els.copyBtn.classList.remove('is-copied');
      els.copyLabel.textContent = 'Copy';
    }, 1500);
  } catch {
    els.copyLabel.textContent = 'Copy failed';
    clearTimeout(copyResetTimer);
    copyResetTimer = setTimeout(() => {
      els.copyLabel.textContent = 'Copy';
    }, 1500);
  }
}

let hintTimers = new WeakMap();
async function onHintClick(btn) {
  const text = btn.dataset.copy || '';
  if (!text) return;
  try {
    await copyText(text);
    btn.classList.add('is-copied');
    clearTimeout(hintTimers.get(btn));
    hintTimers.set(
      btn,
      setTimeout(() => btn.classList.remove('is-copied'), 1500),
    );
  } catch {
    // nothing to do; the command stays visible for manual selection
  }
}

// ---------- drag & drop (anywhere on the page) ----------

function hasFiles(e) {
  const dt = e.dataTransfer;
  if (!dt) return false;
  try {
    if (dt.types) {
      for (let i = 0; i < dt.types.length; i++) {
        if (dt.types[i] === 'Files') return true;
      }
    }
    if (dt.items) {
      for (let i = 0; i < dt.items.length; i++) {
        if (dt.items[i].kind === 'file') return true;
      }
    }
  } catch {
    return false;
  }
  return false;
}

let dragDepth = 0;

function onDragEnter(e) {
  if (!hasFiles(e)) return;
  e.preventDefault();
  dragDepth += 1;
  els.dropzone.classList.add('is-dragover');
}

function onDragOver(e) {
  if (!hasFiles(e)) return;
  e.preventDefault();
  if (e.dataTransfer) e.dataTransfer.dropEffect = 'copy';
}

function onDragLeave(e) {
  if (!hasFiles(e)) return;
  e.preventDefault();
  dragDepth = Math.max(0, dragDepth - 1);
  if (dragDepth === 0) els.dropzone.classList.remove('is-dragover');
}

function onDrop(e) {
  if (!hasFiles(e)) return;
  e.preventDefault();
  dragDepth = 0;
  els.dropzone.classList.remove('is-dragover');
  const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
  if (file) handleFile(file);
}

// ---------- wiring ----------

els.dropzone.addEventListener('click', () => els.fileInput.click());

els.fileInput.addEventListener('change', () => {
  const file = els.fileInput.files && els.fileInput.files[0];
  els.fileInput.value = '';
  if (file) handleFile(file);
});

els.demoBtn.addEventListener('click', () => {
  if (state.running) return;
  els.script.value = 'summary()';
  setActivePreset('summary');
  performRun('summary()', { autoDemo: true });
});

els.runBtn.addEventListener('click', () => performRun());

els.script.addEventListener('input', () => {
  setActivePreset(presetForScript(els.script.value));
});

els.script.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
    e.preventDefault();
    performRun();
  }
});

els.copyBtn.addEventListener('click', onCopyClick);

for (const btn of els.presets) {
  btn.addEventListener('click', () => onPresetClick(btn));
}

for (const btn of els.hints) {
  btn.addEventListener('click', () => onHintClick(btn));
}

window.addEventListener('dragenter', onDragEnter);
window.addEventListener('dragover', onDragOver);
window.addEventListener('dragleave', onDragLeave);
window.addEventListener('drop', onDrop);

renderStatus();
setActivePreset(presetForScript(els.script.value));
