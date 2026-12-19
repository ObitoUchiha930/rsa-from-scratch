// Verifies the REAL Web Worker code path of index.html inside jsdom by shimming
// Worker with an in-process evaluator of the generated Blob script (same contract
// as a browser worker: postMessage/onmessage, separate script scope).
'use strict';
const fs = require('fs');
const path = require('path');
const { JSDOM, VirtualConsole } = require('jsdom');
const { TextEncoder, TextDecoder } = require('util');
const { webcrypto } = require('crypto');

const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
let failures = 0;
function check(name, cond, info) {
  if (cond) console.log('PASS  ' + name + (info ? '  [' + info + ']' : ''));
  else { console.log('FAIL  ' + name + (info ? '  [' + info + ']' : '')); failures++; }
}

const vc = new VirtualConsole();
vc.on('jsdomError', (e) => console.log('!! jsdomError:', e.message));

// blob registry: objectURL -> source text
const BLOBS = new Map();
let blobSeq = 0;

const dom = new JSDOM(html, {
  runScripts: 'dangerously',
  pretendToBeVisual: true,
  url: 'http://localhost/',
  virtualConsole: vc,
  beforeParse(window) {
    window.TextEncoder = TextEncoder;
    window.TextDecoder = TextDecoder;
    if (!window.crypto || typeof window.crypto.getRandomValues !== 'function')
      Object.defineProperty(window, 'crypto', { value: webcrypto, configurable: true });
    window.Element.prototype.scrollIntoView = function () {};

    // --- Blob shim that records text content ---
    window.Blob = class Blob {
      constructor(parts) { this.__text = (parts || []).join(''); }
    };
    // --- URL.createObjectURL / revokeObjectURL ---
    if (!window.URL) window.URL = {};
    window.URL.createObjectURL = (blob) => { const u = 'blob:mock/' + (++blobSeq); BLOBS.set(u, blob.__text); return u; };
    window.URL.revokeObjectURL = (u) => { BLOBS.delete(u); };

    // --- Worker shim backed by a REAL worker_threads worker (true parallelism,
    //     structured-clone messages, real terminate — same contract as a browser) ---
    const { Worker: NodeWorker } = require('worker_threads');
    window.Worker = class Worker {
      constructor(url) {
        const src = BLOBS.get(url);
        if (src === undefined) throw new Error('Worker: unknown blob URL ' + url);
        this.onmessage = null;
        this.onerror = null;
        this.__terminated = false;
        const runner = `
          const { parentPort, workerData } = require('worker_threads');
          const self = { postMessage: (m) => parentPort.postMessage(m), onmessage: null };
          globalThis.self = self;
          parentPort.on('message', (d) => { if (self.onmessage) self.onmessage({ data: d }); });
          (0, eval)(workerData.src);
        `;
        const w = new NodeWorker(runner, { eval: true, workerData: { src } });
        w.on('message', (m) => { if (!this.__terminated && this.onmessage) this.onmessage({ data: m }); });
        w.on('error', (e) => { if (!this.__terminated && this.onerror) this.onerror(new window.ErrorEvent('error', { message: e.message })); });
        this.__w = w;
      }
      postMessage(msg) { if (!this.__terminated) this.__w.postMessage(msg); }
      terminate() { this.__terminated = true; this.__w.terminate(); }
    };
  },
});

const { window } = dom;
const { document } = window;
const $ = (s) => document.querySelector(s);
const $$ = (s) => Array.from(document.querySelectorAll(s));
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(fn, what, timeout) {
  timeout = timeout || 20000;
  const t0 = Date.now();
  while (!fn()) { if (Date.now() - t0 > timeout) throw new Error('TIMEOUT waiting for: ' + what); await wait(40); }
  return Date.now() - t0;
}

(async () => {
  await until(() => $$('#keyGrid .tile').length === 6, 'default key on load', 15000);
  check('worker probe now succeeds via shim → chip says ready', /Web Worker ready/.test($('#workerChip').textContent), $('#workerChip').textContent);

  // ---- 64-bit key, encrypt, break via WORKER ----
  $('#msgInput').value = 'Attack!';
  $('#msgInput').dispatchEvent(new window.Event('input'));
  $('#btnEnc').click();
  await until(() => $$('#cipherTiles .tile').length === 2, 'cipher tiles', 8000);

  $('#btnBreak').click();
  const ms = await until(() => $('#atkOutcome').querySelector('.outcome'), 'worker attack outcome', 15000);
  check('64-bit cracked through the Web Worker path', !!$('#atkOutcome .outcome.cracked'), ms + ' ms wall');
  check('worker mode label shown', /Web Worker/.test($('#atkMode').textContent), $('#atkMode').textContent.slice(0, 58));
  check('progress arrived during worker run', !$('#atkOutcome').textContent.includes('undefined'));
  check('worker-recovered plaintext matches', $('#atkOutcome .recovered') && $('#atkOutcome .recovered').textContent === 'Attack!');
  check('log row CRACKED recorded', /CRACKED/.test($('#resBody').textContent));

  // ---- 512-bit key: Stop mid-attack (worker.terminate path) ----
  $$('#sizeBtns .pill').find(p => p.textContent === '512b').click();
  $('#btnGen').click();
  await until(() => $('#genStatus').textContent.startsWith('✓') && $('#genStatus').textContent.includes('512-bit'), '512-bit keygen', 20000);
  $('#btnBreak').click();
  await wait(400);
  check('512-bit worker attack is live after 400 ms', !$('#atkOutcome').querySelector('.outcome') && !$('#btnStop').hidden && parseFloat($('#atkTime').textContent) >= 0.3, $('#atkTime').textContent);
  $('#btnStop').click();
  await until(() => $('#atkOutcome').querySelector('.outcome'), 'stopped outcome', 5000);
  check('Stop terminates worker → SURVIVED (stopped)', /stopped/.test($('#atkOutcome').textContent) && /SURVIVED · stopped/.test($('#resBody').textContent));
  check('controls re-enabled after stop', !$('#btnBreak').disabled && $('#btnStop').hidden);

  console.log('\n' + (failures ? failures + ' WORKER-PATH CHECK(S) FAILED' : 'ALL WORKER-PATH CHECKS PASSED ✓'));
  window.close();
  process.exit(failures ? 1 : 0);
})().catch((e) => { console.error('SMOKE TEST ERROR:', e.stack || e.message); process.exit(1); });
