// Node harness: extracts the CORE math from index.html (the exact same source the
// browser runs), then verifies self-tests, worker code path, and attack timings.
'use strict';
const fs = require('fs');
const path = require('path');
const { webcrypto } = require('crypto');
if (!globalThis.crypto) globalThis.crypto = webcrypto;

const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');

// ---- 1. syntax-check the entire inline <script> ----
const scriptMatch = html.match(/<script>([\s\S]*)<\/script>/);
if (!scriptMatch) { console.error('FATAL: no <script> block found'); process.exit(1); }
try {
  new Function(scriptMatch[1]); // compile only — catches syntax errors incl. worker-assembled fns
  console.log('✓ full inline <script> compiles');
} catch (e) {
  console.error('FATAL: script syntax error:', e.message);
  process.exit(1);
}

// ---- 2. extract and eval the CORE region ----
const coreMatch = html.match(/\/\/ @CORE-START([\s\S]*?)\/\/ @CORE-END/);
if (!coreMatch) { console.error('FATAL: core markers not found'); process.exit(1); }
const api = new Function(coreMatch[1] + `
;return { generateKeyPair, encryptBigInt, decryptBigInt, textToM, mToText, bytesToBigInt,
         bigIntToBytes, isProbablePrime, millerRabin, modPow, modInv, egcd, gcd, bitLen,
         maxMsgBytes, attackFactor, attackFactorMulti, pickK, buildWorkerSource, randBelow, randRange };`)();
console.log('✓ core extracted & evaluated');

let failures = 0;
function check(name, cond, info) {
  if (cond) console.log('PASS  ' + name + (info ? '  [' + info + ']' : ''));
  else { console.log('FAIL  ' + name + (info ? '  [' + info + ']' : '')); failures++; }
}

// ---- 3. the four app self-tests (same logic as the page) ----
console.log('\n== self-tests ==');
{
  const k = api.generateKeyPair(64);
  const msg = 'héllo!';
  const m = api.textToM(msg);
  const c = api.encryptBigInt(m, k.n, k.e);
  const back = api.decryptBigInt(c, k.n, k.d);
  const out = api.mToText(back);
  check('T1 decrypt(encrypt(m)) == m', back === m && out === msg, 'e=' + k.e);
}
{
  const k = api.generateKeyPair(64), k2 = api.generateKeyPair(64);
  const m = api.textToM('secret');
  const c = api.encryptBigInt(m, k.n, k.e);
  const wrong = api.decryptBigInt(c, k.n, k2.d);
  check('T2 wrong private key does NOT recover m', wrong !== m);
}
{
  const k = api.generateKeyPair(64);
  let t1 = false, t2 = false, emsg = '';
  try { api.encryptBigInt(k.n, k.n, k.e); } catch (e) { t1 = true; emsg = e.message; }
  try { api.encryptBigInt(k.n + 1n, k.n, k.e); } catch (e) { t2 = true; }
  check('T3 m >= n is rejected', t1 && t2, emsg.slice(0, 60) + '…');
}
{
  const k = api.generateKeyPair(64);
  const m = api.textToM('same');
  const c1 = api.encryptBigInt(m, k.n, k.e);
  const c2 = api.encryptBigInt(m, k.n, k.e);
  check('T4 same message -> same ciphertext', c1 === c2);
}

// ---- 4. structural checks across all offered key sizes ----
console.log('\n== keygen across sizes ==');
for (const bits of [32, 48, 64, 80, 96, 512]) {
  const t0 = Date.now();
  const k = api.generateKeyPair(bits);
  const ms = Date.now() - t0;
  const ok =
    k.p * k.q === k.n &&
    api.bitLen(k.n) === bits &&
    api.isProbablePrime(k.p, 64) && api.isProbablePrime(k.q, 64) &&
    k.p !== k.q &&
    (bits < 48 ? k.e === 17n : k.e === 65537n) &&
    k.phi === (k.p - 1n) * (k.q - 1n) &&
    api.gcd(k.e, k.phi) === 1n &&
    (k.e * k.d) % k.phi === 1n;
  // round-trip within capacity
  const cap = api.maxMsgBytes(k.n);
  const m = api.textToM('x'.repeat(Math.max(1, Math.min(cap, 7))));
  const rt = m < k.n && api.decryptBigInt(api.encryptBigInt(m, k.n, k.e), k.n, k.d) === m;
  check(bits + '-bit key valid + round-trip', ok && rt, ms + ' ms, cap ' + cap + 'B');
}

// ---- 5. simulated Web Worker (exact workerMain code path) ----
console.log('\n== simulated worker (64-bit) ==');
function runWorkerAttack(n, limitMs) {
  const src = api.buildWorkerSource();
  const messages = [];
  const self = { postMessage: (m) => messages.push(m), onmessage: null };
  new Function('self', src)(self);           // compile+run worker script
  const hello = messages.some((m) => m.type === 'hello');
  const start = Date.now();
  self.onmessage({ data: { cmd: 'run', n: String(n), limitMs, startTime: start } });
  return { hello, messages, wallMs: Date.now() - start };
}
{
  const k = api.generateKeyPair(64);
  const r = runWorkerAttack(k.n, 30000);
  const res = r.messages.find((m) => m.type === 'result');
  const prog = r.messages.filter((m) => m.type === 'progress').length;
  check('worker says hello', r.hello);
  check('worker cracks 64-bit n', !!res && BigInt(res.p) * BigInt(res.p ? (k.n / BigInt(res.p)).toString() : '0') === k.n,
    res ? r.wallMs + ' ms, ' + res.iterations + ' iters, ' + prog + ' progress msgs' : 'no result');
  if (res) {
    const p = BigInt(res.p), q = k.n / p;
    check('worker factors are the real primes', (p === k.p && q === k.q) || (p === k.q && q === k.p));
    const phi = (p - 1n) * (q - 1n);
    const d = api.modInv(k.e, phi);
    check('rebuilt d matches real d', d === k.d);
  }
}

// ---- 6. attack timing benchmarks (main-thread drain of the same generator) ----
console.log('\n== attack timing ==');
function drainAttack(n, limitMs) {
  const start = Date.now();
  const gen = api.attackFactorMulti(n, limitMs, start, 1000, api.pickK(api.bitLen(n)));
  let step, lastProg = null;
  while (!(step = gen.next()).done) lastProg = step.value;
  return { value: step.value, wallMs: Date.now() - start, lastProg };
}
for (const bits of [64, 80, 96]) {
  const k = api.generateKeyPair(bits);
  const r = drainAttack(k.n, 30000);
  const ok = r.value.factor && r.value.factor * (k.n / r.value.factor) === k.n;
  check(bits + '-bit cracked < 30 s', !!ok, r.wallMs + ' ms, ' + r.value.iterations + ' iters, K=' + api.pickK(bits));
  if (bits === 64) check('64-bit cracks in < 2 s ("a few seconds")', r.wallMs < 2000, r.wallMs + ' ms');
}
// extra 64-bit repeats to be sure it is consistently fast
{
  let worst = 0;
  for (let i = 0; i < 5; i++) {
    const k = api.generateKeyPair(64);
    const r = drainAttack(k.n, 30000);
    if (!r.value.factor) { check('64-bit repeat #' + (i + 1) + ' cracked', false); break; }
    worst = Math.max(worst, r.wallMs);
  }
  check('64-bit x5 all cracked, worst < 2 s', worst < 2000, 'worst ' + worst + ' ms');
}

// ---- 7. 1024-bit must NOT break within the 30 s limit ----
console.log('\n== 1024-bit endurance (takes ~30 s) ==');
{
  const t0 = Date.now();
  const k = api.generateKeyPair(1024);
  console.log('   keygen took ' + (Date.now() - t0) + ' ms');
  const r = drainAttack(k.n, 30000);
  check('1024-bit survives the 30 s limit', !r.value.factor && r.value.reason === 'timeout',
    r.wallMs + ' ms, ' + r.value.iterations + ' iters scanned');
  check('timeout respects ~30 s bound', r.wallMs >= 29500 && r.wallMs < 33000, r.wallMs + ' ms');
}

// ---- 8. 512-bit quick timeout sanity (short limit) ----
{
  const k = api.generateKeyPair(512);
  const r = drainAttack(k.n, 3000);
  check('512-bit survives 3 s sample limit', !r.value.factor && r.value.reason === 'timeout',
    r.wallMs + ' ms, ' + r.value.iterations + ' iters');
}

console.log('\n' + (failures ? failures + ' CHECK(S) FAILED' : 'ALL CHECKS PASSED ✓'));
process.exit(failures ? 1 : 0);
