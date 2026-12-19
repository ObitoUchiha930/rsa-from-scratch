// jsdom smoke test: loads the REAL index.html, runs its scripts, clicks the real
// buttons, and asserts the DOM results — including the time-sliced fallback attack
// (jsdom has no Worker, exactly like restricted preview environments).
'use strict';
const fs = require('fs');
const path = require('path');
const { JSDOM } = require('jsdom');
const { TextEncoder, TextDecoder } = require('util');
const { webcrypto } = require('crypto');

const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');

let failures = 0;
function check(name, cond, info) {
  if (cond) console.log('PASS  ' + name + (info ? '  [' + info + ']' : ''));
  else { console.log('FAIL  ' + name + (info ? '  [' + info + ']' : '')); failures++; }
}

const dom = new JSDOM(html, {
  runScripts: 'dangerously',
  pretendToBeVisual: true,
  url: 'http://localhost/',
  beforeParse(window) {
    window.TextEncoder = TextEncoder;            // jsdom omits these globals
    window.TextDecoder = TextDecoder;
    if (!window.crypto || typeof window.crypto.getRandomValues !== 'function') {
      Object.defineProperty(window, 'crypto', { value: webcrypto, configurable: true });
    }
    window.Element.prototype.scrollIntoView = function () {};
  },
});
const { window } = dom;
const { document } = window;
const $ = (s) => document.querySelector(s);
const $$ = (s) => Array.from(document.querySelectorAll(s));
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

async function until(fn, what, timeout) {
  timeout = timeout || 25000;
  const t0 = Date.now();
  while (!fn()) {
    if (Date.now() - t0 > timeout) throw new Error('TIMEOUT waiting for: ' + what);
    await wait(40);
  }
  return Date.now() - t0;
}

(async () => {
  // ---- page loads, banner, default key ----
  await until(() => $('#keyGrid') && $('#keyGrid').querySelectorAll('.tile').length === 6, 'default key tiles');
  const banner = $('.banner').textContent;
  check('banner shown verbatim', banner.includes('Educational textbook RSA — no padding, NOT secure for real use.'));
  check('default 64-bit key generated on load', $('#genStatus').textContent.includes('✓') && $('#genStatus').textContent.includes('64-bit'), $('#genStatus').textContent);
  check('7 key-size pills', $$('#sizeBtns .pill').length === 7, $$('#sizeBtns .pill').map(p => p.textContent).join(','));
  check('worker probe settled (jsdom → fallback chip)', /worker:/.test($('#workerChip').textContent), $('#workerChip').textContent);
  check('key tiles: p,q,n,φ,e,d', ['prime p', 'prime q', 'modulus n', 'φ(n)', 'public exponent e', 'private exponent d']
    .every(l => Array.from($('#keyGrid').querySelectorAll('.tile-label')).some(x => x.textContent.startsWith(l))));
  const nText = $$('#keyGrid .num')[2].textContent;
  check('n is 64-bit-sized decimal', /^\d+$/.test(nText) && nText.length >= 19 && nText.length <= 20, nText.length + ' digits');

  // ---- switch to 1024-bit and generate ----
  $$('#sizeBtns .pill').find(p => p.textContent === '1024b').click();
  check('e-hint mentions 65537 for 1024b', $('#eHint').textContent.includes('65537'));
  $('#btnGen').click();
  const genMs = await until(() => $('#genStatus').textContent.startsWith('✓'), '1024-bit keygen');
  check('1024-bit key generated', $('#genStatus').textContent.includes('1024-bit'), genMs + ' ms wall');
  check('long numbers clamped + expand button', $$('#keyGrid .num.clamped').length >= 4 && $$('#keyGrid .expand').length >= 4);

  // ---- back to 64-bit ----
  $$('#sizeBtns .pill').find(p => p.textContent === '64b').click();
  $('#btnGen').click();
  await until(() => $('#genStatus').textContent.startsWith('✓'), '64-bit keygen');
  check('e-hint mentions e=17 only under 48 bits', $('#eHint').textContent.includes('65537'));
  $$('#sizeBtns .pill').find(p => p.textContent === '32b').click();
  check('e-hint switches to 17 for 32b', $('#eHint').textContent.includes('e = 17'));
  $$('#sizeBtns .pill').find(p => p.textContent === '64b').click();
  $('#btnGen').click();
  await until(() => $('#genStatus').textContent.startsWith('✓') && $('#genStatus').textContent.includes('64-bit'), '64-bit keygen 2');

  // ---- m >= n rejection through the real UI (62-byte msg vs 7-byte capacity) ----
  $('#msgInput').value = 'This message is definitely far too long for any small modulus!';
  $('#msgInput').dispatchEvent(new window.Event('input'));
  $('#btnEnc').click();
  await wait(80);
  check('oversized message shows clear error', !$('#cipherError').hidden && /Message too long/.test($('#cipherError').textContent) && /fits at most 7 byte/.test($('#cipherError').textContent), $('#cipherError').textContent.slice(0, 90) + '…');
  check('capacity hint turns red when over', $('#capHint').style.color !== '');

  $('#msgInput').value = 'Attack!';
  $('#msgInput').dispatchEvent(new window.Event('input'));
  check('capacity hint shows byte counts', /message: 7 byte/.test($('#capHint').textContent), $('#capHint').textContent);
  $('#btnEnc').click();
  await until(() => $$('#cipherTiles .tile').length === 2, 'cipher tiles');
  check('m and c tiles rendered', $$('#cipherTiles .tile-label')[0].textContent.includes('integer m') && $$('#cipherTiles .tile-label')[1].textContent.includes('ciphertext c'));
  $('#btnDec').click();
  await until(() => !$('#decPanel').hidden, 'decrypt panel');
  check('recovered plaintext matches', $('#decText').textContent === 'Attack!', $('#decText').textContent);
  check('round-trip badge OK', $('#rtBadge').textContent.includes('ROUND-TRIP OK'));

  // ---- attack via time-sliced fallback (no Worker in jsdom) ----
  check('attack target line set', /Target: 64-bit/.test($('#atkTarget').textContent), $('#atkTarget').textContent.slice(0, 60) + '…');
  $('#btnBreak').click();
  check('live panel + stop button visible while running', !$('#atkLive').hidden && !$('#btnStop').hidden && $('#btnBreak').disabled);
  const atkMs = await until(() => $('#atkOutcome').querySelector('.outcome'), 'attack outcome');
  check('64-bit key cracked via fallback', !!$('#atkOutcome .outcome.cracked'), atkMs + ' ms wall, mode: ' + $('#atkMode').textContent.slice(0, 60));
  check('cracked panel shows p,q,d rebuilt', $$('#atkOutcome .tile').length === 3);
  check('cracked panel decrypted ciphertext with public key only', $('#atkOutcome .recovered') && $('#atkOutcome .recovered').textContent === 'Attack!' && /matches the original plaintext/.test($('#atkOutcome').textContent));
  check('attack log row added (CRACKED)', $$('#resBody tr').length === 1 && /CRACKED/.test($('#resBody').textContent));
  check('chart svg drawn', !!$('#chart svg') && $('#chart svg').innerHTML.includes('circle'));
  check('timer stopped at sane value', /s$/.test($('#atkTime').textContent), $('#atkTime').textContent);

  // ---- Stop button path on a 512-bit key ----
  $$('#sizeBtns .pill').find(p => p.textContent === '512b').click();
  await until(() => !$('#btnGen').disabled || $('#genStatus').textContent.includes('Generating 512'), 'gen idle');
  $('#btnGen').click();
  await until(() => $('#genStatus').textContent.startsWith('✓') && $('#genStatus').textContent.includes('512-bit'), '512-bit keygen');
  $('#btnBreak').click();
  await wait(500);
  check('timer is live mid-attack', parseFloat($('#atkTime').textContent) >= 0.3, $('#atkTime').textContent);
  $('#btnStop').click();
  await until(() => $('#atkOutcome').querySelector('.outcome.survived'), 'stopped outcome');
  check('stopped → survived outcome', /stopped/.test($('#atkOutcome').textContent));
  check('log now has 2 rows (newest first = SURVIVED)', $$('#resBody tr').length === 2 && /SURVIVED · stopped/.test($('#resBody tr').textContent));
  check('results persisted to localStorage', (JSON.parse(window.localStorage.getItem('rsa_scratch_attack_log_v1')) || []).length === 2);
  check('attack controls reset after finish', $('#btnStop').hidden && !$('#btnBreak').disabled);

  // ---- self-tests through the real button ----
  $('#btnTests').click();
  await until(() => /All 4 tests PASSED|Some tests FAILED/.test($('#testsVerdict').textContent), 'tests verdict');
  const badges = $$('#testList .badge').map(b => b.textContent);
  check('all 4 in-page self-tests PASS', badges.filter(b => b === 'PASS').length === 4, badges.join('|'));
  check('OAEP reason labelled on test 4', /OAEP/.test($('#testList').textContent));
  check('test details shown', /c₁ = c₂ =/.test($('#testList').textContent));

  // ---- clear log ----
  $('#btnClearRes').click();
  await wait(60);
  check('clear log empties table + chart', /No attacks yet/.test($('#resBody').textContent) && /first break attempt/.test($('#chart').textContent));

  console.log('\n' + (failures ? failures + ' DOM CHECK(S) FAILED' : 'ALL DOM CHECKS PASSED ✓'));
  window.close();
  process.exit(failures ? 1 : 0);
})().catch((e) => { console.error('SMOKE TEST ERROR:', e.message); process.exit(1); });
