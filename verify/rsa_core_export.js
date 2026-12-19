// @CORE-START
'use strict';

/* ---------- randomness (crypto.getRandomValues ONLY) ---------- */

function randBytes(len){
  const a = new Uint8Array(len);
  crypto.getRandomValues(a);
  return a;
}

// uniform BigInt in [0, bound)
function randBelow(bound){
  if (bound <= 0n) throw new Error('randBelow: bound must be positive');
  if (bound === 1n) return 0n;
  const bits = (bound - 1n).toString(2).length;
  const nbytes = (bits + 7) >> 3;
  const mask = (1n << BigInt(bits)) - 1n;
  for(;;){
    const a = randBytes(nbytes);
    let v = 0n;
    for (let i = 0; i < a.length; i++) v = (v << 8n) | BigInt(a[i]);
    v &= mask;
    if (v < bound) return v;
  }
}

// uniform BigInt in [lo, hi)
function randRange(lo, hi){
  if (hi <= lo) throw new Error('randRange: empty range');
  return lo + randBelow(hi - lo);
}

// uniform odd number in [2^(bits-1), 2^bits)  (top bit set â†’ full-size)
function randOdd(bits){
  const a = randBytes((bits + 7) >> 3);
  let v = 0n;
  for (let i = 0; i < a.length; i++) v = (v << 8n) | BigInt(a[i]);
  v &= (1n << BigInt(bits)) - 1n;       // keep exactly `bits` bits of entropy
  v |= (1n << BigInt(bits - 1));        // force top bit  â†’ n has full bit length
  v |= 1n;                              // force odd
  return v;
}

/* ---------- basic number theory ---------- */

function bitLen(v){ return v <= 0n ? 0 : v.toString(2).length; }

function gcd(a, b){
  if (a < 0n) a = -a;
  if (b < 0n) b = -b;
  while (b !== 0n){ const t = a % b; a = b; b = t; }
  return a;
}

// (base^exp) mod m â€” square-and-multiply
function modPow(base, exp, m){
  if (m === 1n) return 0n;
  let r = 1n;
  base %= m;
  if (base < 0n) base += m;
  while (exp > 0n){
    if (exp & 1n) r = (r * base) % m;
    base = (base * base) % m;
    exp >>= 1n;
  }
  return r;
}

// extended Euclid: returns [g, x, y] with aÂ·x + bÂ·y = g
function egcd(a, b){
  let old_r = a, r = b, old_s = 1n, s = 0n, old_t = 0n, t = 1n;
  while (r !== 0n){
    const q = old_r / r;
    let tmp = old_r - q * r; old_r = r; r = tmp;
    tmp = old_s - q * s; old_s = s; s = tmp;
    tmp = old_t - q * t; old_t = t; t = tmp;
  }
  return [old_r, old_s, old_t];
}

// modular inverse via extended Euclid; null when not invertible
function modInv(a, m){
  const [g, x] = egcd(((a % m) + m) % m, m);
  if (g !== 1n) return null;
  return ((x % m) + m) % m;
}

/* ---------- primes: small-prime pre-filter + Millerâ€“Rabin (40 rounds) ---------- */

let _spCache = null;
function smallPrimes(){
  if (_spCache) return _spCache;
  const limit = 2000, sieve = new Uint8Array(limit + 1), out = [];
  for (let i = 2; i <= limit; i++){
    if (!sieve[i]){
      out.push(BigInt(i));
      if (i * i <= limit) for (let j = i * i; j <= limit; j += i) sieve[j] = 1;
    }
  }
  _spCache = out;
  return out;
}

// Millerâ€“Rabin with `rounds` random bases from crypto.getRandomValues
function millerRabin(n, rounds){
  if (n < 2n) return false;
  if (n === 2n || n === 3n) return true;
  if ((n & 1n) === 0n) return false;
  let d = n - 1n, s = 0n;
  while ((d & 1n) === 0n){ d >>= 1n; s++; }
  for (let r = 0; r < rounds; r++){
    const a = randRange(2n, n - 1n);           // base in [2, n-2]
    let x = modPow(a, d, n);
    if (x === 1n || x === n - 1n) continue;
    let witnessed = false;
    for (let i = 1n; i < s; i++){
      x = (x * x) % n;
      if (x === n - 1n){ witnessed = true; break; }
    }
    if (!witnessed) return false;
  }
  return true;
}

function isProbablePrime(n, rounds){
  if (n < 2n) return false;
  const sp = smallPrimes();
  for (let i = 0; i < sp.length; i++){
    if (n === sp[i]) return true;
    if (n % sp[i] === 0n) return false;
  }
  return millerRabin(n, rounds === undefined ? 40 : rounds);
}

// random prime with exactly `bits` bits
function randomPrime(bits){
  const sp = smallPrimes();
  for(;;){
    const c = randOdd(bits);
    let divisible = false;
    for (let i = 0; i < sp.length; i++){
      if (c === sp[i]) break;
      if (c % sp[i] === 0n){ divisible = true; break; }
    }
    if (divisible) continue;                    // pre-filtered â€” cheap reject
    if (millerRabin(c, 40)) return c;           // 40 rounds, random bases
  }
}

/* ---------- RSA key pair ---------- */

function generateKeyPair(bits){
  const e = bits < 48 ? 17n : 65537n;           // 17 for tiny keys, else 65537
  const half = bits >> 1;
  for(;;){
    const p = randomPrime(half);
    const q = randomPrime(half);
    if (p === q) continue;
    const n = p * q;
    if (bitLen(n) !== bits) continue;           // insist on a full-size modulus
    const phi = (p - 1n) * (q - 1n);
    if (gcd(e, phi) !== 1n) continue;           // e must be invertible mod Ï†
    const d = modInv(e, phi);
    if (d === null) continue;
    return { p, q, n, phi, e, d, bits };
  }
}

/* ---------- message <-> BigInt (UTF-8) ---------- */

function bytesToBigInt(bytes){
  let m = 0n;
  for (let i = 0; i < bytes.length; i++) m = (m << 8n) | BigInt(bytes[i]);
  return m;
}

function bigIntToBytes(m){
  if (m < 0n) throw new Error('negative integer');
  if (m === 0n) return new Uint8Array(0);
  let hex = m.toString(16);
  if (hex.length & 1) hex = '0' + hex;
  const out = new Uint8Array(hex.length >> 1);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i << 1, 2), 16);
  return out;
}

function textToM(str){
  return bytesToBigInt(new TextEncoder().encode(str));
}

function mToText(m){
  return new TextDecoder('utf-8').decode(bigIntToBytes(m));
}

// bytes guaranteed to fit: any k-byte value < 2^(8k) â‰¤ n when 8k â‰¤ bitLen(n)-1
function maxMsgBytes(n){
  return Math.floor((bitLen(n) - 1) / 8);
}

/* ---------- encrypt / decrypt ---------- */

function encryptBigInt(m, n, e){
  if (typeof m !== 'bigint') throw new Error('message must be a BigInt');
  if (m < 0n) throw new Error('message integer must be non-negative');
  if (m >= n) throw new Error(
    'Message too long â€” m must be smaller than n (m â‰¥ n rejected). ' +
    'Your message is ' + bigIntToBytes(m).length + ' byte(s); this ' + bitLen(n) +
    '-bit modulus fits at most ' + maxMsgBytes(n) + ' byte(s). Generate a larger key or shorten the message.'
  );
  return modPow(m, e, n);
}

function decryptBigInt(c, n, d){
  return modPow(c, d, n);
}

/* ---------- the attack: Pollard's rho (Brent variant), as a steppable generator ---------- */

// Single rho sequence. Yields {iterations, elapsedMs} for progress;
// returns {factor} on success or {reason:'timeout'} when limitMs is exceeded.
function* attackFactor(n, limitMs, startTime, reportMs){
  if (n <= 3n) return { reason: 'too-small', iterations: 0n, elapsedMs: Date.now() - startTime };
  if ((n & 1n) === 0n) return { factor: 2n, iterations: 0n, elapsedMs: Date.now() - startTime };

  let iterations = 0n;
  let lastReport = startTime;
  const M = 256n;                                 // gcd batching size (Brent)

  for(;;){                                        // restart with fresh random c on bad luck
    let y = randRange(1n, n);
    let c = randRange(1n, n);
    let g = 1n, r = 1n, q = 1n, x = 0n, ys = 0n;

    while (g === 1n){
      x = y;
      for (let i = 0n; i < r; i++){
        y = (y * y + c) % n;
        iterations++;
        if ((iterations & 255n) === 0n){          // checkpoint inside stage-advance too,
          const now = Date.now();                 // so huge stages can't overshoot the limit
          if (now - startTime >= limitMs)
            return { reason: 'timeout', iterations, elapsedMs: now - startTime };
          if (now - lastReport >= reportMs){
            lastReport = now;
            yield { iterations, elapsedMs: now - startTime };
          }
        }
      }
      let k = 0n;
      while (k < r && g === 1n){
        ys = y;
        const lim = (r - k) < M ? (r - k) : M;
        for (let i = 0n; i < lim; i++){
          y = (y * y + c) % n;
          const diff = x > y ? x - y : y - x;
          q = (q * diff) % n;
          iterations++;
          if ((iterations & 255n) === 0n){        // checkpoint: time limit + progress
            const now = Date.now();
            if (now - startTime >= limitMs)
              return { reason: 'timeout', iterations, elapsedMs: now - startTime };
            if (now - lastReport >= reportMs){
              lastReport = now;
              yield { iterations, elapsedMs: now - startTime };
            }
          }
        }
        g = gcd(q, n);
        k += lim;
      }
      r <<= 1n;
    }

    if (g === n){                                 // batch collided trivially â†’ rewind
      g = 1n;
      let guard = 0n;
      while (g === 1n && guard < (M << 2n)){
        ys = (ys * ys + c) % n;
        const diff = x > ys ? x - ys : ys - x;
        g = gcd(diff, n);
        iterations++;
        guard++;
      }
    }
    if (g > 1n && g < n)
      return { factor: g, iterations, elapsedMs: Date.now() - startTime };
    // g === n again â†’ this polynomial constant was unlucky; try a fresh one
  }
}

// How many rho sequences to interleave. On a single thread, interleaving K
// sequences gives each only 1/K of the throughput while the expected minimum
// of K collision times shrinks just by âˆšK â€” a net âˆšK *slowdown*. One honest
// sequence at full speed is optimal here (E[steps] â‰ˆ 1.25Â·âˆšp).
function pickK(bits){
  return 1;
}

// Runs K independent rho sequences round-robin; first factor found wins.
function* attackFactorMulti(n, limitMs, startTime, upReportMs, k){
  const gens = [], lastIters = [], done = [];
  for (let i = 0; i < k; i++){
    gens.push(attackFactor(n, limitMs, startTime, 2));
    lastIters.push(0n);
    done.push(false);
  }
  let alive = k, total = 0n, lastUp = startTime;

  function killAll(){
    for (let j = 0; j < k; j++){
      if (!done[j]){ done[j] = true; try { gens[j].return(); } catch(err){ /* ignore */ } }
    }
  }

  while (alive > 0){
    for (let i = 0; i < k; i++){
      if (done[i]) continue;
      const st = gens[i].next();
      if (st.done){
        done[i] = true; alive--;
        const v = st.value || {};
        if (v.iterations !== undefined){ total += v.iterations - lastIters[i]; lastIters[i] = v.iterations; }
        if (v.factor){ killAll(); return { factor: v.factor, iterations: total, elapsedMs: Date.now() - startTime }; }
        if (v.reason === 'timeout'){ killAll(); return { reason: 'timeout', iterations: total, elapsedMs: Date.now() - startTime }; }
      } else {
        const p = st.value || {};
        if (p.iterations !== undefined){ total += p.iterations - lastIters[i]; lastIters[i] = p.iterations; }
        const now = Date.now();
        if (now - startTime >= limitMs){ killAll(); return { reason: 'timeout', iterations: total, elapsedMs: now - startTime }; }
        if (now - lastUp >= upReportMs){ lastUp = now; yield { iterations: total, elapsedMs: now - startTime }; }
      }
    }
  }
  return { reason: 'timeout', iterations: total, elapsedMs: Date.now() - startTime };
}

/* ---------- worker entry point (stringified into the Blob worker) ---------- */

function workerMain(){
  self.postMessage({ type: 'hello' });
  self.onmessage = function(ev){
    const data = ev.data || {};
    if (data.cmd !== 'run') return;
    let n;
    try { n = BigInt(data.n); }
    catch(err){ self.postMessage({ type: 'error', message: 'invalid modulus' }); return; }
    const limitMs = data.limitMs || 30000;
    const startTime = data.startTime || Date.now();
    try {
      const k = pickK(bitLen(n));
      const gen = attackFactorMulti(n, limitMs, startTime, 60, k);
      let lastPost = 0, step;
      while (true){
        step = gen.next();
        if (step.done) break;
        const now = Date.now();
        if (now - lastPost >= 90){
          lastPost = now;
          self.postMessage({ type: 'progress', iterations: String(step.value.iterations), elapsedMs: step.value.elapsedMs, k: k });
        }
      }
      const v = step.value || { reason: 'unknown' };
      if (v.factor){
        self.postMessage({ type: 'result', p: String(v.factor), iterations: String(v.iterations || 0n), elapsedMs: v.elapsedMs || (Date.now() - startTime), k: k });
      } else {
        self.postMessage({ type: 'failed', reason: v.reason || 'unknown', iterations: String(v.iterations || 0n), elapsedMs: v.elapsedMs || (Date.now() - startTime), k: k });
      }
    } catch(err){
      self.postMessage({ type: 'error', message: String((err && err.message) || err) });
    }
  };
}

function buildWorkerSource(){
  return [randBytes, randBelow, randRange, bitLen, gcd, pickK, attackFactor, attackFactorMulti, workerMain]
    .map(function(f){ return f.toString(); })
    .join('\n\n') + '\nworkerMain();\n';
}



module.exports = {
  randBytes, randBelow, randRange, randOdd, bitLen, gcd, modPow, egcd, modInv,
  smallPrimes, millerRabin, isProbablePrime, randomPrime, generateKeyPair,
  bytesToBigInt, bigIntToBytes, textToM, mToText, maxMsgBytes,
  encryptBigInt, decryptBigInt, pickK, attackFactor, attackFactorMulti,
  buildWorkerSource, workerMain
};
