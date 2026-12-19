const m = require('./rsa_core_export.js');

function randMsg(n){
  // random message in [0, n) using crypto.getRandomValues
  const bl = Math.max(1, Math.ceil((m.bitLen(n)-1)/8));
  const bytes = crypto.getRandomValues(new Uint8Array(bl));
  let x = m.bytesToBigInt(bytes);
  return x % n;
}

const sizes = [512, 1024];
const out = [];
for (const bits of sizes) {
  for (let i=0; i<5; i++) {
    const t0 = Date.now();
    const k = m.generateKeyPair(bits);
    const genMs = Date.now() - t0;
    const msgs = [];
    for (let j=0; j<20; j++) {
      const msg = randMsg(k.n);
      const c = m.encryptBigInt(msg, k.n, k.e);
      const dec = m.decryptBigInt(c, k.n, k.d);
      msgs.push({m: msg.toString(), c: c.toString(), dec: dec.toString(), ok: (dec===msg)});
    }
    out.push({
      bitsRequested: bits,
      genMs,
      p: k.p.toString(),
      q: k.q.toString(),
      n: k.n.toString(),
      phi: k.phi.toString(),
      e: k.e.toString(),
      d: k.d.toString(),
      pBits: m.bitLen(k.p),
      qBits: m.bitLen(k.q),
      nBits: m.bitLen(k.n),
      msgs
    });
    console.error(`done bits=${bits} i=${i} genMs=${genMs} nBits=${m.bitLen(k.n)}`);
  }
}
console.log(JSON.stringify(out));

