const fs = require('fs');
const m = require('./rsa_core_export.js');

function b(v){ return BigInt(v); }

const cmd = process.argv[2];
(async () => {
  try {
    if (cmd === 'd') {
      // args: p q e
      const p=b(process.argv[3]), q=b(process.argv[4]), e=b(process.argv[5]);
      const phi = (p-1n)*(q-1n);
      const d = m.modInv(e, phi);
      console.log(d === null ? 'null' : d.toString());
    } else if (cmd === 'encrypt') {
      // n e m
      const n=b(process.argv[3]), e=b(process.argv[4]), msg=b(process.argv[5]);
      console.log(m.encryptBigInt(msg,n,e).toString());
    } else if (cmd === 'decrypt') {
      const n=b(process.argv[3]), d=b(process.argv[4]), c=b(process.argv[5]);
      console.log(m.decryptBigInt(c,n,d).toString());
    } else if (cmd === 'isPrime') {
      const n=b(process.argv[3]);
      const rounds = process.argv[4] ? parseInt(process.argv[4],10) : 40;
      console.log(m.millerRabin(n, rounds) ? 'true' : 'false');
    } else if (cmd === 'roundtrip') {
      // n e d count maxBytes
      const n=b(process.argv[3]), e=b(process.argv[4]), d=b(process.argv[5]);
      const count=parseInt(process.argv[6],10);
      const maxBytes=parseInt(process.argv[7],10);
      let ok=0;
      for(let i=0;i<count;i++){
        // random message in [0, n)
        const len = Math.max(1, Math.floor(Math.random()*maxBytes)+1); // length selection uses Math.random only for test convenience? NO - but this is verifier script, not the app.
        // actually better use crypto
        const bytes = new Uint8Array(len);
        crypto.getRandomValues(bytes);
        let msg = m.bytesToBigInt(bytes);
        if (msg >= n) msg = msg % n;
        const c = m.encryptBigInt(msg,n,e);
        const dec = m.decryptBigInt(c,n,d);
        if (dec === msg) ok++; else { console.log('MISMATCH at i='+i); process.exit(2); }
      }
      console.log('ok='+ok);
    } else if (cmd === 'roundtrip_fixed') {
      // n e d  - 100 deterministic messages 0..99 plus some edges
      const n=b(process.argv[3]), e=b(process.argv[4]), d=b(process.argv[5]);
      const msgs = [];
      for(let i=0n;i<100n;i++) msgs.push(i % n);
      // add edge-ish values
      msgs.push(0n); msgs.push(1n); msgs.push(n-2n > 0n ? n-2n : 0n);
      let ok=0;
      for(const msg of msgs){
        if (msg >= n) continue;
        const c = m.encryptBigInt(msg,n,e);
        const dec = m.decryptBigInt(c,n,d);
        if (dec === msg) ok++; else { console.log('MISMATCH msg='+msg.toString()); process.exit(2); }
      }
      console.log('ok='+ok+' total='+msgs.filter(x=>x<n).length);
    } else if (cmd === 'reject') {
      const n=b(process.argv[3]), e=b(process.argv[4]), msg=b(process.argv[5]);
      try {
        m.encryptBigInt(msg,n,e);
        console.log('NO_ERROR');
      } catch(err) {
        console.log('ERROR:' + err.message);
      }
    } else if (cmd === 'factor') {
      const n=b(process.argv[3]);
      const limitMs = parseInt(process.argv[4]||'30000',10);
      const start = Date.now();
      const gen = m.attackFactorMulti(n, limitMs, start, 50, 1);
      let step;
      while(true){ step = gen.next(); if(step.done) break; }
      const v = step.value || {};
      const elapsed = Date.now() - start;
      if (v.factor) {
        console.log(JSON.stringify({factor:v.factor.toString(), iterations:(v.iterations||0n).toString(), elapsedMs:v.elapsedMs||elapsed, reason:'ok'}));
      } else {
        console.log(JSON.stringify({factor:null, iterations:(v.iterations||0n).toString(), elapsedMs:v.elapsedMs||elapsed, reason:v.reason||'unknown'}));
      }
    } else if (cmd === 'selftest') {
      // quick sanity
      const kp = m.generateKeyPair(64);
      const msg = 123456789n;
      const c = m.encryptBigInt(msg, kp.n, kp.e);
      const dec = m.decryptBigInt(c, kp.n, kp.d);
      console.log(JSON.stringify({n:kp.n.toString(), bits:m.bitLen(kp.n), ok: String(dec===msg)}));
    } else {
      console.error('unknown cmd '+cmd);
      process.exit(1);
    }
  } catch(err) {
    console.error('ERR:'+err.message);
    console.error(err.stack);
    process.exit(1);
  }
})();

