// Final DOM checks: 1024-bit attack must SURVIVE the 30 s limit in the real UI,
// and the one-click demo must generate → encrypt → break a 64-bit key.
'use strict';
const fs=require('fs'),path=require('path');
const { JSDOM, VirtualConsole } = require('jsdom');
const { TextEncoder, TextDecoder } = require('util');
const { webcrypto } = require('crypto');
const html=fs.readFileSync(path.join(__dirname,'..','index.html'),'utf8');
let failures=0;
function check(name,cond,info){ if(cond) console.log('PASS  '+name+(info?'  ['+info+']':'')); else {console.log('FAIL  '+name+(info?'  ['+info+']':''));failures++;} }
const vc=new VirtualConsole(); vc.on('jsdomError',e=>console.log('!! jsdomError:',e.message));
const dom=new JSDOM(html,{runScripts:'dangerously',pretendToBeVisual:true,url:'http://localhost/',virtualConsole:vc,
 beforeParse(w){ w.TextEncoder=TextEncoder; w.TextDecoder=TextDecoder;
  if(!w.crypto||typeof w.crypto.getRandomValues!=='function') Object.defineProperty(w,'crypto',{value:webcrypto,configurable:true});
  w.Element.prototype.scrollIntoView=function(){}; }});
const {window}=dom,{document}=window;
const $=s=>document.querySelector(s);const $$=s=>Array.from(document.querySelectorAll(s));
const wait=ms=>new Promise(r=>setTimeout(r,ms));
async function until(fn,what,to){to=to||45000;const t0=Date.now();while(!fn()){if(Date.now()-t0>to)throw new Error('TIMEOUT: '+what);await wait(100);}return Date.now()-t0;}
(async()=>{
  await until(()=>$$('#keyGrid .tile').length===6,'init');

  // ---- demo button: 64-bit generate → encrypt → break ----
  $('#btnDemo').click();
  const dms=await until(()=>$('#atkOutcome').querySelector('.outcome'),'demo outcome');
  check('demo cracks its own 64-bit key', !!$('#atkOutcome .outcome.cracked'), dms+' ms wall');
  check('demo encrypted “Attack!” and recovered it', $('#atkOutcome .recovered') && $('#atkOutcome .recovered').textContent==='Attack!');

  // ---- 1024-bit: must survive the full 30 s in the real UI ----
  $$('#sizeBtns .pill').find(p=>p.textContent==='1024b').click();
  $('#btnGen').click();
  await until(()=>$('#genStatus').textContent.startsWith('✓')&&$('#genStatus').textContent.includes('1024-bit'),'1024 keygen');
  check('1024-bit target line', /Target: 1024-bit/.test($('#atkTarget').textContent));
  $('#btnBreak').click();
  await wait(2000);
  check('attack still running at t+2s (no early exit)', !$('#atkOutcome').querySelector('.outcome') && parseFloat($('#atkTime').textContent)>=1.8, $('#atkTime').textContent);
  check('iterations climbing at t+2s', $('#atkIter').textContent!=='0', $('#atkIter').textContent+' iters');
  const tms=await until(()=>$('#atkOutcome').querySelector('.outcome'),'1024 outcome',40000);
  check('1024-bit SURVIVED in the UI', !!$('#atkOutcome .outcome.survived') && /survived the full 30/.test($('#atkOutcome').textContent), tms+' ms wall');
  check('cosmic estimate rendered', /10\^\d+ years/.test($('#atkOutcome').textContent), ($('#atkOutcome').textContent.match(/10\^\d+ years/)||[''])[0]);
  check('log row: SURVIVED · 30 s limit', /SURVIVED · 30 s limit/.test($('#resBody').textContent));
  check('chart has survived ring marker', $('#chart svg').innerHTML.includes('stroke="#3ddc84"'));
  check('timer shows ~30 s', Math.abs(parseFloat($('#atkTime').textContent)-30)<0.6, $('#atkTime').textContent);
  check('controls usable again', !$('#btnBreak').disabled && !$('#btnGen').disabled && !$('#btnEnc').disabled);

  console.log('\n'+(failures?failures+' FINAL CHECK(S) FAILED':'ALL FINAL CHECKS PASSED ✓'));
  window.close();process.exit(failures?1:0);
})().catch(e=>{console.error('ERR',e.stack||e.message);process.exit(1);});
