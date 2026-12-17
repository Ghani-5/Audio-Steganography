const $=s=>document.querySelector(s),$$=s=>[...document.querySelectorAll(s)];
const fmt=n=>n<1024?n+' B':n<1048576?(n/1024).toFixed(1)+' KB':(n/1048576).toFixed(2)+' MB';
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
function toast(m,err){const t=document.createElement('div');t.className='toast'+(err?' err':'');t.textContent=m;$('#toasts').append(t);setTimeout(()=>t.remove(),5500)}

/* ---------- intro: audio logo -> KITS logo -> website ---------- */
(function(){
  const intro=$('#intro'),v1=$('#v1'),v2=$('#v2'),start=$('#start');let done=false;
  const finish=()=>{if(done)return;done=true;$('#app').hidden=false;intro.classList.add('out');v1.pause();v2.pause();setTimeout(()=>intro.remove(),1000)};
  const second=()=>{v1.hidden=true;v2.hidden=false;v2.play().catch(()=>{start.hidden=false;start.onclick=()=>{start.hidden=true;v2.play()}})};
  v1.onended=second;v2.onended=finish;v1.onerror=v2.onerror=finish;$('#skip').onclick=finish;
  const play=()=>v1.play().then(()=>{start.hidden=true}).catch(()=>{start.hidden=false});
  start.onclick=()=>{start.hidden=true;v1.play().catch(finish)};
  play();
})();

/* ---------- starfield ---------- */
(function(){
  const c=$('#stars'),x=c.getContext('2d');let s=[];
  const size=()=>{c.width=innerWidth;c.height=innerHeight;s=Array.from({length:Math.min(220,innerWidth/5)},()=>({x:Math.random()*c.width,y:Math.random()*c.height,r:Math.random()*1.3+.2,p:Math.random()*6}))};
  size();addEventListener('resize',size);
  (function draw(t){x.clearRect(0,0,c.width,c.height);for(const a of s){x.globalAlpha=.35+.4*Math.sin(t/1200+a.p);x.fillStyle='#fff';x.beginPath();x.arc(a.x,a.y,a.r,0,7);x.fill()}requestAnimationFrame(draw)})(0);
})();

/* ---------- routing ---------- */
const pages=['dashboard','encode','decode','about','team','settings'];
function route(){const p=pages.includes(location.hash.slice(1))?location.hash.slice(1):'dashboard';pages.forEach(n=>{$('#'+n).hidden=n!==p});$$('nav a').forEach(a=>a.classList.toggle('on',a.hash==='#'+p));scrollTo(0,0)}
addEventListener('hashchange',route);route();

/* ---------- API helpers ---------- */
function post(url,fd,onp){return new Promise((res,rej)=>{const x=new XMLHttpRequest();x.open('POST',url);
  if(onp)x.upload.onprogress=e=>e.lengthComputable&&onp(e.loaded/e.total);
  x.onload=()=>{let j={};try{j=JSON.parse(x.responseText)}catch{}x.status<300?res(j):rej(Error(typeof j.detail==='string'?j.detail:'Request failed ('+x.status+')'))};
  x.onerror=()=>rej(Error('Cannot reach the server. Is the backend running?'));x.send(fd)})}
async function poll(id,cb){for(;;){const r=await fetch('/api/jobs/'+id);if(!r.ok)throw Error('Job expired. Please try again.');const j=await r.json();cb(j);if(j.status!=='running')return j;await sleep(350)}}
const bar=(box,pct,txt)=>{box.hidden=false;box.querySelector('i').style.width=pct+'%';box.querySelector('p').textContent=txt};
const log=(type,name,ok)=>{const a=JSON.parse(localStorage.getItem('act')||'[]');a.unshift({type,name,ok,t:new Date().toLocaleString()});localStorage.setItem('act',JSON.stringify(a.slice(0,6)));recent()};
function recent(){const a=JSON.parse(localStorage.getItem('act')||'[]'),ul=$('#recent');ul.textContent='';if(!a.length)ul.innerHTML='<li>No activity yet.</li>';
  a.forEach(i=>{const li=document.createElement('li');li.textContent=`${i.ok?'✓':'✗'} ${i.type} · ${i.name} · ${i.t}`;ul.append(li)})}
recent();

/* ---------- settings (saved in this browser) ---------- */
const DEF={compression:6,plen:20,verify:true,timeout:120,inc:true};
let S={...DEF};try{S={...DEF,...JSON.parse(localStorage.getItem('astg_settings')||'{}')}}catch{}
[['#sComp',[1,6,9]],['#sLen',[8,12,16,20,24,32]],['#sTime',[15,30,60,120,180,300]]].forEach(([id,v])=>$(id).innerHTML=v.map(n=>`<option>${n}</option>`).join(''));
function loadS(){$('#sComp').value=S.compression;$('#sLen').value=S.plen;$('#sTime').value=S.timeout;$('#sVer').checked=S.verify;$('#sInc').checked=S.inc}
loadS();
$('#sSave').onclick=()=>{S={compression:+$('#sComp').value,plen:+$('#sLen').value,timeout:+$('#sTime').value,verify:$('#sVer').checked,inc:$('#sInc').checked};localStorage.setItem('astg_settings',JSON.stringify(S));toast('Settings saved.')};
$('#sReset').onclick=()=>{S={...DEF};localStorage.removeItem('astg_settings');loadS();toast('Defaults restored.')};
$('#mailOn').onchange=()=>{const on=$('#mailOn').checked;$('#mailBox').hidden=!on;$('#encGo').textContent=on?'Encrypt, hide and send':'Encrypt and hide'};

/* ---------- dashboard stats (real values from backend) ---------- */
fetch('/api/info').then(r=>r.json()).then(i=>{$('#status').textContent='NOMINAL';
  $('#stats').innerHTML=`<div><b>${(i.pbkdf2/1000)|0}K</b><span>PBKDF2 ROUNDS</span></div><div><b>${i.zlib}</b><span>ZLIB LEVEL</span></div><div><b>v${i.fmt}</b><span>FORMAT</span></div><div><b>${fmt(i.max_payload)}</b><span>MAX PAYLOAD</span></div>`}).catch(()=>{$('#status').textContent='OFFLINE'});

/* ---------- shared UI ---------- */
function dropzone(label,input,nameEl,text,after){
  const set=()=>{const f=input.files;nameEl.textContent=f.length?(f.length>1?f.length+' files selected':f[0].name):text;label.classList.toggle('has',!!f.length);after&&after()};
  input.onchange=set;
  ['dragenter','dragover'].forEach(e=>label.addEventListener(e,ev=>{ev.preventDefault();label.classList.add('over')}));
  ['dragleave','drop'].forEach(e=>label.addEventListener(e,ev=>{ev.preventDefault();label.classList.remove('over')}));
  label.addEventListener('drop',ev=>{input.files=ev.dataTransfer.files;set()});
}
function eye(btn,inp){btn.onclick=()=>{const s=inp.type==='password';inp.type=s?'text':'password';btn.textContent=s?'Hide':'Show'}}
eye($('#eye'),$('#pw'));eye($('#eye2'),$('#pw2'));
$('#gen').onclick=()=>{const cs='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*',r=crypto.getRandomValues(new Uint32Array(S.plen));
  $('#pw').value=[...r].map(n=>cs[n%cs.length]).join('');$('#pw').type='text';$('#eye').textContent='Hide';toast('Password generated. Save it: it cannot be recovered.')};

/* ---------- encode ---------- */
let capBytes=0;
function gauge(){const raw=new Blob([$('#msg').value]).size+[...$('#encFiles').files].reduce((s,f)=>s+f.size,0),need=raw*1.4,g=$('#gaugeFill');
  if(!capBytes){g.style.width='0';return}const p=Math.min(100,need/capBytes*100);g.style.width=p+'%';g.parentElement.classList.toggle('warn',need>capBytes*1.5);
  $('#cap').textContent=`Capacity: ${fmt(capBytes)} · Payload (before compression): ${fmt(raw)}`}
dropzone($('#encDrop'),$('#encWav'),$('#encWavName'),'Drop a .wav file or click to browse',async()=>{
  const f=$('#encWav').files[0];capBytes=0;if(!f)return;$('#cap').textContent='Reading audio…';
  const fd=new FormData();fd.append('audio',f);
  try{const j=await post('/api/capacity',fd);capBytes=j.capacity;gauge();$('#cap').textContent+=` · ${j.channels} ch, ${j.rate} Hz, ${j.bits}-bit`}catch(e){$('#cap').textContent=e.message;toast(e.message,true)}});
dropzone($('#encFiles').parentElement,$('#encFiles'),$('#encFilesName'),'Choose one or more files',gauge);
$('#msg').oninput=gauge;

$('#encForm').onsubmit=async e=>{e.preventDefault();
  const wav=$('#encWav').files[0],btn=$('#encGo'),out=$('#encOut'),pb=$('#encProg');out.textContent='';
  if(!wav)return toast('Select a cover WAV file.',true);
  if(!$('#msg').value&&!$('#encFiles').files.length)return toast('Enter a message or choose files.',true);
  if($('#pw').value.length<8)return toast('Password needs at least 8 characters.',true);
  if($('#mailOn').checked&&!($('#mTo').value&&$('#mFrom').value&&$('#mPw').value))return toast('Fill the recipient, your Gmail and the app password.',true);
  const fd=new FormData();fd.append('audio',wav);fd.append('password',$('#pw').value);fd.append('message',$('#msg').value);
  [...$('#encFiles').files].forEach(f=>fd.append('files',f));
  fd.append('compression',S.compression);fd.append('verify',S.verify);fd.append('timeout',S.timeout);fd.append('include_password',S.inc);
  if($('#mailOn').checked){fd.append('send','true');fd.append('recipient',$('#mTo').value);fd.append('gmail',$('#mFrom').value);fd.append('app_password',$('#mPw').value);fd.append('subject',$('#mSub').value||'Encoded audio file');fd.append('body',$('#mBody').value)}
  btn.disabled=true;
  try{
    const {job}=await post('/api/encode',fd,p=>bar(pb,Math.round(p*10),`Uploading ${Math.round(p*100)}%`));
    const j=await poll(job,j=>bar(pb,j.pct,`${j.stage} · ${j.pct}%`));
    if(j.status==='error')throw Error(j.error);
    out.innerHTML=`<div class="ok">Data hidden successfully. Output size ${fmt(j.result.size)}. Share the password separately.</div>`;
    const a=document.createElement('a');a.className='btn solid wide';a.textContent='Download '+j.result.file;a.href=`/api/jobs/${job}/download/out/${encodeURIComponent(j.result.file)}`;out.append(a);
    const em=j.result.email;if(em){const d=document.createElement('div');d.className=em==='sent'?'ok':'bad';d.textContent=em==='sent'?'Email sent to '+$('#mTo').value+'.':'Email failed:\n'+j.result.email_error+'\nThe encoded file is still available to download.';out.append(d);$('#mPw').value=''}
    log('Encoded',wav.name,true);toast(em==='failed'?'Encoded, but the email failed.':'Encoding complete.',em==='failed');
  }catch(err){out.innerHTML='';const d=document.createElement('div');d.className='bad';d.textContent=err.message;out.append(d);pb.hidden=true;log('Encode',wav.name,false)}
  finally{btn.disabled=false}};

/* ---------- decode ---------- */
dropzone($('#decDrop'),$('#decWav'),$('#decWavName'),'Drop the encoded .wav file or click to browse');
$('#decForm').onsubmit=async e=>{e.preventDefault();
  const wav=$('#decWav').files[0],btn=$('#decGo'),out=$('#decOut'),pb=$('#decProg');
  if(!wav||!$('#pw2').value)return toast('Select the encoded WAV and enter the password.',true);
  const fd=new FormData();fd.append('audio',wav);fd.append('password',$('#pw2').value);btn.disabled=true;out.textContent='';
  try{
    const {job}=await post('/api/decode',fd,p=>bar(pb,Math.round(p*10),`Uploading ${Math.round(p*100)}%`));
    const j=await poll(job,j=>bar(pb,j.pct,`${j.stage==='Embedding bits'?'Extracting bits':j.stage} · ${j.pct}%`));
    if(j.status==='error')throw Error(j.error);
    const r=j.result;out.innerHTML=`<div class="${r.integrity_ok?'ok':'bad'}">${r.integrity_ok?'Integrity verified (SHA-256).':'Integrity check failed for some data.'}</div>`;
    r.notes.forEach(n=>{const d=document.createElement('div');d.className='bad';d.textContent=n;out.append(d)});
    if(r.text!==null){const h=document.createElement('h3');h.textContent='Hidden message';const m=document.createElement('div');m.className='msg';m.textContent=r.text;out.append(h,m)}
    r.files.forEach(f=>{const a=document.createElement('a');a.className='btn wide';a.textContent=`Download ${f.name} (${fmt(f.size)})`;a.href=`/api/jobs/${job}/download/decoded/${encodeURIComponent(f.name)}`;out.append(a)});
    if(r.text===null&&!r.files.length&&r.integrity_ok)out.append('No content found.');
    log('Decoded',wav.name,r.integrity_ok);toast('Extraction complete.');
  }catch(err){out.innerHTML='';const d=document.createElement('div');d.className='bad';d.textContent=err.message;out.append(d);pb.hidden=true;log('Decode',wav.name,false)}
  finally{btn.disabled=false}};
