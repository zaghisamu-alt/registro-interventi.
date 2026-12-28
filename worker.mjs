// Accesso aziendale Tralli. Configurare TRALLI_PASSWORD come Secret di Cloudflare.
// Nessuna password nel repository. L'archivio cifrato rimane sul dispositivo.
const COOKIE = '__Host-tralli_session';
const TTL = 12 * 60 * 60;
const CSRF_COOKIE = '__Host-tralli_form';
const CSRF_TTL = 15 * 60;
const enc = new TextEncoder();
const paths = new Set(['/','/index.html','/manifest.webmanifest','/icon-192.png','/icon-512.png','/sw.js']);
const b64 = a => btoa(String.fromCharCode(...new Uint8Array(a))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/g,'');
const unb64 = s => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')), c=>c.charCodeAt(0));
const now = () => Math.floor(Date.now()/1000);
function headers(extra={}) {
  return new Headers({'Cache-Control':'private, no-store, max-age=0','Pragma':'no-cache','Vary':'Cookie','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY',...extra});
}
function reply(body,status=200,extra={}) {
  return new Response(body,{status,headers:headers({'Content-Type':'text/plain; charset=utf-8',...extra})});
}
function redirect(to,cookie) {
  return new Response(null,{status:303,headers:headers({'Location':to,...(cookie?{'Set-Cookie':cookie}:{})})});
}
function cookie(token,age=TTL) {
  return COOKIE+'='+token+'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age='+age;
}
function readCookie(req,name) {
  const values=(req.headers.get('Cookie')||'').split(';').map(x=>x.trim()).filter(x=>x.startsWith(name+'='));
  return values.length===1?values[0].slice(name.length+1):'';
}
function formToken(req){
  const token=readCookie(req,CSRF_COOKIE);
  return /^[A-Za-z0-9_-]{32}$/.test(token)?token:'';
}
function formPage(req,kind='login',message='',status=200,extra={}){
  const token=formToken(req)||b64(crypto.getRandomValues(new Uint8Array(24)));
  return page(kind,message,status,{'Referrer-Policy':'same-origin','Set-Cookie':CSRF_COOKIE+'='+token+'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age='+CSRF_TTL,...extra},token);
}
const LOGIN_SCRIPT = `<script>(()=>{const f=document.querySelector('form[action="/login"]');if(!f||!window.fetch)return;const field=f.querySelector('input[name=password]'),submit=f.querySelector('button'),status=document.createElement('p');status.setAttribute('role','status');f.append(status);let busy=false;f.addEventListener('submit',async e=>{e.preventDefault();if(busy)return;busy=true;submit.disabled=true;let password=field.value;status.textContent='Verifica accesso…';try{const body=new URLSearchParams(new FormData(f));field.value='';const res=await fetch('/login',{method:'POST',credentials:'same-origin',cache:'no-store',body});if(res.ok&&res.headers.get('X-Tralli-Shell')==='1'){const html=await res.text();if(!html.includes('tralli-single-login-v1')){password='';location.replace('/');return;}history.replaceState(null,'','/');document.open();let handoff=password;password='';const expires=Date.now()+60000;Object.defineProperty(window,'__tralliConsumeLogin',{configurable:true,value:()=>{const value=Date.now()<expires?handoff:'';handoff='';delete window.__tralliConsumeLogin;return value;}});setTimeout(()=>{handoff='';delete window.__tralliConsumeLogin;},60000);document.write(html);document.close();return;}const text=await res.text();const doc=new DOMParser().parseFromString(text,'text/html');const token=doc.querySelector('input[name=csrf]');if(token)f.querySelector('input[name=csrf]').value=token.value;const err=doc.querySelector('[role=alert]');status.textContent=err?.textContent||(res.status===429?'Troppi tentativi. Riprova tra un minuto.':'Accesso non riuscito. Riprova.');}catch{status.textContent='Connessione non disponibile. Riprova.';}finally{password='';busy=false;submit.disabled=false;}});})();</script>`;
function page(kind='login',message='',status=200,extra={},token='') {
  const title=kind==='logout'?'Uscita dal registro':kind==='closed'?'Registro non disponibile':'Accesso aziendale';
  const hidden='<input type="hidden" name="csrf" value="'+token+'">';
  const form=kind==='closed'?'':kind==='logout'?'<form method="post" action="/logout">'+hidden+'<button type="submit">Esci dal sito</button></form><a href="/">Torna al registro</a>':'<form method="post" action="/login">'+hidden+'<label for="password">Password aziendale</label><input id="password" name="password" type="password" autocomplete="current-password" maxlength="200" required><button type="submit">Accedi al registro</button></form>';
  return reply('<!doctype html><html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="theme-color" content="#202328"><title>'+title+' · Tralli Impianti</title><style> *{box-sizing:border-box}body{margin:0;background:#f1f3f5;color:#202328;font:16px system-ui,sans-serif;min-height:100vh;display:grid;place-items:center;padding:24px}main{max-width:420px;width:100%;padding:32px;background:white;border-radius:22px;border:1px solid #dfe3e7;box-shadow:0 12px 40px #18202b12}.brand{font-weight:850;font-size:19px;letter-spacing:.04em;color:#202328}.brand span{color:#c6382c}.bolt{display:grid;place-items:center;width:54px;height:54px;border-radius:16px;background:#202328;color:#ffd164;font-size:28px;margin-bottom:22px}h1{font-size:26px;margin:12px 0}p{color:#5d6470;line-height:1.55}.message{color:#9e342b}label{display:block;font-weight:650;margin-top:24px;margin-bottom:8px}input,button{width:100%;border-radius:11px;padding:14px;font:inherit}input{border:1px solid #b6bec7}button{border:0;background:#b92e28;color:white;font-weight:750;margin:16px 0 8px;cursor:pointer}a{color:#b92e28}</style></head><body><main><div class="bolt" aria-hidden="true">⚡</div><div class="brand">TRALLI <span>IMPIANTI</span></div><h1>'+title+'</h1><p>'+(kind==='logout'?'L’archivio locale resterà sul dispositivo. Per accedere nuovamente al sito servirà la password aziendale.':kind==='closed'?'Contatta l’amministratore. L’app è bloccata.':'Registro interventi riservato ai collaboratori autorizzati.')+'</p>'+(message?'<p role="alert" class="message">'+message+'</p>':'')+form+'</main>'+(kind==='login'?LOGIN_SCRIPT:'')+'</body></html>',status,{'Content-Type':'text/html; charset=utf-8','Content-Security-Policy':"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; media-src 'self' blob:; connect-src 'self'; worker-src 'self' blob:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",...extra});
}
async function key(secret,origin) {
  return crypto.subtle.importKey('raw',enc.encode('tralli.session.v1\0'+secret+'\0'+origin),{name:'HMAC',hash:'SHA-256'},false,['sign','verify']);
}
async function issue(secret,origin) {
  const data='v1.'+(now()+TTL)+'.'+b64(crypto.getRandomValues(new Uint8Array(18)));
  return data+'.'+b64(await crypto.subtle.sign('HMAC',await key(secret,origin),enc.encode(data)));
}
async function authenticated(request,secret,origin,cookieName=COOKIE) {
  const entries=(request.headers.get('Cookie')||'').split(';').map(x=>x.trim()).filter(x=>x.startsWith(cookieName+'='));
  if(entries.length!==1)return false;
  const token=entries[0].slice(cookieName.length+1);
  if(!/^v1\.\d{10}\.([A-Za-z0-9_-]{24})\.([A-Za-z0-9_-]{43})$/.test(token))return false;
  const [v,exp,nonce,sig]=token.split('.');
  if(+exp<=now()||+exp>now()+TTL+60)return false;
  try {const signature=unb64(sig);return b64(signature)===sig&&await crypto.subtle.verify('HMAC',await key(secret,origin),signature,enc.encode([v,exp,nonce].join('.')));} catch{return false;}
}
async function equals(a,b) {
  const [aHash,bHash]=await Promise.all([crypto.subtle.digest('SHA-256',enc.encode(a)),crypto.subtle.digest('SHA-256',enc.encode(b))]);
  const aa=new Uint8Array(aHash), bb=new Uint8Array(bHash);let difference=0;
  for(let i=0;i<32;i++)difference|=aa[i]^bb[i];
  return difference===0;
}
// Alcuni browser mobili omettono Origin. Il token del modulo deve comunque
// coincidere con il cookie HttpOnly generato dal server, anche se Origin è assente.
function allowedOrigin(req,origin){
  const sent=req.headers.get('Origin');
  return (!sent||sent==='null'||sent===origin)&&req.headers.get('Sec-Fetch-Site')!=='cross-site';
}
async function validFormToken(req,data) {
  const expected=formToken(req);
  return !!expected&&typeof data.csrf==='string'&&/^[A-Za-z0-9_-]{32}$/.test(data.csrf)&&await equals(expected,data.csrf);
}
async function readForm(req) {
  if(!/^application\/x-www-form-urlencoded(?:\s*;|$)/i.test(req.headers.get('Content-Type')||''))return {status:415};
  if(Number(req.headers.get('Content-Length')||0)>4096)return {status:413};
  if(!req.body)return {status:400};
  const reader=req.body.getReader(), chunks=[];let length=0;
  for(;;){const {done,value}=await reader.read();if(done)break;length+=value.length;if(length>4096){await reader.cancel();return {status:413};}chunks.push(value);}
  const data=new Uint8Array(length);let off=0;for(const chunk of chunks){data.set(chunk,off);off+=chunk.length;}
  const params=new URLSearchParams(new TextDecoder().decode(data));
  const passwords=params.getAll('password'), tokens=params.getAll('csrf');
  if(passwords.length>1||tokens.length>1||(passwords[0]||'').length>200)return {status:400};
  return {password:passwords[0],csrf:tokens[0]};
}
// Offline: solo il guscio applicativo dopo un accesso riuscito. I dati non passano dal Worker.
// Una risposta online che nega l'accesso non viene mai sostituita da una copia in cache.
const SW = `const CACHE='tralli-private-shell-v3';
const ASSETS=['/manifest.webmanifest','/icon-192.png','/icon-512.png'];
const shell=r=>r.ok&&r.headers.get('X-Tralli-Shell')==='1';
const asset=r=>r.ok&&r.headers.get('X-Tralli-Asset')==='1';
const clear=()=>caches.delete(CACHE);
self.addEventListener('install',event=>event.waitUntil((async()=>{
 const r=await fetch('/',{credentials:'same-origin',cache:'no-store'});if(!shell(r))throw new Error('Accesso richiesto');
 const c=await caches.open(CACHE);await c.put('/',r);
 await Promise.all(ASSETS.map(async p=>{try{const a=await fetch(p,{credentials:'same-origin',cache:'no-store'});if(asset(a))await c.put(p,a);}catch{}}));await self.skipWaiting();
})()));
self.addEventListener('activate',event=>event.waitUntil((async()=>{for(const k of await caches.keys())if(k.startsWith('tralli-')&&k!==CACHE)await caches.delete(k);await self.clients.claim();})()));
self.addEventListener('fetch',event=>{const r=event.request,u=new URL(r.url);if(u.origin!==self.location.origin)return;
 if(r.method==='POST'&&u.pathname==='/logout'){event.respondWith((async()=>{const res=await fetch(r);if(res.ok||res.type==='opaqueredirect'||res.status===303)await clear();return res;})());return;}
 if(r.method!=='GET')return;
 const nav=r.mode==='navigate'&&(u.pathname==='/'||u.pathname==='/index.html');
 if(!nav&&!ASSETS.includes(u.pathname))return;
 event.respondWith((async()=>{try{const res=await fetch(r);if(nav?shell(res):asset(res)){try{await (await caches.open(CACHE)).put(nav?'/':u.pathname,res.clone());}catch{}}else if(nav&&(res.type==='opaqueredirect'||res.redirected||res.status===401||res.status===403||res.status===503)){await clear();}return res;}catch{return (await caches.match(nav?'/':u.pathname))||new Response('Collegati a Internet per accedere al registro.',{status:503,headers:{'Content-Type':'text/plain; charset=utf-8'}});}})());
});
`;
export default {
  async fetch(req,env) {
    try {
      const url=new URL(req.url),p=url.pathname,secret=env.TRALLI_PASSWORD;
      if(url.protocol!=='https:')return reply('HTTPS richiesto',403);
      if(typeof secret!=='string')return page('closed','Accesso non configurato. Codice A01.',503);
      if(secret.length<16||secret.length>200)return page('closed','Accesso non configurato. Codice A02.',503);
      if(!env.ASSETS)return page('closed','Accesso non configurato. Codice A03.',503);
      if(!env.LOGIN_LIMITER)return page('closed','Accesso non configurato. Codice A04.',503);
      const auth=await authenticated(req,secret,url.origin);
      if(p==='/office'||p.startsWith('/office/')||p.startsWith('/api/office/')||p.startsWith('/api/employee/'))return cloudRoute(req,env,url,auth);
      if(p==='/login'){
        if(req.method==='GET'||req.method==='HEAD')return auth&&url.searchParams.get('again')!=='1'?redirect('/'):formPage(req);
        if(req.method!=='POST')return reply('Metodo non consentito',405);
        if(!allowedOrigin(req,url.origin))return reply('Richiesta non consentita',403);
        const limit=await env.LOGIN_LIMITER.limit({key:(req.headers.get('CF-Connecting-IP')||'unknown').slice(0,100)});
        if(!limit.success)return formPage(req,'login','Troppi tentativi. Riprova tra un minuto.',429,{'Retry-After':'60'});
        const data=await readForm(req);
        if(data.status)return reply('Richiesta non valida',data.status);
        if(!await validFormToken(req,data))return formPage(req,'login','Sessione del modulo non valida. Inserisci nuovamente la password.',403);
        if(typeof data.password!=='string')return formPage(req,'login','Inserisci la password.',400);
        if(!await equals(data.password,secret))return formPage(req,'login','Password non corretta.',401);
        return redirect('/',cookie(await issue(secret,url.origin)));
      }
      if(p==='/logout'){
        if(req.method==='GET'||req.method==='HEAD')return auth?formPage(req,'logout'):redirect('/login');
        if(req.method!=='POST')return reply('Metodo non consentito',405);
        if(!allowedOrigin(req,url.origin))return reply('Richiesta non consentita',403);
        const data=await readForm(req);
        if(data.status)return reply('Richiesta non valida',data.status);
        if(!await validFormToken(req,data))return formPage(req,'logout','Sessione del modulo non valida. Riprova.',403);
        return redirect('/login',cookie('',0));
      }
      if(!paths.has(p))return reply('Non trovato',404);
      if(req.method!=='GET'&&req.method!=='HEAD')return reply('Metodo non consentito',405);
      const html=p==='/'||p==='/index.html';
      if(!auth)return html?redirect('/login'):reply('Accesso richiesto',401);
      if(p==='/sw.js')return reply(req.method==='HEAD'?null:SW,200,{'Content-Type':'application/javascript; charset=utf-8','Service-Worker-Allowed':'/'});
      const target=new URL(html?'/index.html':p,url.origin);
      const res=await env.ASSETS.fetch(new Request(target,{method:req.method}));
      const h=new Headers(res.headers);
      for(const [k,v] of headers())h.set(k,v);
      h.delete('X-Tralli-Shell');h.delete('X-Tralli-Asset');
      const isShell=html&&res.status===200&&(h.get('Content-Type')||'').includes('text/html');
      if(isShell)h.set('X-Tralli-Shell','1');
      else if(!html&&res.status===200)h.set('X-Tralli-Asset','1');
      let result=new Response(res.body,{status:res.status,statusText:res.statusText,headers:h});
      if(isShell&&req.method==='GET'&&typeof HTMLRewriter!=='undefined'){
        result=new HTMLRewriter().on('head',{element(el){el.append('<meta name="tralli-company-mode" content="1">',{html:true});}}).on('#offline-state',{element(el){el.after('<p class="muted"><a href="/logout">Esci dal sito protetto</a></p>',{html:true});}}).on('body',{element(el){el.append('<script>'+SYNC_JS+'</script>',{html:true});}}).transform(result);
      }
      return result;
    } catch {return page('closed','Errore temporaneo. Riprova più tardi.',503);}
  }
};

const OFFICE_CSS=":root{color-scheme:light;--red:#bd1731;--ink:#25272d;--line:#e4e6eb;--bg:#f4f5f7}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,Arial,sans-serif}main{max-width:1080px;margin:auto;padding:20px}header{background:#fff;border-bottom:1px solid var(--line);padding:16px 22px;display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}.brand{font-weight:850;letter-spacing:.07em;color:#20242a}.brand b{color:var(--red)}h1{font-size:clamp(25px,4vw,36px);line-height:1.15;margin:12px 0}h2{font-size:20px;margin:0 0 15px}p{margin:8px 0}button,input,select{font:inherit;border:1px solid #d5d8de;border-radius:10px;padding:10px 12px}input{background:#fff;min-width:0}button{background:var(--red);color:white;cursor:pointer;font-weight:650;border-color:var(--red)}button.secondary{color:var(--ink);background:#fff;border-color:#d5d8de}button:disabled{opacity:.5;cursor:default}a{color:var(--red)}section,.login{background:#fff;border:1px solid var(--line);border-radius:18px;padding:20px;margin:15px 0;box-shadow:0 4px 20px #20242a06}.login{margin:12vh auto;max-width:440px;padding:28px}label{display:block;font-weight:650;margin-bottom:12px}label input{display:block;width:100%;margin:7px 0}.login button{width:100%}.row{display:flex;gap:9px;flex-wrap:wrap;align-items:center}.row>input{flex:1}.muted{color:#636875;font-size:13px}.report,.staff{border-top:1px solid var(--line);padding:14px 0;display:flex;gap:12px;justify-content:space-between;align-items:center}.report strong{display:block;font-size:16px}.pill{font-size:12px;color:#8f1432;background:#fae8ec;border-radius:20px;padding:4px 9px}.code{background:#f9e9ee;margin:10px 0;padding:14px;border-radius:10px;overflow-wrap:anywhere;user-select:all;font:600 16px ui-monospace,monospace}.desc{white-space:pre-wrap;overflow-wrap:anywhere}.images{display:flex;gap:12px;flex-wrap:wrap}.images img{width:min(230px,100%);object-fit:contain;max-height:230px;border:1px solid var(--line);border-radius:8px}.signature{max-width:100%;max-height:200px;border:1px solid var(--line)}.status{padding:10px 12px;background:#fff3dd;border-radius:10px;margin:10px 0;white-space:pre-wrap}#detail[hidden], [hidden]{display:none!important}.tablewrap{overflow:auto}table{width:100%;border-collapse:collapse;font-size:14px}td,th{padding:9px;border-bottom:1px solid var(--line);text-align:left}th{background:#f4f5f7}small{color:#646870}@media(min-width:850px){.layout{display:grid;grid-template-columns: minmax(0,2fr) minmax(280px,1fr);gap:18px}}@media(max-width:500px){main{padding:12px}section{padding:15px}.staff,.report{align-items:flex-start;flex-wrap:wrap}.login{margin:10vh 12px}}\n";
const SYNC_JS="(()=>{\n if(!document.querySelector('meta[name=\"tralli-cloud-sync-v1\"]'))return;\n const enc=new TextEncoder(),CHUNK=262144,MAX=12*1024*1024;\n const newID=()=>crypto.randomUUID?.()||Array.from(crypto.getRandomValues(new Uint8Array(16)),b=>b.toString(16).padStart(2,'0')).join('');\n let panel,status,code,pair,send,history,busy=false,initialized=false,onlineIdentity=null,lastMessage='';\n const q=()=>Array.isArray(dati.cloudOutbox)?dati.cloudOutbox:[];\n const ready=()=>document.getElementById('app-shell')&&!document.getElementById('app-shell').hidden;\n const el=(tag,txt)=>{const a=document.createElement(tag);if(txt)a.textContent=txt;return a;};\n const digest=async bytes=>btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/g,'');\n async function api(path,body,method=body===undefined?'GET':'POST'){\n  const opt={method,credentials:'same-origin',cache:'no-store',headers:{'X-Tralli-Request':'1'}};\n  if(body!==undefined){opt.headers['Content-Type']=method==='PUT'?'application/octet-stream':'application/json';opt.body=method==='PUT'?body:JSON.stringify(body);}\n  const r=await fetch('/api/employee/'+path,opt);let j;try{j=await r.json();}catch{throw Error('Risposta del server non valida.');}\n  if(!r.ok)throw Object.assign(Error(j.error||'Errore di sincronizzazione.'),{status:r.status});return j;\n }\n function update(message){\n  if(message!==undefined)lastMessage=message;\n  if(!panel||!ready())return;\n  const n=q().length,owner=dati.cloudOwner;\n  status.textContent=(onlineIdentity?.name||owner?.name||'Telefono da autorizzare')+' · '+n+' in attesa. '+lastMessage;\n  pair.hidden=!!onlineIdentity;code.hidden=!!onlineIdentity;pair.disabled=busy;send.disabled=busy;history.disabled=busy||!onlineIdentity;\n }\n async function persist(next){\n  ArchivioPrivato.queue(JSON.stringify(next));dati=next;await ArchivioPrivato.flush();\n }\n function makeJob(report,owner,revision=Date.now()){\n  const original=Date.parse(report.salvatoIl||report.data);\n  return {jobId:newID(),localId:String(report.id),owner:owner?.id||null,originalCreatedAt:Number.isFinite(original)?Math.min(original,revision):revision,revisionAt:revision,report:JSON.parse(JSON.stringify(report))};\n }\n function enqueue(next,report){\n  const owner=next.cloudOwner;const existing=Array.isArray(next.cloudOutbox)?next.cloudOutbox:[];\n  // Versioni in attesa: conservare anche quella eventualmente in corso di trasmissione.\n  next.cloudOutbox=existing.filter(j=>j.localId!==String(report.id)||j.started||j.owner!==(owner?.id||null)).concat(makeJob(report,owner));\n }\n async function identify(res){\n  if(!res.registered){onlineIdentity=null;return false;}\n  onlineIdentity=null;\n  if(dati.cloudOwner&&dati.cloudOwner.id!==res.id){throw Error('Il telefono appartiene a un altro dipendente. Contatta l’ufficio; nessun dato è stato inviato.');}\n  onlineIdentity={id:res.id,name:res.name};\n  if(!dati.cloudOwner||dati.cloudOwner.name!==res.name||q().some(j=>!j.owner))await persist({...dati,cloudOwner:onlineIdentity,cloudOutbox:q().map(j=>j.owner?j:{...j,owner:res.id})});\n  return true;\n }\n async function transmit(job){\n  if(job.owner&&job.owner!==onlineIdentity.id)throw Error('Bollettino di un altro dipendente: invio bloccato.');\n  const bytes=enc.encode(JSON.stringify(job.report));if(bytes.length>MAX)throw Error('Bollettino oltre 12 MB: resta salvato qui. Condividi il PDF manualmente con l’ufficio.');\n  const r=job.report,parts=Math.ceil(bytes.length/CHUNK);\n  const a=await api('begin',{jobId:job.jobId,localId:job.localId,originalCreatedAt:job.originalCreatedAt,revisionAt:job.revisionAt,date:r.dataIntervento||String(r.data||'').slice(0,10),hash:await digest(bytes),totalBytes:bytes.length,parts,summary:{cliente:r.cliente,cantiere:r.cantiere,numero:r.numero,stato:r.stato,ms:r.ms}});\n  if(a.state!=='done'){\n   for(let p=0;p<parts;p++){update('Invio '+(r.numero||'bollettino')+' · '+Math.round(p/parts*100)+'%');await api('part?upload='+encodeURIComponent(job.jobId)+'&part='+p,bytes.slice(p*CHUNK,(p+1)*CHUNK),'PUT');}\n   const c=await api('commit',{jobId:job.jobId});if(!c.ok)throw Error('Conferma mancante.');\n  }\n  // Nessuna cancellazione dello storico: solo la copia in coda, dopo conferma server.\n  await persist({...dati,cloudOutbox:q().filter(x=>x.jobId!==job.jobId),cloudSent:{...(dati.cloudSent||{}),[job.localId]:job.revisionAt}});\n }\n async function kick(){\n  if(!ready()||busy)return;busy=true;update('Verifica collegamento…');\n  try{\n   if(!navigator.onLine){update('Offline · invio al ritorno della rete.');return;}\n   if(!await identify(await api('status'))){update('Chiedi all’ufficio il codice del telefono.');return;}\n   if(!q().length){update('Tutto sincronizzato.');return;}\n   // Prima salvare la coda in archivio cifrato, poi inviare.\n   await ArchivioPrivato.flush();\n   let failure='';\n   for(const job of q().slice()){\n    if(!q().some(j=>j.jobId===job.jobId))continue;\n    try{if(!job.started)await persist({...dati,cloudOutbox:q().map(j=>j.jobId===job.jobId?{...j,started:true}:j)});await transmit(job);}\n    catch(e){failure=e.message;if(e.status===401||e.status===403||!navigator.onLine||e instanceof TypeError)break;}\n   }\n   update(failure?failure:(q().length?'Altri invii in attesa.':'✓ Tutti i bollettini ricevuti dall’ufficio.'));\n  }catch(e){update(e.message||'Rete non disponibile; dati conservati.');}\n  finally{busy=false;update();}\n }\n function button(txt,fn){const b=el('button',txt);b.type='button';b.onclick=fn;return b;}\n function init(){\n  if(initialized||!ready())return;initialized=true;\n  panel=el('section');panel.dataset.page='home';panel.className='academy-page';panel.style.cssText='padding:18px;border:1px solid rgba(220,65,75,.38);border-radius:16px;margin:12px 0';\n  if(!document.querySelector('.app-nav button[data-nav=\"home\"][aria-current=\"page\"]'))panel.hidden=true;\n  panel.append(el('h2','☁ Registro condiviso'));\n  status=el('p');status.setAttribute('role','status');panel.append(status);\n  code=el('input');code.placeholder='Codice monouso dell’ufficio';code.autocomplete='off';code.maxLength=24;code.style.cssText='width:100%;margin-bottom:8px';panel.append(code);\n  pair=button('Autorizza telefono',async()=>{\n   if(busy)return;busy=true;update('Autorizzazione…');\n   try{\n    if(dati.cloudOwner&&onlineIdentity?.id!==dati.cloudOwner.id&&!confirm('Se riassoci il telefono, usa un codice dello stesso dipendente. Il registro non invierà dati a un altro dipendente. Continuare?'))return;\n    if(await identify(await api('enroll',{code:code.value.trim()}))){code.value='';update('Telefono autorizzato.');}\n   }catch(e){update(e.message);}finally{busy=false;update();}if(onlineIdentity)void kick();\n  });\n  send=button('Sincronizza adesso',kick);\n  history=button('Invia storico già salvato',async()=>{\n   if(busy||!onlineIdentity)return;\n   const pending=new Set(q().map(x=>x.localId));const old=dati.storico.filter(r=>!pending.has(String(r.id))&&!dati.cloudSent?.[r.id]);\n   if(!old.length){update('Nessun vecchio bollettino da inviare.');return;}\n   if(!confirm('Inviare '+old.length+' bollettini del tuo archivio all’ufficio, comprese foto e firme?'))return;\n   busy=true;update('Preparazione storico…');try{\n    await persist({...dati,cloudOutbox:q().concat(old.map(r=>makeJob(r,onlineIdentity)))});\n   }catch(e){update('Salvataggio coda non riuscito: '+e.message);}finally{busy=false;update();}void kick();\n  });\n  for(const b of [pair,send,history]){b.style.cssText='margin:5px 5px 5px 0';panel.append(b);}\n  panel.append(el('p','I bollettini nuovi vengono inviati in automatico. La cancellazione dal telefono non cancella la copia ricevuta dall’ufficio.'));\n  const anchor=document.querySelector('.academy-home');if(anchor)anchor.after(panel);else document.getElementById('app-shell').prepend(panel);\n  update('Collegamento in corso…');void kick();\n }\n window.TralliSync={enqueue,kick};\n const shell=document.getElementById('app-shell');\n if(shell){new MutationObserver(init).observe(shell,{attributes:true,attributeFilter:['hidden']});init();}\n window.addEventListener('online',()=>void kick());document.addEventListener('visibilitychange',()=>{if(!document.hidden&&ready()&&q().length)void kick();});\n setInterval(()=>{if(ready()&&!document.hidden&&q().length)void kick();},60000);\n})();\n";
const OFFICE_HTML="<!doctype html><html lang=\"it\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Tralli Impianti · Ufficio</title><style>:root{color-scheme:light;--red:#bd1731;--ink:#25272d;--line:#e4e6eb;--bg:#f4f5f7}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,Arial,sans-serif}main{max-width:1080px;margin:auto;padding:20px}header{background:#fff;border-bottom:1px solid var(--line);padding:16px 22px;display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}.brand{font-weight:850;letter-spacing:.07em;color:#20242a}.brand b{color:var(--red)}h1{font-size:clamp(25px,4vw,36px);line-height:1.15;margin:12px 0}h2{font-size:20px;margin:0 0 15px}p{margin:8px 0}button,input,select{font:inherit;border:1px solid #d5d8de;border-radius:10px;padding:10px 12px}input{background:#fff;min-width:0}button{background:var(--red);color:white;cursor:pointer;font-weight:650;border-color:var(--red)}button.secondary{color:var(--ink);background:#fff;border-color:#d5d8de}button:disabled{opacity:.5;cursor:default}a{color:var(--red)}section,.login{background:#fff;border:1px solid var(--line);border-radius:18px;padding:20px;margin:15px 0;box-shadow:0 4px 20px #20242a06}.login{margin:12vh auto;max-width:440px;padding:28px}label{display:block;font-weight:650;margin-bottom:12px}label input{display:block;width:100%;margin:7px 0}.login button{width:100%}.row{display:flex;gap:9px;flex-wrap:wrap;align-items:center}.row>input{flex:1}.muted{color:#636875;font-size:13px}.report,.staff{border-top:1px solid var(--line);padding:14px 0;display:flex;gap:12px;justify-content:space-between;align-items:center}.report strong{display:block;font-size:16px}.pill{font-size:12px;color:#8f1432;background:#fae8ec;border-radius:20px;padding:4px 9px}.code{background:#f9e9ee;margin:10px 0;padding:14px;border-radius:10px;overflow-wrap:anywhere;user-select:all;font:600 16px ui-monospace,monospace}.desc{white-space:pre-wrap;overflow-wrap:anywhere}.images{display:flex;gap:12px;flex-wrap:wrap}.images img{width:min(230px,100%);object-fit:contain;max-height:230px;border:1px solid var(--line);border-radius:8px}.signature{max-width:100%;max-height:200px;border:1px solid var(--line)}.status{padding:10px 12px;background:#fff3dd;border-radius:10px;margin:10px 0;white-space:pre-wrap}#detail[hidden], [hidden]{display:none!important}.tablewrap{overflow:auto}table{width:100%;border-collapse:collapse;font-size:14px}td,th{padding:9px;border-bottom:1px solid var(--line);text-align:left}th{background:#f4f5f7}small{color:#646870}@media(min-width:850px){.layout{display:grid;grid-template-columns: minmax(0,2fr) minmax(280px,1fr);gap:18px}}@media(max-width:500px){main{padding:12px}section{padding:15px}.staff,.report{align-items:flex-start;flex-wrap:wrap}.login{margin:10vh 12px}}\n</style></head>\n<body><header><div class=\"brand\">⚡ TRALLI <b>IMPIANTI</b> · Ufficio</div><div class=\"row\"><button id=\"refresh\" class=\"secondary\">Aggiorna</button><button id=\"logout\" class=\"secondary\">Esci</button></div></header>\n<main><h1>Registro aziendale</h1><p class=\"muted\">Bollettini ricevuti dai telefoni autorizzati.</p><div id=\"status\" role=\"status\" class=\"status\" hidden></div><button id=\"setup\">Attiva archivio</button>\n<div class=\"layout\"><div><section><h2>Interventi ricevuti</h2><label>Cerca nella pagina<input id=\"search\" placeholder=\"Cliente, cantiere, dipendente o numero\"></label><div id=\"reports\"></div><div class=\"row\"><button id=\"previous\" class=\"secondary\">Indietro</button><span id=\"page\"></span><button id=\"next\" class=\"secondary\">Avanti</button></div></section></div>\n<div><section><h2>Dipendenti e telefoni</h2><label>Nome del dipendente<input id=\"name\" maxlength=\"100\" placeholder=\"Nome e cognome\"></label><button id=\"new-staff\">Crea codice</button><div id=\"invite-code\" class=\"code\" hidden></div><div id=\"invite-info\" hidden><button id=\"copy\" class=\"secondary\">Copia codice</button><p class=\"muted\">Monouso, valido 24 ore. Consegnalo personalmente al dipendente.</p></div><div id=\"staff-list\"></div></section></div></div>\n<section id=\"detail\" hidden><div class=\"row\"><button id=\"pdf\">Scarica PDF</button><button id=\"close\" class=\"secondary\">Chiudi</button></div><div id=\"detail-body\"></div></section></main>\n<script>(()=>{\n const $=id=>document.getElementById(id), E=(tag,text='')=>{const x=document.createElement(tag);x.textContent=text;return x;};\n let page=0,more=false,rows=[],pdf=null,selected=null;\n const fmt=t=>new Date(t).toLocaleString('it-IT',{timeZone:'Europe/Rome'});\n const clock=ms=>{const m=Math.round((Number(ms)||0)/60000);return Math.floor(m/60)+' h '+(m%60)+' min';};\n const safeImg=s=>typeof s==='string'&&/^data:image\\/(?:jpeg|png|webp);base64,[A-Za-z0-9+/=\\s]+$/.test(s);\n function status(msg){$('status').textContent=msg;$('status').hidden=!msg;}\n function btn(label,fn,secondary=false){const b=E('button',label);if(secondary)b.className='secondary';b.onclick=async()=>{b.disabled=true;try{await fn();}catch(e){status(e.message);}finally{b.disabled=false;}};return b;}\n async function api(p,body,raw=false){\n  const r=await fetch('/api/office/'+p,{method:body===undefined?'GET':'POST',credentials:'same-origin',cache:'no-store',headers:{'X-Tralli-Request':'1',...(body===undefined?{}:{'Content-Type':'application/json'})},...(body===undefined?{}:{body:JSON.stringify(body)})});\n  if(!r.ok){let j={};try{j=await r.json();}catch{}if(r.status===401)location.assign('/office/login');throw Error(j.error||'Errore '+r.status);}\n  return raw?r.arrayBuffer():r.json();\n }\n async function invite(body){\n  const j=await api('invite',body);$('invite-code').hidden=false;$('invite-code').textContent=j.code;$('invite-info').hidden=false;\n  await loadStaff();return j;\n }\n async function loadStaff(){\n  const {staff}=await api('staff');$('staff-list').replaceChildren();\n  for(const s of staff){const row=E('div');row.className='staff';const info=E('div');info.append(E('strong',s.name),E('div',s.active?s.devices+' dispositivi':'Revocato'));row.append(info);\n   if(s.active){const actions=E('div');actions.className='row';actions.append(btn('Codice',()=>invite({id:s.id}),true),btn('Revoca',async()=>{if(confirm('Bloccare tutti i dispositivi di '+s.name+'? I bollettini rimangono in archivio.')){await api('revoke',{id:s.id});await loadStaff();}},true));row.append(actions);}$('staff-list').append(row);\n  }\n  if(!staff.length)$('staff-list').append(E('p','Nessun dipendente registrato.'));\n }\n function display(){\n  const search=$('search').value.toLowerCase().trim();const list=$('reports');list.replaceChildren();\n  for(const r of rows.filter(r=>[r.staff,r.date,r.summary.cliente,r.summary.numero,r.summary.cantiere,r.summary.stato].join(' ').toLowerCase().includes(search))){\n   const row=E('div');row.className='report';const info=E('div');info.append(E('strong',r.summary.cliente||'Cliente non specificato'),E('span',[r.date,r.staff,r.summary.numero,clock(r.summary.ms)].filter(Boolean).join(' · ')),E('div',r.summary.cantiere||''));const state=E('span',r.summary.stato||'');state.className='pill';info.append(state);row.append(info,btn('Apri',()=>openReport(r),true));list.append(row);\n  }\n  if(!list.children.length)list.append(E('p',search?'Nessun risultato in questa pagina.':'Nessun bollettino ricevuto.'));\n  $('page').textContent='Pagina '+(page+1);$('previous').disabled=page===0;$('next').disabled=!more;\n }\n async function loadReports(){const data=await api('reports?page='+page);rows=data.reports;more=data.more;display();}\n function download(blob,name){const u=URL.createObjectURL(blob),a=E('a');a.href=u;a.download=name;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),60000);}\n function safeName(s){return String(s||'bollettino').replace(/[^a-zA-Z0-9_-]/g,'-').slice(0,80);}\n async function getPdf(){\n  if(pdf)return pdf;\n  const res=await fetch('/office/source',{cache:'no-store',credentials:'same-origin'});if(!res.ok)throw Error('Motore PDF non disponibile.');\n  const html=await res.text(),doc=new DOMParser().parseFromString(html,'text/html'),scripts=[...doc.querySelectorAll('script')].map(x=>x.textContent),core=scripts.find(x=>x.includes('/* Calendar days')),engine=scripts.find(x=>x.includes('const GRAFICHE_FESTE'));\n  if(!core||!engine||!engine.includes('let pdfInCorso'))throw Error('Aggiorna index.html per il PDF originale.');\n  const cal=core.slice(core.indexOf('/* Calendar days'),core.indexOf('    const empty')),team=core.slice(core.indexOf('    function squadraDi'),core.indexOf('    function leggiSquadra')),time=core.slice(core.indexOf('    function orario'),core.indexOf('    function mostraTimer'));\n  const script=E('script');script.textContent='(()=>{'+cal+time+team+engine.slice(engine.indexOf('const GRAFICHE_FESTE'),engine.indexOf('let pdfInCorso'))+';window.TralliOfficePdf=creaRapportino;})();';document.head.append(script);script.remove();\n  if(typeof window.TralliOfficePdf!=='function')throw Error('Motore PDF non compatibile.');\n  pdf={create:window.TralliOfficePdf,logo:doc.querySelector('.logo img')?.getAttribute('src')||''};return pdf;\n }\n async function openReport(row){\n  status('Apertura bollettino…');const meta=await api('report?upload='+encodeURIComponent(row.id)),bytes=new Uint8Array(meta.totalBytes);let offset=0;\n  if(meta.totalBytes>12*1024*1024||meta.parts!==Math.ceil(meta.totalBytes/262144))throw Error('Dimensione non valida.');\n  for(let i=0;i<meta.parts;i++){const chunk=new Uint8Array(await api('part?upload='+encodeURIComponent(row.id)+'&part='+i,undefined,true));bytes.set(chunk,offset);offset+=chunk.length;}\n  const digest=btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/g,'');\n  if(offset!==meta.totalBytes||digest!==meta.hash)throw Error('Verifica integrità non riuscita.');\n  const r=JSON.parse(new TextDecoder().decode(bytes));selected=r;\n  const d=$('detail-body');d.replaceChildren();d.append(E('h2',r.cliente||'Bollettino'),E('p',[r.numero,row.date,row.staff,r.stato].filter(Boolean).join(' · ')),E('p','Ricevuto: '+fmt(row.received)),E('p','Cantiere: '+(r.cantiere||'—')+' · Tempo: '+clock(r.ms)));\n  const desc=E('p',String(r.lavoro||''));desc.className='desc';d.append(E('h3','Intervento'),desc);\n  function table(title,heads,records){d.append(E('h3',title));const wrap=E('div');wrap.className='tablewrap';const t=E('table'),h=E('tr');heads.forEach(hd=>h.append(E('th',hd)));t.append(h);for(const cells of records){const tr=E('tr');cells.forEach(c=>tr.append(E('td',String(c??''))));t.append(tr);}wrap.append(t);d.append(wrap);}\n  if(Array.isArray(r.squadra))table('Dipendenti',['Nome','Inizio','Fine','Pausa (min)'],r.squadra.slice(0,6).map(x=>[x.nome,x.inizio,x.fine,x.pausa]));\n  if(Array.isArray(r.materiali))table('Materiali',['Descrizione','Codice','Quantità','Unità'],r.materiali.map(x=>[x.nome,x.codice,x.quantita,x.unita]));\n  const images=E('div');images.className='images';for(const f of Array.isArray(r.foto)?r.foto:[]){if(safeImg(f.src)){const box=E('div'),im=E('img');im.src=f.src;im.alt=String(f.tipo||'Foto');box.append(im,E('div',im.alt));images.append(box);}}if(images.children.length)d.append(E('h3','Foto'),images);\n  if(safeImg(r.firma)){const signature=E('img');signature.src=r.firma;signature.alt='Firma cliente';signature.className='signature';d.append(E('h3','Firma'),signature);}\n  $('detail').hidden=false;$('detail').scrollIntoView({behavior:'smooth'});status('');\n }\n $('pdf').onclick=async()=>{if(!selected)return;$('pdf').disabled=true;try{status('Generazione del PDF originale…');const r=selected,p=await getPdf();download(await p.create(r,p.logo),'Rapportino-'+safeName(r.numero)+'.pdf');status('PDF preparato.');}catch(e){status(e.message);}finally{$('pdf').disabled=false;}};\n $('close').onclick=()=>{$('detail').hidden=true;$('detail-body').replaceChildren();selected=null;};\n $('new-staff').onclick=async()=>{const name=$('name').value.trim();if(!name)return;$('new-staff').disabled=true;try{await invite({name});$('name').value='';status('Codice creato. Comunicalo soltanto al dipendente.');}catch(e){status(e.message);}finally{$('new-staff').disabled=false;}};\n $('copy').onclick=async()=>{try{await navigator.clipboard.writeText($('invite-code').textContent);status('Codice copiato.');}catch{status('Seleziona e copia il codice manualmente.');}};\n $('search').oninput=display;$('previous').onclick=()=>{if(page>0){page--;loadReports().catch(e=>status(e.message));}};$('next').onclick=()=>{if(more){page++;loadReports().catch(e=>status(e.message));}};\n async function refresh(){status('Aggiornamento…');await Promise.all([loadStaff(),loadReports()]);status('');}\n $('refresh').onclick=()=>refresh().catch(e=>status(e.message));\n $('setup').onclick=async()=>{try{await api('setup',{});await refresh();$('setup').hidden=true;}catch(e){status(e.message);}};\n $('logout').onclick=()=>api('logout',{}).then(()=>location.assign('/office/login')).catch(e=>status(e.message));\n refresh().then(()=>$('setup').hidden=true).catch(e=>status(e.message+' Premi Attiva archivio soltanto alla prima configurazione.'));\n setInterval(()=>{if(!document.hidden&&$('setup').hidden&&$('detail').hidden&&page===0&&!$('search').value)loadReports().catch(()=>{});},60000);\n})();\n</script></body></html>\n";
// Tralli: archivio ufficio D1, dati cifrati lato server; coda locale separata.
const OFFICE_COOKIE='__Host-tralli_office', DEVICE_COOKIE='__Host-tralli_device';
const CHUNK=262144, MAX_REPORT=12*1024*1024, DAY=86400000;
const idOK=s=>typeof s==='string'&&/^[A-Za-z0-9_-]{1,120}$/.test(s);
const hashOK=s=>typeof s==='string'&&/^[A-Za-z0-9_-]{43}$/.test(s);
const randomToken=n=>b64(crypto.getRandomValues(new Uint8Array(n)));
const hash=async b=>b64(await crypto.subtle.digest('SHA-256',typeof b==='string'?enc.encode(b):b));
const cloudErr=(status,message)=>Object.assign(new Error(message),{status});
const json=(obj,status=200)=>reply(JSON.stringify(obj),status,{'Content-Type':'application/json; charset=utf-8'});
const dbq=(db,s,...args)=>db.prepare(s).bind(...args);
const first=(db,s,...a)=>dbq(db,s,...a).first();
const run=(db,s,...a)=>dbq(db,s,...a).run();
const all=async(db,s,...a)=>(await dbq(db,s,...a).all()).results;
const cookieFor=(name,value,age)=>name+'='+value+'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age='+age;
const schema=[
 'CREATE TABLE IF NOT EXISTS cloud_meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)',
 'CREATE TABLE IF NOT EXISTS staff (id TEXT PRIMARY KEY, name TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL)',
 'CREATE TABLE IF NOT EXISTS staff_invites (code_hash TEXT PRIMARY KEY, staff_id TEXT NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER, used_device TEXT)',
 'CREATE TABLE IF NOT EXISTS staff_devices (id TEXT PRIMARY KEY, staff_id TEXT NOT NULL, token_hash TEXT UNIQUE NOT NULL, created_at INTEGER NOT NULL)',
 'CREATE TABLE IF NOT EXISTS report_uploads (id TEXT PRIMARY KEY, staff_id TEXT NOT NULL, local_id TEXT NOT NULL, revision_at INTEGER NOT NULL, original_created_at INTEGER NOT NULL, report_date TEXT NOT NULL, content_hash TEXT NOT NULL, expected_parts INTEGER NOT NULL, total_bytes INTEGER NOT NULL, summary_iv TEXT NOT NULL, summary_cipher BLOB NOT NULL, created_at INTEGER NOT NULL, committed_at INTEGER)',
 'CREATE TABLE IF NOT EXISTS report_parts (upload_id TEXT NOT NULL, part_index INTEGER NOT NULL, plain_bytes INTEGER NOT NULL, digest TEXT NOT NULL, iv TEXT NOT NULL, payload BLOB NOT NULL, PRIMARY KEY(upload_id,part_index))',
 'CREATE TABLE IF NOT EXISTS reports (staff_id TEXT NOT NULL, local_id TEXT NOT NULL, current_upload_id TEXT NOT NULL, original_created_at INTEGER NOT NULL, revision_at INTEGER NOT NULL, received_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY(staff_id,local_id))',
 'CREATE INDEX IF NOT EXISTS reports_updated ON reports(updated_at DESC)',
 'CREATE INDEX IF NOT EXISTS devices_staff ON staff_devices(staff_id)',
 'CREATE INDEX IF NOT EXISTS uploads_staff ON report_uploads(staff_id,local_id)'
];
function cloudConfig(env){
 if(!env.DB)throw cloudErr(503,'Database non collegato (DB).');
 if(typeof env.TRALLI_OFFICE_PASSWORD!=='string'||env.TRALLI_OFFICE_PASSWORD.length<20||env.TRALLI_OFFICE_PASSWORD===env.TRALLI_PASSWORD)throw cloudErr(503,'Configurare il Secret TRALLI_OFFICE_PASSWORD (almeno 20 caratteri, diverso dalla password aziendale).');
 if(typeof env.TRALLI_DATA_KEY!=='string'||env.TRALLI_DATA_KEY.length<32||[env.TRALLI_PASSWORD,env.TRALLI_OFFICE_PASSWORD].includes(env.TRALLI_DATA_KEY))throw cloudErr(503,'Configurare il Secret TRALLI_DATA_KEY (almeno 32 caratteri casuali).');
}
async function cloudKey(env,setup=false){
 cloudConfig(env);const db=env.DB;
 const kid=await hash('tralli.key-check.v1\0'+env.TRALLI_DATA_KEY);
 if(setup){await db.batch(schema.map(s=>db.prepare(s)));await run(db,'INSERT OR IGNORE INTO cloud_meta(k,v) VALUES (?,?)','key_id',kid);}
 let row;try{row=await first(db,'SELECT v FROM cloud_meta WHERE k=?','key_id');}catch{throw cloudErr(503,'L’ufficio deve attivare l’archivio.');}
 if(!row||row.v!==kid)throw cloudErr(503,'Archivio non attivo o chiave cambiata. Non sostituire la chiave originale.');
 return crypto.subtle.importKey('raw',await crypto.subtle.digest('SHA-256',enc.encode('tralli.cloud.v1\0'+env.TRALLI_DATA_KEY)),{name:'AES-GCM'},false,['encrypt','decrypt']);
}
async function encryptCloud(k,bytes,aad){
 const iv=crypto.getRandomValues(new Uint8Array(12));const payload=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode(aad)},k,bytes);return {iv:b64(iv),payload};
}
async function decryptCloud(k,iv,payload,aad){
 return crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(iv),additionalData:enc.encode(aad)},k,payload instanceof ArrayBuffer?payload:new Uint8Array(payload));
}
async function limited(req,max){
 if(Number(req.headers.get('Content-Length')||0)>max)throw cloudErr(413,'File troppo grande.');
 if(!req.body)throw cloudErr(400,'Dati mancanti.');
 const reader=req.body.getReader(),out=new Uint8Array(max);let n=0;
 for(;;){const {done,value}=await reader.read();if(done)break;if(n+value.length>max){await reader.cancel();throw cloudErr(413,'File troppo grande.');}out.set(value,n);n+=value.length;}
 return out.slice(0,n);
}
async function readJson(req){
 if(!/^application\/json(?:\s*;|$)/i.test(req.headers.get('Content-Type')||''))throw cloudErr(415,'Formato non valido.');
 const bytes=await limited(req,16384);let o;try{o=JSON.parse(new TextDecoder().decode(bytes));}catch{throw cloudErr(400,'JSON non valido.');}
 if(!o||typeof o!=='object'||Array.isArray(o))throw cloudErr(400,'Dati non validi.');return o;
}
function mutation(req,url){if(!allowedOrigin(req,url.origin)||req.headers.get('X-Tralli-Request')!=='1')throw cloudErr(403,'Richiesta non consentita.');}
function officeLogin(req,message='',status=200){
 const token=formToken(req)||randomToken(24);
 return reply('<!doctype html><html lang="it"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Tralli · Ufficio</title><style>'+OFFICE_CSS+'</style><body><main class="login"><div class="brand">⚡ TRALLI <b>IMPIANTI</b></div><h1>Accesso ufficio</h1><p>Archivio aziendale riservato.</p><form action="/office/login" method="post"><label>Password ufficio<input type="password" name="password" autocomplete="current-password" required maxlength="200"></label><input type="hidden" name="csrf" value="'+token+'"><button>Accedi all’ufficio</button></form><p role="status">'+message+'</p><a href="/">Registro dipendenti</a></main></body></html>',status,{'Content-Type':'text/html; charset=utf-8','Referrer-Policy':'same-origin','Set-Cookie':cookieFor(CSRF_COOKIE,token,CSRF_TTL),'Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"});
}
async function officeAuth(req,env,url){
 return typeof env.TRALLI_OFFICE_PASSWORD==='string'&&env.TRALLI_OFFICE_PASSWORD.length>=20&&env.TRALLI_OFFICE_PASSWORD!==env.TRALLI_PASSWORD&&authenticated(req,env.TRALLI_OFFICE_PASSWORD,url.origin+'/office',OFFICE_COOKIE);
}
async function employeeDevice(req,db){
 const token=readCookie(req,DEVICE_COOKIE);if(!hashOK(token))return null;
 return first(db,'SELECT s.id,s.name,d.id AS device_id FROM staff_devices d JOIN staff s ON s.id=d.staff_id WHERE d.token_hash=? AND s.active=1',await hash(token));
}
async function employeeUpload(db,d,id){if(!idOK(id))throw cloudErr(400,'Identificativo non valido.');const r=await first(db,'SELECT * FROM report_uploads WHERE id=? AND staff_id=?',id,d.id);if(!r)throw cloudErr(404,'Invio non trovato.');return r;}
function bounded(s,n){return typeof s==='string'?s.slice(0,n):'';}
async function cloudRoute(req,env,url,companyAuth){
 const p=url.pathname,office=p.startsWith('/office')||p.startsWith('/api/office/'),api=p.startsWith('/api/');
 try{
  if(p==='/office/login'){
   if(req.method==='GET')return officeLogin(req);
   if(req.method!=='POST'||!allowedOrigin(req,url.origin))throw cloudErr(403,'Richiesta non consentita.');
   cloudConfig(env);
   const l=await env.LOGIN_LIMITER.limit({key:'office:'+((req.headers.get('CF-Connecting-IP')||'unknown').slice(0,100))});
   if(!l.success)return officeLogin(req,'Troppi tentativi. Riprova tra un minuto.',429);
   const data=await readForm(req);
   if(data.status||!await validFormToken(req,data)||typeof data.password!=='string'||!await equals(data.password,env.TRALLI_OFFICE_PASSWORD))return officeLogin(req,'Accesso non riuscito. Riprova.',401);
   return redirect('/office',cookieFor(OFFICE_COOKIE,await issue(env.TRALLI_OFFICE_PASSWORD,url.origin+'/office'),TTL));
  }
  if(office){
   if(!await officeAuth(req,env,url))return api?json({error:'Accedi all’ufficio.'},401):redirect('/office/login');
   if(p==='/office'&&req.method==='GET')return reply(OFFICE_HTML,200,{'Content-Type':'text/html; charset=utf-8','Content-Security-Policy':"default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"});
   if(p==='/office/source'&&req.method==='GET'){
    const r=await env.ASSETS.fetch(new Request(url.origin+'/index.html'));return reply(await r.text(),r.status,{'Content-Type':'text/plain; charset=utf-8'});
   }
   if(!['GET','POST'].includes(req.method))throw cloudErr(405,'Metodo non consentito.');
   if(req.method==='POST')mutation(req,url);
   if(p==='/api/office/logout'&&req.method==='POST')return reply(JSON.stringify({ok:true}),200,{'Content-Type':'application/json','Set-Cookie':cookieFor(OFFICE_COOKIE,'',0)});
   if(p==='/api/office/setup'&&req.method==='POST'){await cloudKey(env,true);return json({ok:true});}
   const k=await cloudKey(env),db=env.DB;
   if(p==='/api/office/staff'&&req.method==='GET')return json({staff:await all(db,'SELECT s.id,s.name,s.active,s.created_at,(SELECT COUNT(*) FROM staff_devices d WHERE d.staff_id=s.id) AS devices FROM staff s ORDER BY s.name LIMIT 200')});
   if(p==='/api/office/invite'&&req.method==='POST'){
    const body=await readJson(req);let staffId=body.id;
    if(staffId){if(!idOK(staffId)||!await first(db,'SELECT id FROM staff WHERE id=? AND active=1',staffId))throw cloudErr(404,'Dipendente non attivo.');}
    else{const name=bounded(body.name,100).trim();if(!name)throw cloudErr(400,'Inserisci il nome.');staffId=crypto.randomUUID();await run(db,'INSERT INTO staff(id,name,created_at) VALUES (?,?,?)',staffId,name,Date.now());}
    const code=randomToken(18);await run(db,'INSERT INTO staff_invites(code_hash,staff_id,expires_at) VALUES (?,?,?)',await hash(code),staffId,Date.now()+DAY);return json({code,staffId});
   }
   if(p==='/api/office/revoke'&&req.method==='POST'){const {id}=await readJson(req);if(!idOK(id))throw cloudErr(400,'Identificativo non valido.');await run(db,'UPDATE staff SET active=0 WHERE id=?',id);return json({ok:true});}
   if(p==='/api/office/reports'&&req.method==='GET'){
    const page=Math.max(0,Math.min(10000,Number.parseInt(url.searchParams.get('page')||'0',10)||0));
    const rows=await all(db,'SELECT r.*,u.report_date,u.summary_iv,u.summary_cipher,s.name FROM reports r JOIN report_uploads u ON u.id=r.current_upload_id JOIN staff s ON s.id=r.staff_id ORDER BY r.updated_at DESC,r.current_upload_id LIMIT 21 OFFSET ?',page*20);
    const reports=await Promise.all(rows.slice(0,20).map(async r=>({id:r.current_upload_id,staff:r.name,date:r.report_date,received:r.received_at,updated:r.updated_at,summary:JSON.parse(new TextDecoder().decode(await decryptCloud(k,r.summary_iv,r.summary_cipher,r.current_upload_id+':summary')))})));
    return json({reports,more:rows.length>20});
   }
   if(['/api/office/report','/api/office/part'].includes(p)&&req.method==='GET'){
    const id=url.searchParams.get('upload');if(!idOK(id))throw cloudErr(400,'Identificativo non valido.');
    const r=await first(db,'SELECT expected_parts,total_bytes,content_hash FROM report_uploads WHERE id=? AND committed_at IS NOT NULL',id);
    if(!r)throw cloudErr(404,'Bollettino non trovato.');
    if(p.endsWith('/report'))return json({parts:r.expected_parts,totalBytes:r.total_bytes,hash:r.content_hash});
    const part=Number(url.searchParams.get('part'));if(!Number.isInteger(part)||part<0||part>=r.expected_parts)throw cloudErr(400,'Parte non valida.');
    const a=await first(db,'SELECT iv,payload FROM report_parts WHERE upload_id=? AND part_index=?',id,part);if(!a)throw cloudErr(503,'Archivio incompleto.');
    return reply(await decryptCloud(k,a.iv,a.payload,id+':'+part),200,{'Content-Type':'application/octet-stream'});
   }
   throw cloudErr(404,'Risorsa non trovata.');
  }
  if(!companyAuth)throw cloudErr(401,'Accedi nuovamente al registro.');
  if(!['GET','POST','PUT'].includes(req.method))throw cloudErr(405,'Metodo non consentito.');
  if(req.method!=='GET')mutation(req,url);
  const k=await cloudKey(env),db=env.DB,d=await employeeDevice(req,db);
  if(p==='/api/employee/status'&&req.method==='GET')return json(d?{registered:true,id:d.id,name:d.name}:{registered:false});
  if(p==='/api/employee/enroll'&&req.method==='POST'){
   const l=await env.LOGIN_LIMITER.limit({key:'device:'+((req.headers.get('CF-Connecting-IP')||'unknown').slice(0,100))});if(!l.success)throw cloudErr(429,'Riprova tra un minuto.');
   if(d)throw cloudErr(409,'Questo dispositivo è già autorizzato.');
   const {code}=await readJson(req);if(typeof code!=='string'||!/^[A-Za-z0-9_-]{24}$/.test(code.trim()))throw cloudErr(400,'Codice non valido.');
   const ch=await hash(code.trim()),tok=randomToken(32),dev=crypto.randomUUID(),t=Date.now();
   await db.batch([dbq(db,'UPDATE staff_invites SET used_at=?,used_device=? WHERE code_hash=? AND used_at IS NULL AND expires_at>=? AND staff_id IN (SELECT id FROM staff WHERE active=1)',t,dev,ch,t),dbq(db,'INSERT INTO staff_devices(id,staff_id,token_hash,created_at) SELECT ?,staff_id,?,? FROM staff_invites WHERE code_hash=? AND used_device=?',dev,await hash(tok),t,ch,dev)]);
   const registered=await first(db,'SELECT s.id,s.name FROM staff s JOIN staff_devices d ON s.id=d.staff_id WHERE d.id=?',dev);
   if(!registered)throw cloudErr(403,'Codice scaduto, già utilizzato o non valido.');
   return reply(JSON.stringify({registered:true,...registered}),200,{'Content-Type':'application/json','Set-Cookie':cookieFor(DEVICE_COOKIE,tok,180*86400)});
  }
  if(!d)throw cloudErr(403,'Dispositivo non autorizzato dall’ufficio.');
  if(p==='/api/employee/begin'&&req.method==='POST'){
   const b=await readJson(req),t=Date.now();
   if(!idOK(b.jobId)||!idOK(b.localId)||!hashOK(b.hash)||!Number.isInteger(b.totalBytes)||b.totalBytes<1||b.totalBytes>MAX_REPORT||b.parts!==Math.ceil(b.totalBytes/CHUNK)||!Number.isSafeInteger(b.originalCreatedAt)||b.originalCreatedAt<0||b.originalCreatedAt>t+300000||!Number.isSafeInteger(b.revisionAt)||b.revisionAt<b.originalCreatedAt||b.revisionAt>t+300000||typeof b.date!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(b.date))throw cloudErr(400,'Dati del bollettino non validi. Verifica data e ora del telefono.');
   let old=await first(db,'SELECT * FROM report_uploads WHERE id=?',b.jobId);
   if(old){if(old.staff_id!==d.id||old.local_id!==b.localId||old.content_hash!==b.hash||old.total_bytes!==b.totalBytes)throw cloudErr(409,'Identificativo già utilizzato.');return json({state:old.committed_at?'done':'ready'});}
   const cur=await first(db,'SELECT * FROM reports WHERE staff_id=? AND local_id=?',d.id,b.localId);
   if(cur&&(t-cur.original_created_at>DAY||b.revisionAt<=cur.revision_at))throw cloudErr(409,'Modifica non consentita dall’ufficio: versione più recente o 24 ore trascorse.');
   const summary={cliente:bounded(b.summary?.cliente,300),cantiere:bounded(b.summary?.cantiere,300),numero:bounded(b.summary?.numero,60),stato:bounded(b.summary?.stato,60),ms:Math.max(0,Math.min(86400000*7,Number(b.summary?.ms)||0))};
   const e=await encryptCloud(k,enc.encode(JSON.stringify(summary)),b.jobId+':summary');
   await run(db,'INSERT OR IGNORE INTO report_uploads(id,staff_id,local_id,revision_at,original_created_at,report_date,content_hash,expected_parts,total_bytes,summary_iv,summary_cipher,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',b.jobId,d.id,b.localId,b.revisionAt,cur?cur.original_created_at:Math.min(t,b.originalCreatedAt),b.date,b.hash,b.parts,b.totalBytes,e.iv,e.payload,t);
   old=await employeeUpload(db,d,b.jobId);if(old.content_hash!==b.hash||old.local_id!==b.localId)throw cloudErr(409,'Identificativo già utilizzato.');
   return json({state:old.committed_at?'done':'ready'});
  }
  if(p==='/api/employee/part'&&req.method==='PUT'){
   const r=await employeeUpload(db,d,url.searchParams.get('upload')),part=Number(url.searchParams.get('part'));
   if(!Number.isInteger(part)||part<0||part>=r.expected_parts)throw cloudErr(400,'Parte non valida.');
   const bytes=await limited(req,CHUNK);if(bytes.length!==Math.min(CHUNK,r.total_bytes-part*CHUNK))throw cloudErr(400,'Dimensione non valida.');
   const digest=await hash(bytes);let existing=await first(db,'SELECT digest FROM report_parts WHERE upload_id=? AND part_index=?',r.id,part);
   if(!existing){if(r.committed_at)throw cloudErr(409,'Invio già concluso.');const e=await encryptCloud(k,bytes,r.id+':'+part);await run(db,'INSERT OR IGNORE INTO report_parts(upload_id,part_index,plain_bytes,digest,iv,payload) VALUES (?,?,?,?,?,?)',r.id,part,bytes.length,digest,e.iv,e.payload);existing=await first(db,'SELECT digest FROM report_parts WHERE upload_id=? AND part_index=?',r.id,part);}
   if(existing.digest!==digest)throw cloudErr(409,'Parte già ricevuta con dati diversi.');
   return json({ok:true});
  }
  if(p==='/api/employee/commit'&&req.method==='POST'){
   const {jobId}=await readJson(req),r=await employeeUpload(db,d,jobId);if(r.committed_at)return json({ok:true});
   const counts=await first(db,'SELECT COUNT(*) AS n, SUM(plain_bytes) AS bytes FROM report_parts WHERE upload_id=?',r.id);
   if(counts.n!==r.expected_parts||counts.bytes!==r.total_bytes)throw cloudErr(409,'Invio incompleto. Riprova.');
   const t=Date.now();
   await db.batch([
    dbq(db,'INSERT INTO reports(staff_id,local_id,current_upload_id,original_created_at,revision_at,received_at,updated_at) VALUES (?,?,?,?,?,?,?) ON CONFLICT(staff_id,local_id) DO UPDATE SET current_upload_id=excluded.current_upload_id,revision_at=excluded.revision_at,updated_at=excluded.updated_at WHERE reports.original_created_at+?>=? AND reports.revision_at<excluded.revision_at AND reports.current_upload_id<>excluded.current_upload_id',d.id,r.local_id,r.id,r.original_created_at,r.revision_at,t,t,DAY,t),
    dbq(db,'UPDATE report_uploads SET committed_at=? WHERE id=? AND EXISTS (SELECT 1 FROM reports WHERE staff_id=? AND local_id=? AND current_upload_id=?)',t,r.id,d.id,r.local_id,r.id)
   ]);
   if(!(await employeeUpload(db,d,r.id)).committed_at)throw cloudErr(409,'Modifica non consentita: archivio aggiornato o scadenza superata.');
   return json({ok:true});
  }
  throw cloudErr(404,'Risorsa non trovata.');
 }catch(e){const status=e.status||503,message=e.status?e.message:'Archivio temporaneamente non disponibile. Riprova più tardi.';return api?json({error:message},status):officeLogin(req,message,status);}
}
