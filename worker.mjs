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
async function authenticated(request,secret,origin) {
  const entries=(request.headers.get('Cookie')||'').split(';').map(x=>x.trim()).filter(x=>x.startsWith(COOKIE+'='));
  if(entries.length!==1)return false;
  const token=entries[0].slice(COOKIE.length+1);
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
const SW = `const CACHE='tralli-private-shell-v2';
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
        result=new HTMLRewriter().on('head',{element(el){el.append('<meta name="tralli-company-mode" content="1">',{html:true});}}).on('#offline-state',{element(el){el.after('<p class="muted"><a href="/logout">Esci dal sito protetto</a></p>',{html:true});}}).transform(result);
      }
      return result;
    } catch {return page('closed','Errore temporaneo. Riprova più tardi.',503);}
  }
};
