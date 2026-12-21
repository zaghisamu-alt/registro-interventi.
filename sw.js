/* App shell only. The encrypted archive lives separately in IndexedDB. */
const CACHE='tralli-pro-shell-v1';
const ASSETS=['./index.html','./manifest.webmanifest','./icon-192.png','./icon-512.png'];
self.addEventListener('install',event=>event.waitUntil(caches.open(CACHE).then(c=>c.addAll(ASSETS)).then(()=>self.skipWaiting())));
self.addEventListener('activate',event=>event.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k.startsWith('tralli-pro-shell-')&&k!==CACHE).map(k=>caches.delete(k)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',event=>{const req=event.request,u=new URL(req.url),scope=new URL(self.registration.scope);
 if(req.method!=='GET'||u.origin!==scope.origin||!u.href.startsWith(scope.href))return;
 const rootPath=scope.pathname, indexPath=new URL('./index.html',scope).pathname;
 if(req.mode==='navigate'&&(u.pathname===rootPath||u.pathname===indexPath)){
  event.respondWith((async()=>{try{const response=await fetch(req);if(response.ok&&response.headers.get('content-type')?.includes('text/html')){try{const c=await caches.open(CACHE);await c.put(new URL('./index.html',scope).href,response.clone());}catch{}}return response;}catch{const saved=await caches.match(new URL('./index.html',scope).href);return saved||new Response('Apri il registro almeno una volta con Internet attivo.',{status:503,headers:{'Content-Type':'text/plain; charset=utf-8'}});}})());return;
 }
 if(ASSETS.some(path=>new URL(path,scope).pathname===u.pathname))event.respondWith(caches.match(req).then(cached=>cached||fetch(req)));
});
