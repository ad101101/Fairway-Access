// Fairway Access offline helper. Keeps a copy of the app on the phone so it opens with no signal.
// Course search, pars, weather and Pro checks still need internet; they are never cached here.
const V = 'fa-app-v1';
const CORE = ['./', './manifest.webmanifest', './icon-192.png', './icon-512.png', './apple-touch-icon.png', './favicon-32.png'];
const FONTS = /^https:\/\/fonts\.(googleapis|gstatic)\.com\//;

// A redirected response can't be used for a page load, so copy it into a plain one.
const plain = async r => r.redirected ? new Response(await r.blob(), { status: r.status, statusText: r.statusText, headers: r.headers }) : r;

self.addEventListener('install', e => {
  e.waitUntil(caches.open(V).then(c => Promise.all(CORE.map(u => fetch(u, { cache: 'reload' }).then(plain).then(r => r.ok && c.put(u, r)).catch(() => {})))).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k.startsWith('fa-') && k !== V).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});

self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  const same = url.origin === self.location.origin;

  // Pages: try the internet first (so updates show up), fall back to the saved copy after 3.5 seconds or with no signal.
  if (req.mode === 'navigate' && same) {
    e.respondWith((async () => {
      const cache = await caches.open(V);
      const key = /\/privacy(\.html)?$/.test(url.pathname) ? './privacy.html' : './';
      const net = fetch(req).then(plain).then(r => { if (r.ok) cache.put(key, r.clone()); return r; });
      const slow = new Promise(ok => setTimeout(ok, 3500));
      try {
        const r = await Promise.race([net, slow.then(() => cache.match(key))]);
        if (r) return r;
        return await net;
      } catch {
        return (await cache.match(key)) || (await cache.match('./')) || Response.error();
      }
    })());
    return;
  }

  // Icons and other files from the app: use the saved copy, refresh it in the background.
  if (same && !url.pathname.endsWith('sw.js')) {
    e.respondWith(caches.open(V).then(async cache => {
      const hit = await cache.match(req, { ignoreSearch: true });
      const net = fetch(req).then(r => { if (r.ok) cache.put(req, r.clone()); return r; }).catch(() => hit);
      return hit || net;
    }));
    return;
  }

  // The app font: save it once.
  if (FONTS.test(req.url)) {
    e.respondWith(caches.open(V).then(async cache => (await cache.match(req)) || fetch(req).then(r => { if (r.ok || r.type === 'opaque') cache.put(req, r.clone()); return r; })));
  }
  // Everything else (course search, pars, weather, Pro, feedback) goes straight to the internet.
});
