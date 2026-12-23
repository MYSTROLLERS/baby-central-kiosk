/* Baby Central Kiosk service worker — Dec 21, 2026.
   Cache-first for our own files so the screen starts even if Wi-Fi is
   down. Versioned: bump VERSION on every publish; old caches are
   deleted on activate. Update-safe: navigations try network first
   (short timeout) so a published fix reaches the screen on next open,
   and fall back to the cached page offline. External sites
   (registry/order/gift/mystrollers.com) are never cached. */
var VERSION = 'bc-signage-v7';
var CORE = [
  'signage-test.html',
  'manifest.webmanifest',
  'icon-192.png',
  'icon-512.png',
  'icon-maskable-512.png',
  'apple-touch-icon.png',
  'doona-x-sage.mp4'
];

self.addEventListener('install', function (e) {
  e.waitUntil(
    caches.open(VERSION).then(function (c) { return c.addAll(CORE); })
      .then(function () { return self.skipWaiting(); })
  );
});

self.addEventListener('activate', function (e) {
  e.waitUntil(
    caches.keys().then(function (keys) {
      return Promise.all(keys.map(function (k) {
        return k === VERSION ? null : caches.delete(k);
      }));
    }).then(function () { return self.clients.claim(); })
  );
});

self.addEventListener('fetch', function (e) {
  var url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.origin !== self.location.origin) return;

  if (e.request.mode === 'navigate') {
    /* Only our page. Other repo pages (order.html, index.html) untouched. */
    if (!/signage-test\.html$/.test(url.pathname)) return;
    /* Page itself: fresh copy if network answers fast, else cached. */
    e.respondWith(
      Promise.race([
        fetch(e.request).then(function (res) {
          var copy = res.clone();
          caches.open(VERSION).then(function (c) { c.put('signage-test.html', copy); });
          return res;
        }),
        new Promise(function (resolve) { setTimeout(resolve, 2500); })
          .then(function () { return caches.match('signage-test.html'); })
          .then(function (hit) { if (!hit) throw new Error('no cache yet'); return hit; })
      ]).catch(function () { return caches.match('signage-test.html'); })
    );
    return;
  }

  /* Video, icons, manifest: cache-first, fill cache on miss.
     Range requests (video seeking) go to network; the full file is
     already cached from install for offline playback. */
  if (e.request.headers.has('range')) return;
  e.respondWith(
    caches.match(e.request).then(function (hit) {
      return hit || fetch(e.request).then(function (res) {
        var copy = res.clone();
        caches.open(VERSION).then(function (c) { c.put(e.request, copy); });
        return res;
      });
    })
  );
});
