'use strict';
/* OSINT Workbench service worker. Network-first with cache fallback.
   Only this app's own caches (prefix "osintworkbench-") are ever deleted,
   so sibling tools on the same origin keep their offline copies. */
var CACHE_NAME = 'osintworkbench-v2';
var APP_SHELL = [
  './', 'index.html', 'styles.css', 'app.js',
  'manifest.webmanifest', 'icon.svg', 'icon-192.png', 'icon-512.png', 'icon-180.png'
];
self.addEventListener('install', function (event) {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then(function (cache) { return cache.addAll(APP_SHELL); })
      .then(function () { return self.skipWaiting(); })
  );
});
self.addEventListener('activate', function (event) {
  event.waitUntil(
    caches.keys().then(function (keys) {
      return Promise.all(keys
        .filter(function (k) { return k.indexOf('osintworkbench-') === 0 && k !== CACHE_NAME; })
        .map(function (k) { return caches.delete(k); }));
    }).then(function () { return self.clients.claim(); })
  );
});
self.addEventListener('fetch', function (event) {
  var req = event.request;
  if (req.method !== 'GET') return;
  var url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  var scope = new URL(self.registration.scope).pathname;
  if (url.pathname.indexOf(scope) !== 0) return;
  event.respondWith(
    fetch(req).then(function (res) {
      if (res.status === 200) {
        var copy = res.clone();
        caches.open(CACHE_NAME).then(function (c) { return c.put(req, copy); }).catch(function () {});
      }
      return res;
    }).catch(function () {
      return caches.match(req, { ignoreSearch: true }).then(function (hit) {
        if (hit) return hit;
        if (req.mode === 'navigate') return caches.match('index.html');
        throw new Error('Offline and not cached: ' + url.pathname);
      });
    })
  );
});
