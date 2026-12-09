// Service worker de Sentinelle : affiche les notifications envoyées par le serveur (Web Push) et ouvre la bonne page au toucher.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

self.addEventListener("push", (e) => {
  let d = {};
  try { d = e.data ? e.data.json() : {}; } catch (x) { d = { titre: "Sentinelle", corps: e.data ? e.data.text() : "" }; }
  e.waitUntil(self.registration.showNotification(d.titre || "Sentinelle", {
    body: d.corps || "",
    icon: "/static/appli/icone-192.png",
    badge: "/static/appli/favicon-32.png",
    data: { url: d.url || "/alertes" },
  }));
});

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  const url = new URL(e.notification.data && e.notification.data.url || "/alertes", self.location.origin).href;
  e.waitUntil((async () => {
    const fenetres = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    for (const f of fenetres) { if ("focus" in f) { await f.focus(); if ("navigate" in f) await f.navigate(url); return; } }
    if (self.clients.openWindow) await self.clients.openWindow(url);
  })());
});
