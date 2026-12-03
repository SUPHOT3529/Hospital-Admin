/* ระบบจัดตารางเวรพยาบาล · service worker — หน้าโปรแกรมโหลดใหม่จากเว็บก่อนเสมอ ใช้สำเนาเมื่อออฟไลน์ */
const C = 'nsd-app-v1';
const CDN = ['https://cdn.jsdelivr.net', 'https://fonts.gstatic.com', 'https://fonts.googleapis.com'];
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil((async () => {
  for (const k of await caches.keys()) if (k !== C) await caches.delete(k);
  await self.clients.claim();
})()));
self.addEventListener('fetch', e => {
  const r = e.request; if (r.method !== 'GET') return;
  const u = new URL(r.url);
  if (CDN.includes(u.origin)) {   // ไลบรารีระบุเวอร์ชันแน่นอน → ใช้สำเนาได้เลย
    e.respondWith(caches.match(r).then(m => m || fetch(r).then(res => { if (res.ok || res.type === 'opaque') { const cp = res.clone(); caches.open(C).then(c => c.put(r, cp)); } return res; })));
    return;
  }
  if (u.origin !== location.origin) return;   // ฐานข้อมูล / API ไม่ผ่านแคช
  e.respondWith(fetch(r).then(res => { if (res.ok) { const cp = res.clone(); caches.open(C).then(c => c.put(r, cp)); } return res; })
    .catch(() => caches.match(r).then(m => m || (r.mode === 'navigate' ? caches.match('./') : undefined))));
});
