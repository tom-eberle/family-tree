// Serves the encrypted site. Everything under app/ is fetched as ciphertext from d/ and
// decrypted here with the key the password page stored on this device.
const enc = new TextEncoder(), SCOPE = self.registration.scope, APP = new URL('app/', SCOPE).pathname;
let key = null, man = null;
class Locked extends Error {}

const db = () => new Promise((ok, no) => { const r = indexedDB.open('ft-gate', 1); r.onupgradeneeded = () => r.result.createObjectStore('k'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
const kv = async (mode, fn) => { const d = await db(); return new Promise((ok, no) => { const t = d.transaction('k', mode), q = fn(t.objectStore('k')); t.oncomplete = () => { d.close(); ok(q.result); }; t.onerror = t.onabort = () => { d.close(); no(t.error); }; }); };
// The page stores 32 raw key bytes (older Safari cannot pass a CryptoKey to a worker).
const loadKey = async () => { const raw = await kv('readonly', s => s.get('key')); try { key = raw ? await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']) : null; } catch { key = null; } return key; };
const decrypt = (buf, aad) => { const b = new Uint8Array(buf); return crypto.subtle.decrypt({name: 'AES-GCM', iv: b.subarray(0, 12), additionalData: enc.encode(aad)}, key, b.subarray(12)); };
const text = (t, status) => new Response(t, {status, headers: {'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store'}});

async function loadMan() {
  const r = await fetch(new URL('m.bin', SCOPE), {cache: 'no-store'}); if (!r.ok) throw new Error('net');
  const buf = await r.arrayBuffer(); let pt;
  try { pt = await decrypt(buf, 'm'); } catch { throw new Locked(); }
  return (man = JSON.parse(new TextDecoder().decode(pt)));
}
// Reload the list of files. If the key in memory is stale, try the stored one once.
async function fresh() {
  if (key) try { return await loadMan(); } catch (e) { if (!(e instanceof Locked)) throw e; }
  if (!(await loadKey())) throw new Locked();
  return loadMan();
}
async function serve(req, rel) {
  try {
    // A page load always checks the stored key, so locking the device takes effect at once.
    if ((req.mode === 'navigate' || !key) && !(await loadKey())) throw new Locked();
    let m = man || await fresh(), f = m.files[rel], r = f && await fetch(new URL('d/' + f.id, SCOPE));
    if (!f || !r.ok) {
      m = await fresh(); f = m.files[rel]; if (!f) return text('Not found', 404);
      r = await fetch(new URL('d/' + f.id, SCOPE)); if (!r.ok) return text('Could not load this file. Please reload the page.', 503);
    }
    const buf = await r.arrayBuffer(); let pt;
    try { pt = await decrypt(buf, f.id); } catch { throw new Locked(); }
    return new Response(pt, {headers: {'Content-Type': f.type, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Robots-Tag': 'noindex, nofollow'}});
  } catch (e) {
    if (!(e instanceof Locked)) return text('Could not load. Check the internet and reload the page.', 503);
    key = null; man = null; await kv('readwrite', s => s.delete('key')).catch(() => {});
    return req.mode === 'navigate' ? Response.redirect(SCOPE + new URL(req.url).search, 302) : text('Locked', 401);
  }
}

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('message', e => { if (e.data === 'reset') { key = null; man = null; } });
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (u.origin !== location.origin || !u.pathname.startsWith(APP) || e.request.method !== 'GET') return;
  let rel; try { rel = decodeURIComponent(u.pathname.slice(APP.length)); } catch { rel = ''; }
  e.respondWith(serve(e.request, rel === '' || rel.endsWith('/') ? rel + 'index.html' : rel));
});
