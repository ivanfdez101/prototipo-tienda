// Descifra en el navegador los ficheros del prototipo (la clave llega solo con el enlace completo).
const TIPOS = { html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', mjs: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8', json: 'application/json; charset=utf-8', jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', webp: 'image/webp', gif: 'image/gif', svg: 'image/svg+xml', ico: 'image/x-icon', txt: 'text/plain; charset=utf-8', woff2: 'font/woff2', glb: 'model/gltf-binary' };
const AVISO = "Este prototipo es privado. Ábrelo con el enlace completo que te han enviado.";
let claves = null;
function leer() { return new Promise((ok, mal) => { const r = indexedDB.open('prototipo', 1); r.onupgradeneeded = () => r.result.createObjectStore('k'); r.onerror = () => mal(r.error); r.onsuccess = () => { const q = r.result.transaction('k', 'readonly').objectStore('k').get('k'); q.onsuccess = () => ok(q.result || null); q.onerror = () => mal(q.error); }; }); }
async function derivar(raw) {
  const une = (et) => { const a = new TextEncoder().encode(et), b = new Uint8Array(a.length + raw.byteLength); b.set(a); b.set(new Uint8Array(raw), a.length); return b; };
  const enc = await crypto.subtle.digest('SHA-256', une('cifrar')), nom = await crypto.subtle.digest('SHA-256', une('nombres'));
  return { enc: await crypto.subtle.importKey('raw', enc, 'AES-GCM', false, ['decrypt']), nom: await crypto.subtle.importKey('raw', nom, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']) };
}
async function obtener() { if (!claves) { const raw = await leer(); if (!raw) return null; claves = derivar(raw); } return claves; }
function aviso() { return new Response('<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Prototipo privado</title><body style="margin:0;min-height:100vh;display:grid;place-items:center;font:17px/1.5 system-ui,sans-serif;background:#f4f2ee;color:#16181c"><p style="max-width:32ch;text-align:center;padding:24px">' + AVISO + '</p>', { status: 403, headers: { 'Content-Type': 'text/html; charset=utf-8' } }); }
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('message', (e) => { if (e.data === 'clave') claves = null; });
self.addEventListener('fetch', (e) => {
  const u = new URL(e.request.url), raiz = new URL('s/', self.registration.scope);
  if (u.origin !== raiz.origin || !u.pathname.startsWith(raiz.pathname)) return;
  e.respondWith(servir(u, raiz, e.request.mode === 'navigate'));
});
async function servir(u, raiz, pagina) {
  let rel = decodeURIComponent(u.pathname.slice(raiz.pathname.length));
  if (!rel || rel.endsWith('/')) rel += 'index.html';
  let k; try { k = await obtener(); } catch (err) { k = null; }
  if (!k) return aviso();
  const firma = new Uint8Array(await crypto.subtle.sign('HMAC', k.nom, new TextEncoder().encode(rel)));
  const id = Array.from(firma, (b) => b.toString(16).padStart(2, '0')).join('').slice(0, 40);
  let r = null;
  for (const ms of [0, 500, 1500]) {   // si el servidor falla un momento, lo vuelve a pedir
    if (ms) await new Promise((ok) => setTimeout(ok, ms));
    try { r = await fetch(new URL('c/' + id, self.registration.scope), { cache: 'no-cache' }); } catch (err) { r = null; }
    if (r && r.ok) break;
  }
  if (!r) return Response.error();
  if (!r.ok && pagina) return aviso();   // con una clave equivocada ninguna página aparece
  if (!r.ok) return new Response('No encontrado', { status: 404, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
  const buf = await r.arrayBuffer();
  try {
    const plano = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(buf, 0, 12) }, k.enc, new Uint8Array(buf, 12));
    return new Response(plano, { headers: { 'Content-Type': TIPOS[(rel.split('.').pop() || '').toLowerCase()] || 'application/octet-stream' } });
  } catch (err) { claves = null; return aviso(); }
}
