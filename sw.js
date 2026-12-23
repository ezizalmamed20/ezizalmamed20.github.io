// Расшифровка сайта в браузере (выкладка на GitHub Pages под паролем, решение Эзиза 16.12.2026).
// В репозитории лежат только зашифрованные файлы e/<хеш>.bin. Ключ выводится из пароля на странице входа
// и хранится в IndexedDB этого браузера; этот обработчик перехватывает запросы сайта и отдаёт расшифрованное.
// Чужие пути того же домена (другие проекты GitHub Pages) не трогаем: только верхние папки сайта из TOP.
const TOP = new Set(["404","404.html","__next.__PAGE__.txt","__next._tree.txt","_next","_not-found","contracts","crypto","favicon.ico","flags","help","how-it-works","index.html","index.txt","ipo","logos","partners","rates","ru","rules","stocks","where-to-trade"]);
const SALT = "ee4596802c919167dce7e4623766ac2e";
const TYPES = { html: "text/html; charset=utf-8", js: "text/javascript", css: "text/css", svg: "image/svg+xml", txt: "text/plain; charset=utf-8", json: "application/json", ico: "image/x-icon", png: "image/png", woff2: "font/woff2", woff: "font/woff", webp: "image/webp", jpg: "image/jpeg" };

const db = () => new Promise((ok, no) => { const r = indexedDB.open("pm-gate", 1); r.onupgradeneeded = () => r.result.createObjectStore("k"); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
const idb = async (mode, f) => { const d = await db(); return new Promise((ok, no) => { const t = d.transaction("k", mode); const q = f(t.objectStore("k")); t.oncomplete = () => ok(q && q.result); t.onerror = () => no(t.error); }); };
let keyP = null;
const getKey = () => (keyP ??= idb("readonly", (s) => s.get("key")).catch(() => null));

const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const nameOf = async (p) => hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(SALT + p))).slice(0, 40);

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
self.addEventListener("message", (e) => { if (e.data === "key") keyP = null; });

self.addEventListener("fetch", (e) => {
  const u = new URL(e.request.url);
  if (u.origin !== location.origin || e.request.method !== "GET") return;
  const seg = u.pathname.split("/")[1];
  if (!(u.pathname === "/" || u.pathname === "/index.html" || TOP.has(seg))) return;
  e.respondWith(serve(u, e.request));
});

const gate = () => fetch("/gate.html", { cache: "no-store" });

async function serve(u, req) {
  const key = await getKey();
  if (!key) return req.mode === "navigate" ? gate() : new Response("", { status: 401 });
  let p = decodeURIComponent(u.pathname);
  if (p.endsWith("/")) p += "index.html";
  let status = 200;
  let r = await fetch("/e/" + (await nameOf(p)) + ".bin");
  if (!r.ok && !/\.[a-z0-9]+$/i.test(p)) { p += "/index.html"; r = await fetch("/e/" + (await nameOf(p)) + ".bin"); }
  if (!r.ok) {
    if (req.mode !== "navigate") return new Response("", { status: 404 });
    p = "/404.html"; status = 404;
    r = await fetch("/e/" + (await nameOf(p)) + ".bin");
  }
  const buf = new Uint8Array(await r.arrayBuffer());
  try {
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: buf.slice(0, 12) }, key, buf.slice(12));
    const ext = (p.match(/\.([a-z0-9]+)$/i) || [])[1] || "html";
    return new Response(plain, { status, headers: { "content-type": TYPES[ext.toLowerCase()] || "application/octet-stream" } });
  } catch {
    // пароль сменили при новой выкладке — старый ключ не подходит: забываем его и показываем вход
    await idb("readwrite", (s) => s.delete("key")).catch(() => {});
    keyP = null;
    return req.mode === "navigate" ? gate() : new Response("", { status: 401 });
  }
}
