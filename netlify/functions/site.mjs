import { getStore } from "@netlify/blobs";
import { randomUUID, createHmac, createHash, timingSafeEqual } from "node:crypto";

const PREFIX = "/api/site";
const TTL = 7 * 24 * 60 * 60 * 1000;
const MAX_STATE = 1.5 * 1024 * 1024;
const MAX_IMG = 4 * 1024 * 1024;
const MAX_INBOX = 300;
const EXT = { "image/jpeg": "jpg", "image/png": "png", "image/webp": "webp", "image/gif": "gif", "image/avif": "avif" };

const J = (d, s = 200, h = {}) => new Response(JSON.stringify(d), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store", ...h } });
const sha = (s) => createHash("sha256").update(String(s)).digest();
const same = (a, b) => timingSafeEqual(sha(a), sha(b));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const password = () => String(process.env.ADMIN_PASSWORD || "");
const configured = () => password().length >= 8;
const secret = () => process.env.ADMIN_SECRET || password();
const sign = (p) => createHmac("sha256", secret()).update(p).digest("base64url");
const clip = (v, n) => String(v ?? "").trim().slice(0, n);

function makeToken() {
  const p = Buffer.from(JSON.stringify({ exp: Date.now() + TTL })).toString("base64url");
  return p + "." + sign(p);
}
function isAdmin(req) {
  if (!configured()) return false;
  const h = req.headers.get("authorization") || "";
  const t = h.startsWith("Bearer ") ? h.slice(7) : "";
  const [p, s] = t.split(".");
  if (!p || !s) return false;
  const good = sign(p);
  if (s.length !== good.length || !timingSafeEqual(Buffer.from(s), Buffer.from(good))) return false;
  try { return JSON.parse(Buffer.from(p, "base64url").toString()).exp > Date.now(); } catch { return false; }
}
function magicOk(type, b) {
  if (type === "image/jpeg") return b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff;
  if (type === "image/png") return b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47;
  if (type === "image/gif") return b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46;
  if (type === "image/webp") return String.fromCharCode(...b.slice(0, 4)) === "RIFF" && String.fromCharCode(...b.slice(8, 12)) === "WEBP";
  if (type === "image/avif") return String.fromCharCode(...b.slice(4, 8)) === "ftyp";
  return false;
}

export default async function handler(req) {
  try {
    const url = new URL(req.url);
    const alt = url.searchParams.get("r");
    let path = alt && alt.startsWith("/") ? alt : url.pathname.startsWith(PREFIX) ? url.pathname.slice(PREFIX.length) : url.pathname;
    path = path.split("?")[0].replace(/\/+$/, "") || "/";
    const method = req.method.toUpperCase();

    if (method === "GET" && path === "/health") return J({ ok: true, adminPasswordOk: configured() });

    if (method === "POST" && path === "/login") {
      if (!configured()) return J({ error: "ADMIN_PASSWORD is not set (8+ characters). Add it in Netlify > Environment variables, then redeploy." }, 500);
      let b = {};
      try { b = await req.json(); } catch {}
      if (typeof b.password !== "string" || !same(b.password, password())) { await sleep(1200); return J({ error: "Wrong password" }, 401); }
      return J({ token: makeToken() });
    }

    if (method === "GET" && path === "/session") return isAdmin(req) ? J({ ok: true }) : J({ ok: false }, 401);

    const site = getStore({ name: "site", consistency: "strong" });
    const images = getStore({ name: "images", consistency: "strong" });

    if (method === "GET" && path === "/state") {
      const t = await site.get("state", { type: "text" });
      return t ? new Response(t, { headers: { "content-type": "application/json", "cache-control": "no-store" } }) : J({ error: "No saved content yet" }, 404);
    }

    if (method === "GET" && path.startsWith("/image/")) {
      const key = decodeURIComponent(path.slice(7));
      if (!/^[a-f0-9-]+\.(jpg|png|webp|gif|avif)$/.test(key)) return new Response("Not found", { status: 404 });
      const r = await images.getWithMetadata(key, { type: "arrayBuffer" });
      if (!r) return new Response("Not found", { status: 404 });
      return new Response(r.data, { headers: { "content-type": r.metadata?.contentType || "application/octet-stream", "cache-control": "public, max-age=31536000, immutable", "x-content-type-options": "nosniff" } });
    }

    if (method === "PUT" && path === "/state") {
      if (!isAdmin(req)) return J({ error: "Unauthorized" }, 401);
      const text = await req.text();
      if (text.length > MAX_STATE) return J({ error: "Content is too large. Remove embedded images and upload them instead." }, 413);
      let d;
      try { d = JSON.parse(text); } catch { return J({ error: "Invalid JSON" }, 400); }
      if (!d || typeof d !== "object" || !Array.isArray(d.projects) || !(d.fields || d.profile)) return J({ error: "Content is missing required parts" }, 400);
      delete d.inbox;
      await site.set("state", JSON.stringify(d));
      return J({ ok: true });
    }

    if (method === "POST" && path === "/image") {
      if (!isAdmin(req)) return J({ error: "Unauthorized" }, 401);
      const type = (req.headers.get("content-type") || "").split(";")[0].trim();
      const ext = EXT[type];
      if (!ext) return J({ error: "Only JPG, PNG, WebP, GIF or AVIF images are allowed" }, 415);
      const buf = await req.arrayBuffer();
      if (buf.byteLength > MAX_IMG) return J({ error: "Image is over 4 MB" }, 413);
      if (buf.byteLength < 32 || !magicOk(type, new Uint8Array(buf.slice(0, 16)))) return J({ error: "That file is not a valid image" }, 400);
      const key = randomUUID() + "." + ext;
      await images.set(key, buf, { metadata: { contentType: type } });
      return J({ url: PREFIX + "/image/" + key });
    }

    if (method === "POST" && path === "/contact") {
      let b = {};
      try { b = await req.json(); } catch {}
      const name = clip(b.name, 120), email = clip(b.email, 160), message = clip(b.message, 4000), scope = clip(b.scope, 60);
      if (name.length < 2 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || message.length < 5) return J({ error: "Please fill in your name, a valid email and a message." }, 400);
      const list = JSON.parse((await site.get("inbox", { type: "text" })) || "[]");
      list.unshift({ id: randomUUID(), name, email, scope, message, date: new Date().toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" }) });
      await site.set("inbox", JSON.stringify(list.slice(0, MAX_INBOX)));
      return J({ ok: true });
    }

    if (method === "GET" && path === "/inbox") {
      if (!isAdmin(req)) return J({ error: "Unauthorized" }, 401);
      return J({ messages: JSON.parse((await site.get("inbox", { type: "text" })) || "[]") });
    }

    if (method === "POST" && path === "/inbox/delete") {
      if (!isAdmin(req)) return J({ error: "Unauthorized" }, 401);
      let b = {};
      try { b = await req.json(); } catch {}
      const ids = new Set(Array.isArray(b.ids) ? b.ids.map(String) : []);
      const list = JSON.parse((await site.get("inbox", { type: "text" })) || "[]").filter((m) => !ids.has(m.id));
      await site.set("inbox", JSON.stringify(list));
      return J({ ok: true });
    }

    return J({ error: "Not found" }, 404);
  } catch (e) {
    return J({ error: "Server error: " + String(e?.message || e) }, 500);
  }
}

export const config = { path: ["/api/site", "/api/site/*"] };
