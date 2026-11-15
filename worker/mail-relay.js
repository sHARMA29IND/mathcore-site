// mathcore-contact-mail: sends owner-bound notification email for the Pages Functions (/api/contact, /api/subscribe),
// which cannot hold a send_email binding. Called only server-to-server with HMAC-signed requests
// (same scheme as business_os/server/signing.py). The send_email binding delivers only to the pinned env.OWNER_EMAIL,
// so newsletter signup is single opt-in with an immediate unsubscribe link.
const enc = new TextEncoder();
const toHex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const sha256Hex = async (bytes) => toHex(await crypto.subtle.digest("SHA-256", bytes));
const hmacHex = async (keyStr, message) => toHex(await crypto.subtle.sign("HMAC", await crypto.subtle.importKey("raw", enc.encode(keyStr), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]), enc.encode(message)));
const clean = (s) => String(s).replace(/[\r\n]/g, " ").slice(0, 4000);

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

async function verify(key, method, path, bodyBytes, headers, nowS) {
  const ts = headers.get("X-Timestamp") || "", nonce = headers.get("X-Nonce") || "", sig = headers.get("X-Signature") || "";
  if (!/^\d+$/.test(ts) || !/^[A-Za-z0-9]{8,64}$/.test(nonce) || !sig || Math.abs(nowS - parseInt(ts, 10)) > 60) return false;
  return timingSafeEqual(await hmacHex(key, `${method.toUpperCase()}\n${path}\n${ts}\n${nonce}\n${await sha256Hex(bodyBytes)}`), sig);
}

async function sendToOwner(env, { subject, text, replyTo }) {
  const raw = [
    `From: Mathcore <${env.MAIL_FROM}>`,
    `To: ${env.OWNER_EMAIL}`,
    replyTo && `Reply-To: ${clean(replyTo).slice(0, 200)}`,
    `Subject: ${clean(subject).slice(0, 200)}`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: <${toHex(crypto.getRandomValues(new Uint8Array(8)))}@mathcore.dev>`,
    `MIME-Version: 1.0`,
    `Content-Type: text/plain; charset=utf-8`,
    `Content-Transfer-Encoding: base64`,
    btoa(String.fromCharCode(...enc.encode(text))).replace(/(.{76})/g, "$1\r\n"),
  ].filter(Boolean).join("\r\n");
  const { EmailMessage } = await import("cloudflare:email");
  await env.EMAIL.send(new EmailMessage(env.MAIL_FROM, env.OWNER_EMAIL, raw));
}

export default {
  async fetch(request, env) {
    const path = new URL(request.url).pathname;
    if (request.method !== "POST" || !["/relay", "/notify"].includes(path)) return new Response("not found", { status: 404 });
    const bodyBytes = new Uint8Array(await request.arrayBuffer());
    if (bodyBytes.length > 20000) return new Response("too large", { status: 413 });
    if (!(await verify(env.HMAC_KEY, "POST", path, bodyBytes, request.headers, Math.floor(Date.now() / 1000)))) return new Response("unauthorized", { status: 401 });
    let doc;
    try { doc = JSON.parse(new TextDecoder().decode(bodyBytes)); } catch { return new Response("bad json", { status: 400 }); }
    const { subject, text, replyTo } = doc;
    if (typeof subject !== "string" || typeof text !== "string") return new Response("missing fields", { status: 400 });
    try { await sendToOwner(env, { subject, text, replyTo }); } catch (e) { return new Response(JSON.stringify({ sent: false, detail: String(e && e.message || e) }), { status: 502 }); }
    return new Response(JSON.stringify({ sent: true }), { status: 200, headers: { "Content-Type": "application/json" } });
  },
};
