// Shared helpers. Password: PBKDF2-SHA256 (100k iterations = Workers WebCrypto max) + 16-byte salt, one-way.
// Email: AES-256-GCM (reversible, for display) + deterministic HMAC lookup hash (for row lookup). WebCrypto only.
const enc = new TextEncoder();
const subtle = crypto.subtle;
export const toHex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const fromHex = (hex) => Uint8Array.from(hex.match(/../g) || [], (h) => parseInt(h, 16));
const toB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const fromB64 = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));

export function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

const pbkdf2 = async (password, salt) => subtle.deriveBits({ name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" }, await subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]), 256);

export async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return { hash: toHex(await pbkdf2(password, salt)), salt: toHex(salt) };
}

export async function verifyPassword(password, saltHex, expectedHashHex) {
  return timingSafeEqual(toHex(await pbkdf2(password, fromHex(saltHex))), expectedHashHex);
}

const aesKey = (keyHex) => subtle.importKey("raw", fromHex(keyHex).slice(0, 32), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);

export async function encryptEmail(email, keyHex) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return { ciphertext: toB64(await subtle.encrypt({ name: "AES-GCM", iv }, await aesKey(keyHex), enc.encode(email))), iv: toB64(iv) };
}

export async function decryptEmail(ciphertextB64, ivB64, keyHex) {
  return new TextDecoder().decode(await subtle.decrypt({ name: "AES-GCM", iv: fromB64(ivB64) }, await aesKey(keyHex), fromB64(ciphertextB64)));
}

export async function hmacHex(keyStr, message) {
  return toHex(await subtle.sign("HMAC", await subtle.importKey("raw", enc.encode(keyStr), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]), enc.encode(message)));
}

export const emailLookupHash = (email, keyStr) => hmacHex(keyStr, email.toLowerCase().trim());
export const randomToken = (bytes = 32) => toHex(crypto.getRandomValues(new Uint8Array(bytes)));
export const sha256Hex = async (text) => toHex(await subtle.digest("SHA-256", enc.encode(text)));

// --- request helpers shared by the API functions ---
export const clean = (s, max) => String(s || "").replace(/[\r\n]+/g, " ").slice(0, max).trim();
export const isEmail = (s) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s) && s.length <= 200;
export const fail = (error, status) => Response.json({ ok: false, error }, { status });
export const usePost = () => Response.json({ error: "use POST" }, { status: 405 });
export const getCookie = (request, name) => (request.headers.get("Cookie") || "").split(";").map((p) => p.trim()).find((p) => p.startsWith(name + "="))?.slice(name.length + 1) ?? null;
export const htmlPage = (title, h1, message, status) => new Response(`<!doctype html><html><head><meta charset="utf-8"><title>${title} — Mathcore</title>
<link rel="stylesheet" href="/css/style.css"></head><body>
<header class="site-header"><div class="wrap"><a class="brand" href="/">mathcore<span class="dot">.dev</span></a></div></header>
<main class="wrap page-section"><h1>${h1}</h1><p>${message}</p></main></body></html>`, { status, headers: { "Content-Type": "text/html; charset=utf-8" } });

// HMAC-signed POST to the mail-relay Worker (see worker/mail-relay.js). Returns the fetch Response.
export async function relay(env, path, payload) {
  const body = JSON.stringify(payload), ts = String(Math.floor(Date.now() / 1000)), nonce = randomToken(8);
  return fetch("https://mathcore-contact-mail.saharsh-jani.workers.dev" + path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "User-Agent": "mathcore-pages-function/1.0", "X-Timestamp": ts, "X-Nonce": nonce, "X-Signature": await hmacHex(env.RELAY_HMAC_KEY, `POST\n${path}\n${ts}\n${nonce}\n${await sha256Hex(body)}`) },
    body,
  });
}
