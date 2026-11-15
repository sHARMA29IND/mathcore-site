// POST /api/account/login: looks up by email lookup hash, verifies PBKDF2 password, stores SHA-256 of a random session token (7 d).
import { emailLookupHash, verifyPassword, randomToken, sha256Hex, fail, usePost } from "../../_lib/crypto.js";

const TTL = 7 * 24 * 3600;

export async function onRequestPost({ request, env }) {
  if (!env.USERS_DB) return fail("login is temporarily unavailable", 503);
  const body = await request.json().catch(() => null);
  if (!body) return fail("invalid request", 400);
  const email = String(body.email || "").trim().toLowerCase(), password = String(body.password || "");
  if (!email || !password) return fail("email and password required", 400);
  if (env.RATE_LIMIT_KV) { // per-email throttle, 5/min
    const k = `login_attempts:${email}:${Math.floor(Date.now() / 60000)}`, n = parseInt((await env.RATE_LIMIT_KV.get(k)) || "0", 10);
    if (n >= 5) return fail("too many attempts, please wait a minute", 429);
    await env.RATE_LIMIT_KV.put(k, String(n + 1), { expirationTtl: 120 });
  }
  const user = await env.USERS_DB.prepare("SELECT id, password_hash, password_salt, verified FROM users WHERE email_lookup_hash = ?").bind(await emailLookupHash(email, env.EMAIL_LOOKUP_KEY)).first();
  const bad = () => fail("incorrect email or password", 401); // same answer for unknown email and wrong password
  if (!user) { await verifyPassword(password, "00".repeat(16), "0"); return bad(); } // similar timing
  if (!(await verifyPassword(password, user.password_salt, user.password_hash))) return bad();
  const token = randomToken(32), now = new Date();
  await env.USERS_DB.prepare("INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)").bind(await sha256Hex(token), user.id, now.toISOString(), new Date(now.getTime() + TTL * 1000).toISOString()).run();
  return Response.json({ ok: true, verified: !!user.verified }, { headers: { "Set-Cookie": `mc_session=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${TTL}`, "Cache-Control": "no-store" } });
}

export const onRequestGet = usePost;
