// POST /api/account/signup: email stored AES-GCM encrypted + HMAC lookup hash; password PBKDF2. Account starts unverified;
// a hashed verification token (24 h) is stored for when verification emails can be sent.
import { hashPassword, emailLookupHash, encryptEmail, randomToken, sha256Hex, isEmail, fail, usePost } from "../../_lib/crypto.js";

export async function onRequestPost({ request, env }) {
  if (!env.USERS_DB) return fail("signup is temporarily unavailable", 503);
  const body = await request.json().catch(() => null);
  if (!body) return fail("invalid request", 400);
  const email = String(body.email || "").trim().toLowerCase(), password = String(body.password || "");
  if (!isEmail(email)) return fail("please provide a valid email address", 400);
  if (password.length < 10 || password.length > 200) return fail("password must be 10-200 characters", 400);
  if (body.website) return Response.json({ ok: true }); // honeypot
  try {
    const lookupHash = await emailLookupHash(email, env.EMAIL_LOOKUP_KEY);
    if (await env.USERS_DB.prepare("SELECT id FROM users WHERE email_lookup_hash = ?").bind(lookupHash).first()) return fail("an account with this email already exists", 409);
    const { ciphertext, iv } = await encryptEmail(email, env.EMAIL_ENC_KEY), { hash, salt } = await hashPassword(password), now = new Date();
    await env.USERS_DB.prepare("INSERT INTO users (id, email_lookup_hash, email_encrypted, email_iv, password_hash, password_salt, verified, verification_token_hash, verification_expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?)")
      .bind(randomToken(16), lookupHash, ciphertext, iv, hash, salt, await sha256Hex(randomToken(32)), new Date(now.getTime() + 24 * 3600 * 1000).toISOString(), now.toISOString()).run();
    return Response.json({ ok: true, verified: false, note: "Account created. Email verification is not yet available on this deployment; your account is active but unverified." });
  } catch (e) {
    return Response.json({ ok: false, error: "internal error", detail: String(e && e.stack || e) }, { status: 500 });
  }
}

export const onRequestGet = usePost;
