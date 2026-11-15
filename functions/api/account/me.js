// GET /api/account/me: current session's user (email decrypted only for its owner), if any.
import { sha256Hex, decryptEmail, getCookie } from "../../_lib/crypto.js";

export async function onRequestGet({ request, env }) {
  if (!env.USERS_DB) return Response.json({ ok: false, authenticated: false }, { status: 503 });
  const token = getCookie(request, "mc_session"), anon = () => Response.json({ ok: true, authenticated: false });
  if (!token) return anon();
  const session = await env.USERS_DB.prepare("SELECT user_id, expires_at FROM sessions WHERE token_hash = ?").bind(await sha256Hex(token)).first();
  if (!session || session.expires_at < new Date().toISOString()) return anon();
  const user = await env.USERS_DB.prepare("SELECT email_encrypted, email_iv, verified, created_at FROM users WHERE id = ?").bind(session.user_id).first();
  if (!user) return anon();
  return Response.json({ ok: true, authenticated: true, email: await decryptEmail(user.email_encrypted, user.email_iv, env.EMAIL_ENC_KEY), verified: !!user.verified, created_at: user.created_at });
}
