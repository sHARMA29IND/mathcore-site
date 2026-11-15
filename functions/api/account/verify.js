// GET /api/account/verify?token=: completes email verification (token hash match, not expired).
import { sha256Hex, htmlPage } from "../../_lib/crypto.js";

export async function onRequestGet({ request, env }) {
  const token = new URL(request.url).searchParams.get("token") || "", page = (m, s) => htmlPage("Verify", "Email verification", m, s);
  if (!token || !env.USERS_DB) return page("Invalid or missing verification link.", 400);
  const user = await env.USERS_DB.prepare("SELECT id, verification_expires_at FROM users WHERE verification_token_hash = ? AND verified = 0").bind(await sha256Hex(token)).first();
  if (!user || user.verification_expires_at < new Date().toISOString()) return page("This verification link is invalid or has expired.", 400);
  await env.USERS_DB.prepare("UPDATE users SET verified = 1, verification_token_hash = NULL, verified_at = ? WHERE id = ?").bind(new Date().toISOString(), user.id).run();
  return page("Your email has been verified. You can now log in.", 200);
}
