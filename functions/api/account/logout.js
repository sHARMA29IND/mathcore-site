// POST /api/account/logout: revoke the current session.
import { sha256Hex, getCookie } from "../../_lib/crypto.js";

export async function onRequestPost({ request, env }) {
  const token = getCookie(request, "mc_session");
  if (token && env.USERS_DB) await env.USERS_DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256Hex(token)).run();
  return Response.json({ ok: true }, { headers: { "Set-Cookie": "mc_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0" } });
}
