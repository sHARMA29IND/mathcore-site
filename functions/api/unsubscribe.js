// GET /api/unsubscribe?email=&token=: HMAC-checked, deletes the subscriber record (see subscribe.js).
import { hmacHex, timingSafeEqual, htmlPage } from "../_lib/crypto.js";

export async function onRequestGet({ request, env }) {
  const q = new URL(request.url).searchParams, email = (q.get("email") || "").trim().toLowerCase(), token = q.get("token") || "";
  const page = (m, s) => htmlPage("Unsubscribe", "Unsubscribe", m, s);
  if (!email || !token || !env.RATE_LIMIT_KV) return page("Invalid or incomplete unsubscribe link.", 400);
  if (!timingSafeEqual(await hmacHex(env.RELAY_HMAC_KEY, `unsubscribe:${email}`), token)) return page("Invalid or expired unsubscribe link.", 400);
  await env.RATE_LIMIT_KV.delete(`sub:${email}`);
  return page(`You have been unsubscribed. ${email} will not receive any further updates from us.`, 200);
}
