// POST /api/subscribe: single opt-in newsletter list in KV (key sub:<email>), no third-party sharing.
// Every email references the unsubscribe link (/api/unsubscribe), which deletes the record immediately.
import { clean, isEmail, fail, usePost, relay, hmacHex } from "../_lib/crypto.js";

export async function onRequestPost({ request, env }) {
  if (!env.RATE_LIMIT_KV) return fail("signup is temporarily unavailable", 503);
  const body = await request.json().catch(() => null);
  if (!body) return fail("invalid request", 400);
  const email = clean(body.email, 200);
  if (!isEmail(email)) return fail("please provide a valid email address", 400);
  if (body.website) return Response.json({ ok: true }); // honeypot: store nothing
  const key = `sub:${email.toLowerCase()}`;
  if (await env.RATE_LIMIT_KV.get(key)) return Response.json({ ok: true, already: true });
  const at = new Date().toISOString();
  await env.RATE_LIMIT_KV.put(key, JSON.stringify({ email, subscribed_at: at, token: await hmacHex(env.RELAY_HMAC_KEY, `unsubscribe:${email.toLowerCase()}`) }));
  await relay(env, "/notify", { subject: "New newsletter signup", text: `New signup for the Mathcore updates list:\n\nEmail: ${email}\nAt: ${at}` }).catch(() => {}); // best effort
  return Response.json({ ok: true });
}

export const onRequestGet = usePost;
