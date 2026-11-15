// Per-IP rate limit (20/min, fixed 60 s window in KV). Over-limit requests are delayed (150 ms per excess, max 4 s), never blocked. Fails open without KV.
const LIMIT = 20;

export async function onRequest({ request, next, env }) {
  if (!env.RATE_LIMIT_KV) return next();
  const key = `rl:${request.headers.get("CF-Connecting-IP") || "unknown"}:${Math.floor(Date.now() / 60000)}`;
  let n;
  try {
    n = (parseInt(await env.RATE_LIMIT_KV.get(key), 10) || 0) + 1;
    await env.RATE_LIMIT_KV.put(key, String(n), { expirationTtl: 120 });
  } catch { return next(); }
  if (n > LIMIT) await new Promise((r) => setTimeout(r, Math.min((n - LIMIT) * 150, 4000)));
  const res = await next(), headers = new Headers(res.headers);
  headers.set("X-RateLimit-Limit", String(LIMIT));
  headers.set("X-RateLimit-Remaining", String(Math.max(LIMIT - n, 0)));
  return new Response(res.body, { status: res.status, headers });
}
