// POST /api/contact: validates the form and relays it (HMAC-signed) to the mail-relay Worker (worker/mail-relay.js).
import { clean, isEmail, fail, usePost, relay } from "../_lib/crypto.js";

export async function onRequestPost({ request, env }) {
  const body = await request.json().catch(() => null);
  if (!body) return fail("invalid request", 400);
  const name = clean(body.name, 120), email = clean(body.email, 200), company = clean(body.company, 120), service = clean(body.service, 40), message = clean(body.message, 4000);
  if (!name || !isEmail(email) || message.length < 10) return fail("please provide a valid name, email, and a short description", 400);
  if (body.website) return Response.json({ ok: true }); // honeypot: pretend success
  const text = ["New contact form submission from mathcore.dev", `Name: ${name}`, `Email: ${email}`, company && `Company: ${company}`, service && `Service of interest: ${service}`, "Message:", message].filter(Boolean).join("\n");
  try {
    const res = await relay(env, "/relay", { subject: `Contact form: ${name}${service ? " — " + service : ""}`, text, replyTo: email });
    if (!res.ok) throw 0;
  } catch { return fail("could not send right now — please email hello@mathcore.dev directly", 502); }
  return Response.json({ ok: true });
}

export const onRequestGet = usePost;
