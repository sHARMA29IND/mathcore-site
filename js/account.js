(function () {
  const $ = (i) => document.getElementById(i), out_ = $("logged-out"), in_ = $("logged-in"), signupForm = $("signup-form"), loginForm = $("login-form");
  const post = (u, d) => fetch(u, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(d) });
  async function refresh() {
    const out = await (await fetch("/api/account/me")).json().catch(() => ({ authenticated: false }));
    out_.style.display = out.authenticated ? "none" : "block";
    in_.style.display = out.authenticated ? "block" : "none";
    if (out.authenticated) $("me-info").textContent = `Signed in as ${out.email}${out.verified ? "" : " (unverified)"}. Account created ${new Date(out.created_at).toLocaleDateString()}.`;
  }
  const submit = (form, id, busy, fail, url, fields, ok) => form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const s = $(id);
    s.textContent = busy; s.className = "form-status";
    const bad = (m) => { s.textContent = m; s.className = "form-status err"; };
    try {
      const res = await post(url, Object.fromEntries(fields.map((f) => [f, form[f].value]))), out = await res.json().catch(() => ({}));
      res.ok && out.ok ? ok(s, out) : bad(out.error || fail);
    } catch { bad(fail); }
  });
  submit(signupForm, "signup-status", "Creating account…", "Could not create account.", "/api/account/signup", ["email", "password", "website"], (s, out) => { s.textContent = out.note || "Account created."; s.className = "form-status ok"; signupForm.reset(); });
  submit(loginForm, "login-status", "Logging in…", "Could not log in.", "/api/account/login", ["email", "password"], (s) => { s.textContent = ""; loginForm.reset(); refresh(); });
  $("logout-btn").addEventListener("click", async () => { await fetch("/api/account/logout", { method: "POST" }); refresh(); });
  refresh();
})();
