(function () {
  const form = document.getElementById("contact-form"), s = document.getElementById("form-status");
  if (!form) return;
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    s.textContent = "Sending…"; s.className = "form-status";
    const set = (m, c) => { s.textContent = m; s.className = "form-status " + c; }, fail = "Could not send — please email hello@mathcore.dev directly.";
    try {
      const res = await fetch("/api/contact", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(Object.fromEntries(["name", "email", "company", "service", "message", "website"].map((f) => [f, form[f].value]))) });
      const out = await res.json().catch(() => ({}));
      if (res.ok && out.ok) { set("Sent — we'll reply by email.", "ok"); form.reset(); } else set(out.error || fail, "err");
    } catch { set(fail, "err"); }
  });
})();
