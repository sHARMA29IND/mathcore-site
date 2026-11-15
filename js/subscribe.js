(function () {
  const form = document.getElementById("subscribe-form"), s = document.getElementById("subscribe-status");
  if (!form) return;
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    s.textContent = "Submitting…"; s.className = "form-status";
    const set = (m, c) => { s.textContent = m; s.className = "form-status " + c; }, fail = "Could not subscribe right now.";
    try {
      const res = await fetch("/api/subscribe", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email: form.email.value, website: form.website.value }) });
      const out = await res.json().catch(() => ({}));
      if (res.ok && out.ok) { set(out.already ? "You're already on the list." : "Subscribed. You can unsubscribe at any time from the link in any email we send.", "ok"); form.reset(); } else set(out.error || fail, "err");
    } catch { set(fail, "err"); }
  });
})();
