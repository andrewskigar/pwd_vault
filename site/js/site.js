// Shared behaviour for every nook page: the theme button and copy buttons.
{
  // Theme. The head script has already applied a stored choice; this keeps
  // the meta, localStorage and other tabs in step. Two states, as the button
  // offers: follow the system (nothing stored) or the opposite of it.
  const meta = document.querySelector('meta[name="color-scheme"]');
  const dark = matchMedia("(prefers-color-scheme: dark)");
  const KEY = "color-scheme";
  const valid = v => (v === "light" || v === "dark" ? v : null);
  let stored = null;
  try { stored = valid(localStorage.getItem(KEY)); } catch {}
  // What the page shows without a choice: a host's data-theme, else the system.
  const base = () => valid(document.documentElement.dataset.theme) ?? (dark.matches ? "dark" : "light");
  const apply = () => { meta.content = stored ?? "light dark"; };
  const save = () => {
    try { stored ? localStorage.setItem(KEY, stored) : localStorage.removeItem(KEY); } catch {}
  };
  for (const button of document.querySelectorAll(".theme")) {
    button.addEventListener("click", () => {
      const target = (stored ?? base()) === "dark" ? "light" : "dark";
      // Going back to what the system shows means following it again.
      stored = target === base() ? null : target;
      save();
      apply();
    });
  }
  addEventListener("storage", e => {
    if (e.key === KEY) { stored = valid(e.newValue); apply(); }
  });

  // Copy buttons: <button command="--copy" commandfor="id"> followed by a
  // <span class="tip" role="status">, which shows and announces the result.
  const timers = new WeakMap();
  let lastMessage = "";
  const report = (button, ok) => {
    const tip = button.nextElementSibling;
    clearTimeout(timers.get(button));
    let message = ok ? "Copied" : "Copy failed";
    if (message === lastMessage) message += " "; // VoiceOver skips a repeat
    lastMessage = message;
    tip.textContent = "";
    requestAnimationFrame(() => { tip.textContent = message; });
    timers.set(button, setTimeout(() => { tip.textContent = ""; }, 2000));
  };
  const copy = async (button, target) => {
    const text = target.innerText.trim();
    if (!text) return;
    try { await navigator.clipboard.writeText(text); report(button, true); }
    catch { report(button, false); }
  };
  if ("CommandEvent" in window) {
    document.addEventListener("command", e => {
      if (e.command === "--copy") copy(e.source, e.target);
    }, true);
  } else {
    document.addEventListener("click", e => {
      if (e.defaultPrevented) return;
      const button = e.target.closest('button[command="--copy"]');
      const target = button && document.getElementById(button.getAttribute("commandfor"));
      if (target) copy(button, target);
    });
  }
}
