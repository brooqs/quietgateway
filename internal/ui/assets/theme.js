(() => {
  "use strict";

  const storageKey = "quietgateway_theme";
  const valid = new Set(["auto", "light", "dark"]);
  const media = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;

  function read() {
    try {
      const stored = window.localStorage.getItem(storageKey);
      if (stored && valid.has(stored)) return stored;
    } catch (_) {
      // Storage can be disabled; fall back to automatic mode.
    }
    return "auto";
  }

  function resolve(preference) {
    if (preference === "dark" || preference === "light") return preference;
    return media && media.matches ? "dark" : "light";
  }

  function updateMeta(effective) {
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) meta.setAttribute("content", effective === "dark" ? "dark light" : "light dark");
  }

  function apply() {
    const preference = read();
    const effective = resolve(preference);
    const root = document.documentElement;
    root.setAttribute("data-theme", effective);
    root.setAttribute("data-theme-pref", preference);
    updateMeta(effective);
    return effective;
  }

  function set(preference) {
    const next = valid.has(preference) ? preference : "auto";
    try {
      window.localStorage.setItem(storageKey, next);
    } catch (_) {
      // Best-effort persistence; the current page still switches theme.
    }
    return apply();
  }

  window.quietgatewayTheme = { read, resolve, apply, set, storageKey };
  apply();

  if (media) {
    const onSystemChange = () => {
      if (read() === "auto") apply();
    };
    if (media.addEventListener) media.addEventListener("change", onSystemChange);
    else if (media.addListener) media.addListener(onSystemChange);
  }
})();
